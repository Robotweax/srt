#include "test.hpp"
#include "receive_buffer_test_access.hpp"

#include "robotweax/srt/receive_buffer.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <utility>
#include <vector>
#include <cstddef>

using namespace robotweax::srt;

namespace {

PacketView data_packet(SequenceNumber sequence, std::uint32_t message_number,
    MessageBoundary boundary, std::span<const std::byte> payload)
{
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = sequence;
    packet.data.message_number = message_number;
    packet.data.boundary = boundary;
    packet.data.timestamp = PacketTimestamp{77};
    packet.payload = payload;
    return packet;
}

} // namespace

TEST(receive_buffer_empty_readiness_is_non_mutating_at_all_capacities)
{
    for (const std::size_t capacity : {1U, 8U, 16'384U}) {
        const SequenceNumber initial {SequenceNumber::mask};
        ReceiveBuffer buffer {initial, capacity};
        for (int query = 0; query < 4; ++query) {
            REQUIRE(!buffer.first_complete_message());
            REQUIRE(!buffer.has_complete_message());
            REQUIRE(!buffer.has_stream_data());
            REQUIRE_EQ(buffer.occupied(), 0U);
            REQUIRE_EQ(buffer.available(), capacity);
            REQUIRE_EQ(buffer.first_stored_sequence(), initial);
            REQUIRE_EQ(buffer.next_ack_sequence(), initial);
        }
    }
}

TEST(
    receive_buffer_empty_fragmented_empty_queries_survive_sequence_and_ring_wrap)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask - 1U}, 8};
    const std::array<std::byte, 1> payload {std::byte {'x'}};
    for (std::uint32_t message = 1; message <= 4; ++message) {
        const auto first = buffer.first_stored_sequence();
        REQUIRE(!buffer.first_complete_message());
        // Out-of-order fragments are occupied, but not yet a complete message.
        REQUIRE(buffer.insert(data_packet(
            first.advanced(2), message, MessageBoundary::last, payload)));
        REQUIRE(!buffer.first_complete_message());
        REQUIRE(buffer.insert(
            data_packet(first, message, MessageBoundary::first, payload)));
        REQUIRE(!buffer.first_complete_message());
        REQUIRE(buffer.insert(data_packet(
            first.next(), message, MessageBoundary::subsequent, payload)));
        const auto complete = buffer.first_complete_message();
        REQUIRE(complete);
        REQUIRE_EQ(complete->first_sequence, first);
        REQUIRE_EQ(complete->last_sequence, first.advanced(2));
        REQUIRE(buffer.has_complete_message());
        REQUIRE_EQ(buffer.occupied(), 3U);
        std::array<std::byte, 3> output {};
        REQUIRE_EQ(buffer.pop_message(output).bytes_written, 3U);
        REQUIRE_EQ(output,
            (std::array<std::byte, 3> {payload[0], payload[0], payload[0]}));
        REQUIRE_EQ(buffer.occupied(), 0U);
        REQUIRE(!buffer.first_complete_message());
        REQUIRE_EQ(buffer.next_ack_sequence(), first.advanced(3));
    }
}

TEST(receive_buffer_empty_readiness_preserves_drop_markers_and_reuse)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 8};
    const std::array<std::byte, 1> payload {std::byte {'d'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {102}, 1, MessageBoundary::solo, payload)));
    REQUIRE_EQ(buffer.drop_range({SequenceNumber {101}, SequenceNumber {102}}),
        Error::none);
    // Interior tombstones are not occupied payload, but must remain in place.
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE(!buffer.first_complete_message());
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {100});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {100});
    REQUIRE_EQ(buffer
                   .insert(data_packet(
                       SequenceNumber {102}, 1, MessageBoundary::solo, payload))
                   .status,
        ReceiveStatus::duplicate);
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {100}, 2, MessageBoundary::solo, payload)));
    REQUIRE(buffer.has_complete_message());
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {103});
    std::array<std::byte, 1> output {};
    REQUIRE(buffer.pop_message(output));
    REQUIRE(!buffer.first_complete_message());
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {103});
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {103}, 3, MessageBoundary::solo, payload)));
    REQUIRE(buffer.has_complete_message());
    REQUIRE(buffer.pop_message(output));
    REQUIRE(!buffer.first_complete_message());
}

TEST(receive_buffer_empty_readiness_after_discard_and_partial_stream_drain)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask}, 4};
    const std::array<std::byte, 2> payload {std::byte {'a'}, std::byte {'b'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {0}, 1, MessageBoundary::solo, payload)));
    REQUIRE_EQ(buffer.discard_before(SequenceNumber {1}), Error::none);
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE(!buffer.first_complete_message());
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {1}, 2, MessageBoundary::solo, payload)));
    std::array<std::byte, 1> output {};
    REQUIRE_EQ(buffer.pop_stream(output).bytes_written, 1U);
    REQUIRE_EQ(output[0], payload[0]);
    REQUIRE_EQ(buffer.occupied(), 1U);
    REQUIRE(buffer.first_complete_message());
    REQUIRE_EQ(buffer.pop_stream(output).bytes_written, 1U);
    REQUIRE_EQ(output[0], payload[1]);
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE(!buffer.first_complete_message());
    REQUIRE(!buffer.has_stream_data());
}

TEST(receive_buffer_rejects_empty_data_payload_without_advancing_window)
{
    ReceiveBuffer buffer {SequenceNumber {10}, 1};
    const auto rejected = buffer.insert(
        data_packet(SequenceNumber {10}, 1, MessageBoundary::solo, {}));
    REQUIRE_EQ(rejected.error, Error::invalid_payload_size);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 0U);
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {10});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {10});
    REQUIRE(!buffer.first_complete_message());
    REQUIRE(!buffer.has_complete_message());
    REQUIRE(!buffer.has_stream_data());
    std::array<std::byte, 4> output {};
    REQUIRE_EQ(buffer.pop_message(output).error, Error::would_block);
    REQUIRE_EQ(buffer.pop_stream(output).error, Error::would_block);
}

TEST(receive_buffer_reports_gap_then_advances_ack_when_filled)
{
    ReceiveBuffer buffer{SequenceNumber{100}, 8};
    const std::array<std::byte, 1> payload{std::byte{'x'}};
    const auto out_of_order = buffer.insert(data_packet(
        SequenceNumber{102}, 1, MessageBoundary::last, payload));
    REQUIRE(out_of_order);
    REQUIRE_EQ(out_of_order.status, ReceiveStatus::accepted_out_of_order);
    REQUIRE(out_of_order.has_gap);
    REQUIRE_EQ(out_of_order.gap_before_packet.first, SequenceNumber{100});
    REQUIRE_EQ(out_of_order.gap_before_packet.last, SequenceNumber{101});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber{100});

    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{100}, 1, MessageBoundary::first, payload)));
    const auto filled = buffer.insert(data_packet(
        SequenceNumber{101}, 1, MessageBoundary::subsequent, payload));
    REQUIRE(filled);
    REQUIRE_EQ(filled.contiguous_advance, 2U);
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber{103});
}

TEST(receive_buffer_finds_the_first_complete_message_after_a_gap)
{
    ReceiveBuffer buffer{SequenceNumber{100}, 8};
    const std::array<std::byte, 1> payload{
        std::byte{'x'}};

    auto first = data_packet(
        SequenceNumber{102}, 7,
        MessageBoundary::first, payload);
    first.data.timestamp = PacketTimestamp{9'000};
    auto last = data_packet(
        SequenceNumber{103}, 7,
        MessageBoundary::last, payload);
    last.data.timestamp = PacketTimestamp{9'000};
    REQUIRE(buffer.insert(last));
    REQUIRE(buffer.insert(first));

    REQUIRE(!buffer.has_complete_message());
    const auto message = buffer.first_complete_message();
    REQUIRE(message.has_value());
    REQUIRE_EQ(message->first_sequence,
        SequenceNumber{102});
    REQUIRE_EQ(message->last_sequence,
        SequenceNumber{103});
    REQUIRE_EQ(message->timestamp,
        PacketTimestamp{9'000});
}

TEST(receive_buffer_unordered_pop_preserves_gap_and_window_frontier)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 8};
    const std::array<std::byte, 1> payload {std::byte {'u'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {102}, 7, MessageBoundary::solo, payload)));
    buffer.mark_gap(
        {.first = SequenceNumber {100}, .last = SequenceNumber {101}}, 500U);

    REQUIRE_EQ(buffer.window_available(), 5U);
    REQUIRE_EQ(buffer.next_gap_deadline(), std::optional<std::uint64_t> {500U});
    std::array<std::byte, 1> output {};
    const auto delivered = buffer.pop_message_unordered(output);
    REQUIRE(delivered);
    REQUIRE_EQ(delivered.first_sequence, SequenceNumber {102});
    REQUIRE_EQ(output, payload);
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {100});
    REQUIRE_EQ(buffer.window_available(), 5U);
    const auto duplicate = buffer.insert(
        data_packet(SequenceNumber {102}, 7, MessageBoundary::solo, payload));
    REQUIRE_EQ(duplicate.status, ReceiveStatus::duplicate);

    REQUIRE(!buffer.next_expired_gap(499U).has_value());
    REQUIRE_EQ(buffer.next_expired_gap(500U),
        std::optional<SequenceNumber> {SequenceNumber {100}});
    REQUIRE_EQ(buffer.drop_range({.first = SequenceNumber {100},
                   .last = SequenceNumber {100}}),
        Error::none);
    REQUIRE_EQ(buffer.next_expired_gap(500U),
        std::optional<SequenceNumber> {SequenceNumber {101}});
    REQUIRE_EQ(buffer.drop_range({.first = SequenceNumber {101},
                   .last = SequenceNumber {101}}),
        Error::none);
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {103});
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {103});
    REQUIRE_EQ(buffer.window_available(), 8U);
}

TEST(receive_buffer_unordered_pop_recycles_payload_across_ring_wrap)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask - 3U}, 8};
    for (std::uint32_t cycle = 1U; cycle <= 64U; ++cycle) {
        const auto gap = buffer.first_stored_sequence();
        const std::array payload {
            static_cast<std::byte>(cycle), std::byte {42}};
        const auto packet =
            data_packet(gap.next(), cycle, MessageBoundary::solo, payload);
        REQUIRE(buffer.insert(packet));
        std::array<std::byte, 1> small {};
        REQUIRE_EQ(
            buffer.pop_message_unordered(small).error, Error::buffer_too_small);
        REQUIRE_EQ(buffer.occupied(), 1U);
        REQUIRE_EQ(buffer.buffered_payload_bytes(), payload.size());

        std::array<std::byte, 2> output {};
        REQUIRE(buffer.pop_message_unordered(output));
        REQUIRE_EQ(output, payload);
        REQUIRE_EQ(buffer.occupied(), 0U);
        REQUIRE_EQ(buffer.buffered_payload_bytes(), 0U);
        REQUIRE_EQ(buffer.insert(packet).status, ReceiveStatus::duplicate);
        REQUIRE_EQ(buffer.next_ack_sequence(), gap);
        REQUIRE_EQ(buffer.drop_range({.first = gap, .last = gap}), Error::none);
        REQUIRE_EQ(buffer.first_stored_sequence(), gap.advanced(2U));
        REQUIRE_EQ(buffer.next_ack_sequence(), gap.advanced(2U));
        REQUIRE_EQ(buffer.window_available(), buffer.capacity());
    }
}

TEST(receive_buffer_discards_redundant_prefix_for_group_delivery)
{
    ReceiveBuffer buffer{SequenceNumber{100}, 8};
    const std::array<std::byte, 1> payload{std::byte{'x'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.boundary = MessageBoundary::solo;
    packet.data.message_number = 1;
    packet.payload = payload;
    packet.data.sequence = SequenceNumber{100};
    REQUIRE(buffer.insert(packet));
    packet.data.sequence = SequenceNumber{101};
    packet.data.message_number = 2;
    REQUIRE(buffer.insert(packet));
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 2U);

    REQUIRE_EQ(buffer.discard_before(SequenceNumber{102}), Error::none);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber{102});
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 0U);
    packet.data.sequence = SequenceNumber{101};
    const auto stale = buffer.insert(packet);
    REQUIRE_EQ(stale.error, Error::none);
    REQUIRE_EQ(stale.status, ReceiveStatus::older_than_window);
}

TEST(receive_buffer_discard_before_acknowledges_received_data_after_the_gap)
{
    // A group member can lose a run that another member delivered. Group
    // retirement then discards the gap; the DATA this member already holds
    // after it must become acknowledged, or the member's ACK stays below its
    // own frontier once that DATA is read.
    ReceiveBuffer buffer {SequenceNumber {100}, 16};
    const std::array<std::byte, 1> payload {std::byte {'x'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;
    for (const std::uint32_t sequence : {100U, 103U, 104U, 105U}) {
        packet.data.sequence = SequenceNumber {sequence};
        packet.data.message_number = sequence;
        REQUIRE(buffer.insert(packet));
    }
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {101});

    REQUIRE_EQ(buffer.discard_before(SequenceNumber {103}), Error::none);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {103});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {106});

    std::array<std::byte, 8> destination {};
    for (int message = 0; message < 3; ++message)
        REQUIRE(buffer.pop_message(destination));
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {106});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {106});

    packet.data.sequence = SequenceNumber {106};
    packet.data.message_number = 106;
    REQUIRE(buffer.insert(packet));
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {107});
}

TEST(receive_buffer_reassembles_fragmented_message_in_sequence_order)
{
    ReceiveBuffer buffer{SequenceNumber{10}, 8};
    const std::array<std::byte, 2> first{std::byte{'a'}, std::byte{'b'}};
    const std::array<std::byte, 2> middle{std::byte{'c'}, std::byte{'d'}};
    const std::array<std::byte, 1> last{std::byte{'e'}};
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{11}, 9, MessageBoundary::subsequent, middle)));
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{12}, 9, MessageBoundary::last, last)));
    REQUIRE_EQ(buffer.pop_message(std::span<std::byte>{}).error, Error::would_block);
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{10}, 9, MessageBoundary::first, first)));

    std::array<std::byte, 5> output{};
    const auto message = buffer.pop_message(output);
    REQUIRE(message);
    REQUIRE_EQ(message.bytes_written, 5U);
    REQUIRE_EQ(message.message_number, 9U);
    REQUIRE_EQ(output[0], std::byte{'a'});
    REQUIRE_EQ(output[4], std::byte{'e'});
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber{13});
}

TEST(receive_buffer_does_not_consume_message_when_output_is_too_small)
{
    ReceiveBuffer buffer{SequenceNumber{20}, 4};
    const std::array<std::byte, 3> payload{
        std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{20}, 2, MessageBoundary::solo, payload)));
    std::array<std::byte, 2> small{};
    REQUIRE_EQ(buffer.pop_message(small).error, Error::buffer_too_small);
    REQUIRE_EQ(buffer.occupied(), 1U);
    std::array<std::byte, 3> enough{};
    REQUIRE(buffer.pop_message(enough));
}

TEST(receive_buffer_detects_duplicate_packets)
{
    ReceiveBuffer buffer{SequenceNumber{30}, 4};
    const std::array<std::byte, 1> payload{std::byte{0}};
    const auto packet = data_packet(
        SequenceNumber{30}, 1, MessageBoundary::solo, payload);
    REQUIRE(buffer.insert(packet));
    const auto duplicate = buffer.insert(packet);
    REQUIRE_EQ(duplicate.status, ReceiveStatus::duplicate);
    REQUIRE_EQ(buffer.occupied(), 1U);
}

TEST(stream_reads_cross_packet_boundaries_and_resume_mid_packet)
{
    ReceiveBuffer buffer{
        SequenceNumber{SequenceNumber::mask}, 4};
    const std::array<std::byte, 3> first{
        std::byte{'a'}, std::byte{'b'}, std::byte{'c'}};
    const std::array<std::byte, 3> second{
        std::byte{'d'}, std::byte{'e'}, std::byte{'f'}};
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{0}, 2, MessageBoundary::solo,
        second)));
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{SequenceNumber::mask}, 1,
        MessageBoundary::solo, first)));
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 6U);

    std::array<std::byte, 2> first_read{};
    REQUIRE_EQ(buffer.pop_stream(first_read).bytes_written, 2U);
    REQUIRE_EQ(first_read[0], std::byte{'a'});
    REQUIRE_EQ(first_read[1], std::byte{'b'});
    REQUIRE_EQ(buffer.occupied(), 2U);
    REQUIRE_EQ(buffer.first_stored_sequence(),
        SequenceNumber{SequenceNumber::mask});
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 4U);

    std::array<std::byte, 3> second_read{};
    REQUIRE_EQ(buffer.pop_stream(second_read).bytes_written, 3U);
    REQUIRE_EQ(second_read[0], std::byte{'c'});
    REQUIRE_EQ(second_read[1], std::byte{'d'});
    REQUIRE_EQ(second_read[2], std::byte{'e'});
    REQUIRE_EQ(buffer.occupied(), 1U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber{0});
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 1U);

    std::array<std::byte, 4> final_read{};
    REQUIRE_EQ(buffer.pop_stream(final_read).bytes_written, 1U);
    REQUIRE_EQ(final_read[0], std::byte{'f'});
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber{1});
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 0U);
}

TEST(stream_read_stops_at_a_sequence_gap)
{
    ReceiveBuffer buffer{SequenceNumber{20}, 4};
    const std::array<std::byte, 1> payload{
        std::byte{'x'}};
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{22}, 1, MessageBoundary::solo,
        payload)));
    std::array<std::byte, 4> output{};
    REQUIRE_EQ(buffer.pop_stream(output).error,
        Error::would_block);
}

TEST(interior_drop_range_remains_acknowledged_until_delivery_reaches_it)
{
    ReceiveBuffer buffer{
        SequenceNumber{SequenceNumber::mask}, 8};
    const std::array<std::byte, 1> payload{
        std::byte{'x'}};
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{SequenceNumber::mask}, 1,
        MessageBoundary::solo, payload)));
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{1}, 2,
        MessageBoundary::last, payload)));
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber{0});

    REQUIRE_EQ(buffer.drop_range({
                   .first = SequenceNumber{0},
                   .last = SequenceNumber{1},
               },
                   2),
        Error::none);
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber{2});
    REQUIRE_EQ(buffer.occupied(), 1U);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 1U);

    std::array<std::byte, 1> output{};
    REQUIRE(buffer.pop_message(output));
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber{2});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber{2});
    REQUIRE_EQ(buffer.occupied(), 0U);
}

TEST(peer_drop_request_keeps_received_solo_and_discards_missing_and_fragments)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 8};
    const std::array<std::byte, 1> payload {std::byte {'x'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {101}, 1, MessageBoundary::solo, payload)));
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {103}, 2, MessageBoundary::first, payload)));
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber {104}, 2, MessageBoundary::subsequent, payload)));
    std::size_t dropped = 0U;
    REQUIRE_EQ(buffer.drop_peer_requested_range(
                   {SequenceNumber {100}, SequenceNumber {104}}, 1, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 4U);
    REQUIRE_EQ(buffer.occupied(), 1U);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 1U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {101});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {105});
    std::array<std::byte, 1> output {};
    REQUIRE(buffer.pop_message(output));
    REQUIRE_EQ(output, payload);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {105});
}

TEST(peer_drop_request_preserves_solo_across_sequence_wrap)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask}, 4};
    const std::array<std::byte, 1> payload {std::byte {'w'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {0}, 1, MessageBoundary::solo, payload)));
    std::size_t dropped = 0U;
    REQUIRE_EQ(buffer.drop_peer_requested_range(
                   {SequenceNumber {SequenceNumber::mask}, SequenceNumber {1}},
                   1, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 2U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {0});
    std::array<std::byte, 1> output {};
    REQUIRE(buffer.pop_message(output));
    REQUIRE_EQ(output, payload);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {2});
}

TEST(peer_drop_request_preserves_a_complete_fragmented_message)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 8};
    const std::array<std::byte, 1> first {std::byte {'a'}};
    const std::array<std::byte, 1> last {std::byte {'b'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {101}, 7, MessageBoundary::first, first)));
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {102}, 7, MessageBoundary::last, last)));
    std::size_t dropped = 0U;
    REQUIRE_EQ(buffer.drop_peer_requested_range(
                   {SequenceNumber {100}, SequenceNumber {102}}, 7, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 1U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {101});
    REQUIRE_EQ(buffer.occupied(), 2U);
    std::array<std::byte, 2> output {};
    REQUIRE(buffer.pop_message(output));
    REQUIRE_EQ(output[0], first[0]);
    REQUIRE_EQ(output[1], last[0]);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {103});
}

TEST(peer_drop_request_preserves_received_stream_bytes_across_a_gap_and_wrap)
{
    const SequenceNumber first {SequenceNumber::mask - 1U};
    ReceiveBuffer buffer {first, 8};
    const std::array first_payload {
        std::byte {'a'}, std::byte {'b'}, std::byte {'c'}};
    const std::array last_payload {std::byte {'d'}, std::byte {'e'}};
    REQUIRE(buffer.insert(
        data_packet(first, 7, MessageBoundary::first, first_payload)));
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber {0}, 7, MessageBoundary::last, last_payload)));

    std::array<std::byte, 2> prefix {};
    REQUIRE_EQ(buffer.pop_stream(prefix).bytes_written, 2U);
    REQUIRE_EQ(prefix[0], std::byte {'a'});
    REQUIRE_EQ(prefix[1], std::byte {'b'});
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 3U);

    std::size_t dropped = 0U;
    REQUIRE_EQ(buffer.drop_peer_requested_stream_range(
                   {first, SequenceNumber {0}}, 7, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 1U);
    REQUIRE_EQ(buffer.occupied(), 2U);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 3U);
    REQUIRE_EQ(buffer.first_stored_sequence(), first);
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {1});

    std::array<std::byte, 3> suffix {};
    REQUIRE_EQ(buffer.pop_stream(suffix).bytes_written, 3U);
    REQUIRE_EQ(suffix[0], std::byte {'c'});
    REQUIRE_EQ(suffix[1], std::byte {'d'});
    REQUIRE_EQ(suffix[2], std::byte {'e'});
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {1});
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 0U);
}

TEST(peer_drop_request_keeps_stream_tail_when_chunk_head_is_missing)
{
    ReceiveBuffer buffer {SequenceNumber {10}, 8};
    const std::array second_payload {std::byte {'b'}};
    const std::array last_payload {std::byte {'c'}};
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber {11}, 5, MessageBoundary::subsequent, second_payload)));
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber {12}, 5, MessageBoundary::last, last_payload)));

    std::size_t dropped = 0U;
    REQUIRE_EQ(buffer.drop_peer_requested_stream_range(
                   {SequenceNumber {10}, SequenceNumber {12}}, 5, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 1U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {11});
    REQUIRE_EQ(buffer.occupied(), 2U);
    std::array<std::byte, 2> output {};
    REQUIRE_EQ(buffer.pop_stream(output).bytes_written, 2U);
    REQUIRE_EQ(output[0], std::byte {'b'});
    REQUIRE_EQ(output[1], std::byte {'c'});
}

TEST(peer_drop_acknowledges_sender_without_closing_late_receive_slots)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 8};
    const std::array<std::byte, 1> payload {std::byte {'x'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {102}, 3, MessageBoundary::solo, payload)));
    REQUIRE(!buffer.acknowledge_peer_drop_range(
        {SequenceNumber {101}, SequenceNumber {102}}));
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {100});
    REQUIRE(buffer.acknowledge_peer_drop_range(
        {SequenceNumber {100}, SequenceNumber {101}}));
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {103});
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber {100});
    REQUIRE_EQ(buffer.occupied(), 1U);

    const auto late = buffer.insert(
        data_packet(SequenceNumber {100}, 1, MessageBoundary::solo, payload));
    REQUIRE(late);
    REQUIRE_EQ(late.status, ReceiveStatus::accepted_out_of_order);
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber {103});
    REQUIRE_EQ(buffer.occupied(), 2U);
}

TEST(drop_range_outside_the_receive_window_cannot_corrupt_buffer_state)
{
    ReceiveBuffer buffer{SequenceNumber{100}, 4};
    const std::array<std::byte, 1> payload{std::byte{'x'}};
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{100}, 1, MessageBoundary::solo, payload)));
    REQUIRE(buffer.insert(data_packet(
        SequenceNumber{101}, 2, MessageBoundary::solo, payload)));

    std::size_t newly_dropped = 99U;
    REQUIRE_EQ(buffer.drop_range({
                   .first = SequenceNumber{1'000},
                   .last = SequenceNumber{2'000},
               },
                   3, &newly_dropped),
        Error::none);
    REQUIRE_EQ(newly_dropped, 0U);
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber{100});
    REQUIRE_EQ(buffer.next_ack_sequence(), SequenceNumber{102});
    REQUIRE_EQ(buffer.occupied(), 2U);

    std::array<std::byte, 1> output{};
    REQUIRE(buffer.pop_message(output));
    REQUIRE(buffer.pop_message(output));
    REQUIRE_EQ(buffer.first_stored_sequence(), SequenceNumber{102});
    REQUIRE_EQ(buffer.occupied(), 0U);
}

TEST(receive_buffer_statistics_report_payload_and_timestamp_span)
{
    ReceiveBuffer buffer{SequenceNumber{80}, 4};
    const std::array<std::byte, 2> first_payload{
        std::byte{'a'}, std::byte{'b'}};
    const std::array<std::byte, 1> second_payload{
        std::byte{'c'}};
    const std::array<std::byte, 1> third_payload {std::byte {'d'}};
    auto first = data_packet(
        SequenceNumber{80}, 1, MessageBoundary::solo,
        first_payload);
    first.data.timestamp = PacketTimestamp{1'000};
    auto second = data_packet(
        SequenceNumber{81}, 2, MessageBoundary::solo,
        second_payload);
    second.data.timestamp = PacketTimestamp{3'500};
    auto third = data_packet(
        SequenceNumber {82}, 3, MessageBoundary::solo, third_payload);
    third.data.timestamp = PacketTimestamp {6'000};
    REQUIRE(buffer.insert(third));
    REQUIRE(buffer.insert(second));
    REQUIRE(buffer.insert(first));
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 4U);
    REQUIRE_EQ(buffer.buffered_span_milliseconds(), 6U);

    std::array<std::byte, 2> output {};
    REQUIRE(buffer.pop_message(output));
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 2U);
    REQUIRE_EQ(buffer.buffered_span_milliseconds(), 3U);
    REQUIRE_EQ(buffer.drop_range({
                   .first = SequenceNumber {82},
                   .last = SequenceNumber {82},
               }),
        Error::none);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 1U);
    REQUIRE_EQ(buffer.buffered_span_milliseconds(), 1U);
    REQUIRE(buffer.pop_message(output));
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 0U);
    REQUIRE_EQ(buffer.buffered_span_milliseconds(), 0U);
}

TEST(receive_buffer_statistics_report_zero_for_an_empty_large_window)
{
    ReceiveBuffer buffer {SequenceNumber {80}, 25'600};
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.buffered_payload_bytes(), 0U);
    REQUIRE_EQ(buffer.buffered_span_milliseconds(), 0U);
}

TEST(receive_buffer_payload_full_capacity_rotation_and_partial_copy)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask - 3U}, 8};
    std::array<std::byte, maximum_data_payload_size> payload {};
    std::array<std::byte, maximum_data_payload_size> output {};
    for (unsigned round = 0; round < 8; ++round) {
        const auto first = buffer.first_stored_sequence();
        for (unsigned reverse = 8; reverse > 0; --reverse) {
            const auto index = reverse - 1;
            payload.fill(static_cast<std::byte>(round * 8 + index));
            REQUIRE(buffer.insert(data_packet(
                first.advanced(index), index, MessageBoundary::solo, payload)));
        }
        REQUIRE_EQ(buffer.available(), 0U);
        for (unsigned index = 0; index < 8; ++index) {
            REQUIRE_EQ(buffer.pop_message(output).bytes_written, output.size());
            REQUIRE(std::all_of(
                output.begin(), output.end(), [round, index](std::byte b) {
                    return b == static_cast<std::byte>(round * 8 + index);
                }));
        }
    }
    const auto first = buffer.first_stored_sequence();
    payload.fill(std::byte {0x5a});
    REQUIRE(
        buffer.insert(data_packet(first, 1, MessageBoundary::solo, payload)));
    REQUIRE_EQ(
        buffer.pop_stream(std::span {output}.first(17)).bytes_written, 17U);
    ReceiveBuffer copy = buffer;
    ReceiveBuffer assigned {SequenceNumber {}, 1};
    assigned = buffer;
    ReceiveBuffer moved = std::move(copy);
    REQUIRE_EQ(buffer.discard_before(first.advanced(8)), Error::none);
    payload.fill(std::byte {0xee});
    REQUIRE(buffer.insert(data_packet(
        buffer.first_stored_sequence(), 2, MessageBoundary::solo, payload)));
    for (auto* independent : {&assigned, &moved}) {
        output.fill(std::byte {});
        const auto result = independent->pop_stream(output);
        REQUIRE_EQ(result.bytes_written, payload.size() - 17);
        REQUIRE(std::all_of(output.begin(),
            output.begin() + result.bytes_written, [](std::byte b) {
                return b == std::byte {0x5a};
            }));
        REQUIRE_EQ(output[result.bytes_written], std::byte {});
    }
}

TEST(receive_buffer_payload_releases_all_discard_and_drop_paths)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask - 2U}, 4};
    const std::array<std::byte, 3> payload {
        std::byte {1}, std::byte {2}, std::byte {3}};
    std::array<std::byte, 4> output {};
    for (unsigned round = 0; round < 32; ++round) {
        auto first = buffer.first_stored_sequence();
        REQUIRE(buffer.insert(
            data_packet(first, 1, MessageBoundary::solo, payload)));
        REQUIRE(buffer.insert(
            data_packet(first.next(), 2, MessageBoundary::first, payload)));
        REQUIRE(buffer.insert(
            data_packet(first.advanced(3), 2, MessageBoundary::last, payload)));
        REQUIRE_EQ(buffer.drop_peer_requested_range({first, first.advanced(3)}),
            Error::none);
        REQUIRE_EQ(buffer.pop_message(output).bytes_written, payload.size());
        REQUIRE_EQ(buffer.occupied(), 0U);
        first = buffer.first_stored_sequence();
        for (unsigned index = 0; index < 4; ++index) {
            REQUIRE(buffer.insert(data_packet(
                first.advanced(index), index, MessageBoundary::solo, payload)));
        }
        REQUIRE_EQ(buffer.discard_before(first.advanced(round % 2 ? 9 : 4)),
            Error::none);
        REQUIRE_EQ(buffer.occupied(), 0U);
        first = buffer.first_stored_sequence();
        REQUIRE(buffer.insert(data_packet(
            first, 1, MessageBoundary::solo, std::span {payload}.first(1))));
        REQUIRE_EQ(buffer.pop_message(output).bytes_written, 1U);
        REQUIRE_EQ(buffer.occupied(), 0U);
    }
}

TEST(receive_buffer_invalid_dimensions_fail_before_reserving_payload)
{
    for (const auto capacity :
        {std::size_t {0}, std::size_t {SequenceNumber::half_range},
            std::numeric_limits<std::size_t>::max()}) {
        bool rejected = false;
        try {
            ReceiveBuffer buffer {SequenceNumber {}, capacity};
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        REQUIRE(rejected);
    }
}

TEST(receive_buffer_bounded_complete_copy_preserves_fragments_and_gaps)
{
    const SequenceNumber initial {SequenceNumber::mask - 1U};
    ReceiveBuffer buffer {initial, 8};
    const std::array<std::byte, 1> a {std::byte {'a'}};
    const std::array<std::byte, 1> b {std::byte {'b'}};
    const std::array<std::byte, 1> c {std::byte {'c'}};
    REQUIRE(buffer.insert(data_packet(initial, 1, MessageBoundary::first, a)));
    REQUIRE(buffer.insert(
        data_packet(initial.next(), 2, MessageBoundary::first, a)));
    REQUIRE(buffer.insert(
        data_packet(initial.advanced(2), 2, MessageBoundary::last, b)));
    REQUIRE(buffer.insert(
        data_packet(initial.advanced(3), 3, MessageBoundary::solo, c)));
    const auto ack = buffer.next_ack_sequence();
    const auto copied = buffer.copy_complete_messages(3, 3);
    REQUIRE_EQ(copied.error, Error::none);
    REQUIRE_EQ(copied.messages.size(), 2U);
    REQUIRE_EQ(copied.messages[0].first_sequence, initial.next());
    REQUIRE_EQ(copied.messages[0].next_sequence, initial.advanced(3));
    REQUIRE_EQ(copied.messages[0].message_number, 2U);
    REQUIRE_EQ(
        copied.messages[0].payload, (std::vector<std::byte> {a[0], b[0]}));
    REQUIRE_EQ(copied.messages[1].payload, (std::vector<std::byte> {c[0]}));
    REQUIRE_EQ(buffer.occupied(), 4U);
    REQUIRE_EQ(buffer.first_stored_sequence(), initial);
    REQUIRE_EQ(buffer.next_ack_sequence(), ack);
    for (const auto budget : {std::pair {2U, 3U}, std::pair {3U, 2U}}) {
        const auto bounded =
            buffer.copy_complete_messages(budget.first, budget.second);
        REQUIRE_EQ(bounded.error, Error::none);
        REQUIRE_EQ(bounded.messages.size(), 1U);
        REQUIRE_EQ(bounded.messages[0].message_number, 2U);
        REQUIRE_EQ(
            bounded.messages[0].payload, (std::vector<std::byte> {a[0], b[0]}));
        REQUIRE_EQ(buffer.occupied(), 4U);
        REQUIRE_EQ(buffer.next_ack_sequence(), ack);
    }
    // The two-packet message cannot fit either individual budget; keep the
    // later solo message without consuming or acknowledging the source.
    for (const auto budget : {std::pair {1U, 3U}, std::pair {3U, 1U}}) {
        const auto bounded =
            buffer.copy_complete_messages(budget.first, budget.second);
        REQUIRE_EQ(bounded.error, Error::none);
        REQUIRE_EQ(bounded.messages.size(), 1U);
        REQUIRE_EQ(bounded.messages[0].message_number, 3U);
        REQUIRE_EQ(
            bounded.messages[0].payload, (std::vector<std::byte> {c[0]}));
        REQUIRE_EQ(buffer.occupied(), 4U);
        REQUIRE_EQ(buffer.next_ack_sequence(), ack);
    }
    buffer.discard_message_payload(initial.next());
    const auto remaining = buffer.copy_complete_messages(1, 1);
    REQUIRE_EQ(remaining.error, Error::none);
    REQUIRE_EQ(remaining.messages.size(), 1U);
    REQUIRE_EQ(remaining.messages[0].message_number, 3U);
}

TEST(receive_buffer_sparse_readiness_work_is_independent_of_leading_gap)
{
    const std::array payload {std::byte {'x'}};
    for (const std::size_t capacity : {8'192U, 65'536U}) {
        for (const auto initial : {SequenceNumber {100},
                 SequenceNumber {SequenceNumber::mask - 7U}}) {
            ReceiveBuffer buffer {initial, capacity};
            const auto distant_sequence =
                initial.advanced(static_cast<std::uint32_t>(capacity - 1U));
            REQUIRE(buffer.insert(data_packet(
                distant_sequence, 1, MessageBoundary::solo, payload)));
            std::size_t inspected = 0;
            const auto message =
                detail::ReceiveBufferTestAccess::message(buffer, inspected);
            REQUIRE(message);
            REQUIRE_EQ(message->first_sequence, distant_sequence);
            REQUIRE(inspected <= 1U);
            inspected = 0;
            const auto packet =
                detail::ReceiveBufferTestAccess::packet(buffer, inspected);
            REQUIRE(packet);
            REQUIRE_EQ(packet->first_sequence, distant_sequence);
            REQUIRE(inspected <= 1U);
            for (int query = 0; query < 64; ++query) {
                inspected = 0;
                REQUIRE(detail::ReceiveBufferTestAccess::message(
                    buffer, inspected));
                REQUIRE(
                    detail::ReceiveBufferTestAccess::packet(buffer, inspected));
                REQUIRE_EQ(inspected, 0U);
                REQUIRE_EQ(buffer
                               .insert(data_packet(distant_sequence, 1,
                                   MessageBoundary::solo, payload))
                               .status,
                    ReceiveStatus::duplicate);
                REQUIRE(!buffer.has_complete_message());
            }
        }
    }
}

TEST(receive_buffer_cached_queries_follow_every_receive_state_transition)
{
    const std::array payload {std::byte {'a'}, std::byte {'b'}};
    for (const std::size_t capacity : {1U, 7U, 32U, 65U, 127U, 4'097U}) {
        ReceiveBuffer buffer {
            SequenceNumber {SequenceNumber::mask - 4U}, capacity};
        std::uint32_t random = 17;
        const auto check = [&] {
            for (const auto begin :
                {std::size_t {0}, capacity / 2U, capacity - 1U}) {
                std::optional<std::size_t> expected;
                for (auto offset = begin; offset < capacity; ++offset) {
                    if (buffer.contains_data(
                            buffer.first_stored_sequence().advanced(
                                static_cast<std::uint32_t>(offset)))) {
                        expected = offset;
                        break;
                    }
                }
                std::size_t words = 0;
                REQUIRE_EQ(
                    detail::ReceiveBufferTestAccess::next(buffer, begin, words),
                    expected);
                REQUIRE(words
                    <= 4U * detail::ReceiveBufferTestAccess::levels(buffer)
                        - 2U);
            }
            for (const bool messages : {false, true}) {
                const auto expected =
                    detail::ReceiveBufferTestAccess::reference(
                        buffer, messages);
                std::size_t inspected = 0;
                const auto actual = messages
                    ? detail::ReceiveBufferTestAccess::message(
                          buffer, inspected)
                    : detail::ReceiveBufferTestAccess::packet(
                          buffer, inspected);
                REQUIRE_EQ(actual.has_value(), expected.has_value());
                if (actual) {
                    REQUIRE_EQ(
                        actual->first_sequence, expected->first_sequence);
                    REQUIRE_EQ(actual->last_sequence, expected->last_sequence);
                    REQUIRE_EQ(actual->timestamp, expected->timestamp);
                }
                inspected = 0;
                (void)(messages ? detail::ReceiveBufferTestAccess::message(
                                      buffer, inspected)
                                : detail::ReceiveBufferTestAccess::packet(
                                      buffer, inspected));
                REQUIRE_EQ(inspected, 0U);
            }
        };
        const int operations = capacity > 127U ? 128
            : capacity > 32U                   ? 500
                                               : 2'000;
        for (int operation = 0; operation < operations; ++operation) {
            check(); // Prime positive and negative answers before each mutation.
            random = random * 1'664'525U + 1'013'904'223U;
            const auto first = buffer.first_stored_sequence();
            const auto sequence =
                first.advanced(random % static_cast<std::uint32_t>(capacity));
            std::array<std::byte, 64> output {};
            switch ((random >> 16U) % 10U) {
            case 0:
            case 1:
                REQUIRE(buffer.insert(data_packet(sequence, random % 3U,
                    static_cast<MessageBoundary>((random >> 8U) % 4U),
                    payload)));
                break;
            case 2:
                REQUIRE_EQ(
                    buffer.drop_range({sequence, sequence}), Error::none);
                break;
            case 3:
                REQUIRE_EQ(buffer.drop_peer_requested_range({first, sequence}),
                    Error::none);
                break;
            case 4:
                REQUIRE_EQ(
                    buffer.drop_peer_requested_stream_range({first, sequence}),
                    Error::none);
                break;
            case 5:
                buffer.discard_message_payload(sequence);
                break;
            case 6:
                REQUIRE_EQ(buffer.discard_before(sequence.next()), Error::none);
                break;
            case 7:
                (void)buffer.pop_message(output);
                break;
            case 8:
                (void)buffer.pop_message_unordered(output);
                break;
            case 9:
                (void)buffer.pop_stream(std::span {output}.first(1));
                break;
            }
            check();
            if (operation % 31 == 0) {
                ReceiveBuffer copy {buffer};
                ReceiveBuffer assigned {SequenceNumber {0}, capacity};
                assigned = copy;
                buffer = std::move(assigned);
                check();
            }
        }
    }
}

TEST(receive_buffer_message_search_work_is_linear_in_arriving_fragments)
{
    // One message of capacity - 1 fragments, queried after every packet as
    // the runtime does. The search may not walk the fragments already held
    // again for each arrival, in whatever order they come.
    const std::size_t capacity = 8'192;
    const auto fragments = static_cast<std::uint32_t>(capacity - 1U);
    const std::array payload {std::byte {'f'}};
    for (const int order : {0, 1, 2}) {
        const SequenceNumber first {SequenceNumber::mask - 100U};
        ReceiveBuffer buffer {first, capacity};
        std::vector<std::uint32_t> arrival(fragments - 1U);
        for (std::uint32_t index = 0; index < arrival.size(); ++index)
            arrival[index] = index;
        if (order == 1)
            std::reverse(arrival.begin(), arrival.end());
        if (order == 2) {
            // A fixed permutation: 4099 is prime and coprime to the count.
            for (std::uint32_t index = 0; index < arrival.size(); ++index)
                arrival[index] = static_cast<std::uint32_t>(
                    (std::uint64_t {index} * 4'099U) % arrival.size());
        }
        std::size_t inspected = 0;
        for (const auto offset : arrival) {
            REQUIRE(buffer.insert(data_packet(first.advanced(offset), 9,
                offset == 0U ? MessageBoundary::first
                             : MessageBoundary::subsequent,
                payload)));
            REQUIRE(
                !detail::ReceiveBufferTestAccess::message(buffer, inspected));
        }
        REQUIRE(inspected <= 4U * capacity);
        REQUIRE(buffer.insert(data_packet(first.advanced(fragments - 1U), 9,
            MessageBoundary::last, payload)));
        const auto complete =
            detail::ReceiveBufferTestAccess::message(buffer, inspected);
        REQUIRE(complete.has_value());
        REQUIRE_EQ(complete->first_sequence, first);
        REQUIRE_EQ(complete->last_sequence, first.advanced(fragments - 1U));
        REQUIRE(inspected <= 4U * capacity);
    }
}

TEST(receive_buffer_message_search_matches_a_fresh_search_after_any_operation)
{
    // The incremental result is compared with a buffer that replays the
    // same operations and searches once, from scratch.
    struct Operation {
        enum class Kind { insert, drop, pop } kind;
        std::uint32_t offset = 0;
        std::uint32_t message = 0;
        MessageBoundary boundary = MessageBoundary::solo;
    };
    const std::size_t capacity = 48;
    const SequenceNumber origin {SequenceNumber::mask - 20U};
    const std::array payload {std::byte {'d'}};
    const auto apply = [&](ReceiveBuffer& buffer, const Operation& operation) {
        std::array<std::byte, 64> output {};
        switch (operation.kind) {
        case Operation::Kind::insert:
            (void)buffer.insert(data_packet(origin.advanced(operation.offset),
                operation.message, operation.boundary, payload));
            break;
        case Operation::Kind::drop:
            (void)buffer.drop_range({origin.advanced(operation.offset),
                origin.advanced(operation.offset)});
            break;
        case Operation::Kind::pop:
            (void)buffer.pop_message(output);
            break;
        }
    };
    std::uint32_t state = 0x1234'5678U;
    const auto random = [&state](std::uint32_t bound) {
        state = state * 1'664'525U + 1'013'904'223U;
        return (state >> 8U) % bound;
    };
    // The replay makes the cost grow with the square of the steps; the
    // sizes keep this short in sanitizer builds too.
    for (int round = 0; round < 12; ++round) {
        // Messages of one to six fragments laid out back to back.
        std::vector<Operation> packets;
        std::uint32_t offset = 0;
        for (std::uint32_t message = 1; offset < 240U; ++message) {
            const auto length = 1U + random(6U);
            for (std::uint32_t part = 0; part < length; ++part, ++offset) {
                packets.push_back({Operation::Kind::insert, offset, message,
                    length == 1U              ? MessageBoundary::solo
                        : part == 0U          ? MessageBoundary::first
                        : part + 1U == length ? MessageBoundary::last
                                              : MessageBoundary::subsequent});
            }
        }
        ReceiveBuffer buffer {origin, capacity};
        std::vector<Operation> history;
        std::size_t next = 0;
        for (int step = 0; step < 250 && next < packets.size(); ++step) {
            Operation operation;
            const auto choice = random(100U);
            if (choice < 78U) {
                // Mostly near the front of what is still to come, so that
                // packets arrive out of order and gaps get filled later.
                const auto pick = next
                    + random(static_cast<std::uint32_t>(
                        std::min<std::size_t>(12U, packets.size() - next)));
                operation = packets[pick];
                std::swap(packets[pick], packets[next]);
                ++next;
            } else if (choice < 86U) {
                operation = {Operation::Kind::drop,
                    static_cast<std::uint32_t>(
                        buffer.first_stored_sequence().distance_from(origin))
                        + random(static_cast<std::uint32_t>(capacity))};
            } else {
                operation = {Operation::Kind::pop};
            }
            apply(buffer, operation);
            history.push_back(operation);

            ReceiveBuffer fresh {origin, capacity};
            for (const auto& past : history)
                apply(fresh, past);
            const auto expected = fresh.first_complete_message();
            const auto actual = buffer.first_complete_message();
            REQUIRE_EQ(actual.has_value(), expected.has_value());
            if (expected) {
                REQUIRE_EQ(actual->first_sequence, expected->first_sequence);
                REQUIRE_EQ(actual->last_sequence, expected->last_sequence);
            }
            REQUIRE_EQ(
                buffer.first_stored_sequence(), fresh.first_stored_sequence());
        }
    }
}

TEST(receive_buffer_cached_incomplete_message_is_invalidated_by_gap_fill)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask}, 8};
    const std::array payload {std::byte {'p'}};
    const auto first = buffer.first_stored_sequence();
    REQUIRE(
        buffer.insert(data_packet(first, 1, MessageBoundary::first, payload)));
    REQUIRE(buffer.insert(
        data_packet(first.advanced(2), 1, MessageBoundary::last, payload)));
    std::size_t inspected = 0;
    REQUIRE(!detail::ReceiveBufferTestAccess::message(buffer, inspected));
    REQUIRE(inspected > 0U);
    for (int query = 0; query < 64; ++query) {
        inspected = 0;
        REQUIRE(!detail::ReceiveBufferTestAccess::message(buffer, inspected));
        REQUIRE_EQ(inspected, 0U);
    }
    REQUIRE(buffer.insert(
        data_packet(first.next(), 1, MessageBoundary::subsequent, payload)));
    const auto complete = buffer.first_complete_message();
    REQUIRE(complete);
    REQUIRE_EQ(complete->first_sequence, first);
    REQUIRE_EQ(complete->last_sequence, first.advanced(2));
    std::array<std::byte, 3> output {};
    REQUIRE_EQ(buffer.pop_message(output).bytes_written, 3U);
    REQUIRE(!buffer.first_complete_message());
}

TEST(receive_buffer_changing_sparse_state_skips_empty_index_subtrees)
{
    const std::array payload {std::byte {'x'}};
    for (const std::size_t capacity : {65U, 8'192U, 65'536U}) {
        for (const std::size_t rotation : {0U, 31U, 64U}) {
            ReceiveBuffer buffer {
                SequenceNumber {SequenceNumber::mask - 7U}, capacity};
            REQUIRE_EQ(
                buffer.discard_before(buffer.first_stored_sequence().advanced(
                    static_cast<std::uint32_t>(rotation))),
                Error::none);
            const auto first = buffer.first_stored_sequence();
            const auto distant_sequence =
                first.advanced(static_cast<std::uint32_t>(capacity - 1U));
            REQUIRE(buffer.insert(data_packet(
                distant_sequence, 2, MessageBoundary::solo, payload)));
            for (std::uint32_t near_offset = 1; near_offset < 64;
                ++near_offset) {
                REQUIRE(buffer.insert(data_packet(first.advanced(near_offset),
                    1, MessageBoundary::subsequent, payload)));
                // An insert keeps the query current, so the buffer under
                // test answers without a search after its first one. The
                // cost of a full search over this sparse state is measured
                // on a buffer that replays the same packets and has never
                // been queried.
                std::size_t inspected = 0;
                const auto message =
                    detail::ReceiveBufferTestAccess::message(buffer, inspected);
                REQUIRE(message);
                REQUIRE_EQ(message->first_sequence, distant_sequence);
                REQUIRE_EQ(inspected, near_offset == 1U ? 2U : 0U);
                ReceiveBuffer replay {
                    SequenceNumber {SequenceNumber::mask - 7U}, capacity};
                REQUIRE_EQ(replay.discard_before(first), Error::none);
                REQUIRE(replay.insert(data_packet(
                    distant_sequence, 2, MessageBoundary::solo, payload)));
                for (std::uint32_t held = 1; held <= near_offset; ++held) {
                    REQUIRE(replay.insert(data_packet(first.advanced(held), 1,
                        MessageBoundary::subsequent, payload)));
                }
                inspected = 0;
                const auto searched =
                    detail::ReceiveBufferTestAccess::message(replay, inspected);
                REQUIRE(searched);
                REQUIRE_EQ(searched->first_sequence, distant_sequence);
                REQUIRE_EQ(
                    inspected, static_cast<std::size_t>(near_offset + 1U));
                std::size_t words = 0;
                const auto offset = detail::ReceiveBufferTestAccess::next(
                    buffer, near_offset + 1U, words);
                REQUIRE(offset);
                REQUIRE_EQ(*offset, capacity - 1U);
                REQUIRE(words <= 10U);
            }
            REQUIRE_EQ(
                buffer.drop_range({first, distant_sequence}), Error::none);
            std::size_t words = 0;
            REQUIRE(!detail::ReceiveBufferTestAccess::next(buffer, 0, words));
            REQUIRE(words <= 10U);
            REQUIRE(!buffer.first_complete_message());
        }
    }
}

TEST(receive_buffer_gap_expiry_inspects_nothing_without_an_armed_deadline)
{
    const std::size_t capacity = 8'192;
    const SequenceNumber first {100};
    ReceiveBuffer buffer {first, capacity};
    const std::array<std::byte, 1> payload {};
    const auto inspected = [&](std::uint64_t now) {
        auto cursor = buffer.first_stored_sequence();
        auto remaining = capacity;
        const auto found = buffer.next_expired_gap(now, cursor, remaining);
        return std::pair {found, capacity - remaining};
    };

    // Holes without a deadline are ordinary loss, not sensor gaps. The
    // expiry runs on every service call and must not walk the buffer then.
    REQUIRE(
        buffer.insert(data_packet(first, 1, MessageBoundary::solo, payload)));
    REQUIRE(buffer.insert(
        data_packet(first.advanced(5), 2, MessageBoundary::solo, payload)));
    REQUIRE_EQ(inspected(1'000U).second, 0U);
    REQUIRE(!buffer.next_gap_deadline());

    // An armed gap is found as before.
    buffer.mark_gap(
        {.first = first.advanced(1), .last = first.advanced(2)}, 500U);
    REQUIRE_EQ(buffer.next_gap_deadline(), std::optional<std::uint64_t> {500U});
    REQUIRE_EQ(inspected(500U).first,
        std::optional<SequenceNumber> {first.advanced(1)});

    // One gap is filled by its packet and the other is dropped. No deadline
    // is left, and the walk stops again.
    REQUIRE(buffer.insert(
        data_packet(first.advanced(1), 3, MessageBoundary::solo, payload)));
    REQUIRE_EQ(inspected(500U).first,
        std::optional<SequenceNumber> {first.advanced(2)});
    REQUIRE_EQ(buffer.drop_range(
                   {.first = first.advanced(2), .last = first.advanced(2)}),
        Error::none);
    REQUIRE(!buffer.next_gap_deadline());
    const auto after = inspected(1'000U);
    REQUIRE(!after.first.has_value());
    REQUIRE_EQ(after.second, 0U);
}

TEST(receive_buffer_gap_expiry_walk_ends_behind_the_last_armed_gap)
{
    // One gap near the head of a large buffer, not yet expired. The expiry
    // runs on every service pass under the connection lock; it may look at
    // the packets up to the last armed gap, not at the whole capacity.
    const std::size_t capacity = 8'192;
    const SequenceNumber first {SequenceNumber::mask - 1U};
    ReceiveBuffer buffer {first, capacity};
    const std::array<std::byte, 1> payload {};
    REQUIRE(
        buffer.insert(data_packet(first, 1, MessageBoundary::solo, payload)));
    for (std::uint32_t offset = 2; offset < 6; ++offset) {
        REQUIRE(buffer.insert(data_packet(
            first.advanced(offset), offset, MessageBoundary::solo, payload)));
    }
    buffer.mark_gap({.first = first.next(), .last = first.next()}, 500U);
    const auto walk = [&](std::uint64_t now) {
        auto cursor = buffer.first_stored_sequence();
        auto remaining = capacity;
        const auto found = buffer.next_expired_gap(now, cursor, remaining);
        return std::pair {found, capacity - remaining};
    };
    const auto pending = walk(499U);
    REQUIRE(!pending.first.has_value());
    REQUIRE(pending.second <= 2U);
    REQUIRE_EQ(buffer.next_gap_deadline(), std::optional<std::uint64_t> {500U});

    // A second gap further back moves the end of the walk with it.
    REQUIRE(buffer.insert(
        data_packet(first.advanced(40), 40, MessageBoundary::solo, payload)));
    buffer.mark_gap(
        {.first = first.advanced(30), .last = first.advanced(31)}, 900U);
    const auto two = walk(499U);
    REQUIRE(!two.first.has_value());
    REQUIRE(two.second <= 32U);
    REQUIRE_EQ(buffer.next_gap_deadline(), std::optional<std::uint64_t> {500U});
    REQUIRE_EQ(walk(500U).first, std::optional<SequenceNumber> {first.next()});
    REQUIRE_EQ(walk(900U).first, std::optional<SequenceNumber> {first.next()});
    REQUIRE_EQ(buffer.drop_range({.first = first.next(), .last = first.next()}),
        Error::none);
    REQUIRE_EQ(buffer.next_gap_deadline(), std::optional<std::uint64_t> {900U});
    REQUIRE_EQ(
        walk(900U).first, std::optional<SequenceNumber> {first.advanced(30)});
}

TEST(receive_buffer_sensor_expiration_inspects_each_slot_once_across_wrap)
{
    for (const std::size_t capacity : {8U, 8192U}) {
        const SequenceNumber first {SequenceNumber::mask - 2U};
        ReceiveBuffer buffer {first, capacity};
        const std::array<std::byte, 1> payload {};
        REQUIRE(buffer.insert(
            data_packet(first, 1, MessageBoundary::solo, payload)));
        buffer.mark_gap(
            {first.next(),
                first.advanced(static_cast<std::uint32_t>(capacity - 1U))},
            100U);
        auto cursor = first;
        auto remaining = capacity;
        std::size_t expired = 0;
        while (const auto sequence =
                   buffer.next_expired_gap(100U, cursor, remaining)) {
            REQUIRE_EQ(buffer.drop_range({*sequence, *sequence}), Error::none);
            ++expired;
        }
        REQUIRE_EQ(expired, capacity - 1U);
        REQUIRE_EQ(remaining, 0U);
        REQUIRE_EQ(buffer.occupied(), 1U);
        REQUIRE_EQ(buffer.first_stored_sequence(), first);
        REQUIRE(!buffer.next_gap_deadline());
    }
}

TEST(receive_buffer_expired_gap_scan_resumes_at_budget_and_ring_boundaries)
{
    const SequenceNumber initial {SequenceNumber::mask - 5U};
    ReceiveBuffer buffer {initial, 7};
    const std::array<std::byte, 1> payload {std::byte {'x'}};
    std::array<std::byte, 1> output {};
    for (std::uint32_t i = 0; i < 3; ++i) {
        REQUIRE(buffer.insert(data_packet(
            initial.advanced(i), 1, MessageBoundary::solo, payload)));
        REQUIRE(buffer.pop_message(output));
    }
    // Offset 3 crosses sequence zero. Offset 4 wraps the physical ring.
    const auto first = buffer.first_stored_sequence();
    REQUIRE_EQ(first, SequenceNumber {SequenceNumber::mask - 2U});
    buffer.mark_gap({first.next(), first.next()}, 101U);
    buffer.mark_gap({first.advanced(3), first.advanced(4)}, 100U);

    auto cursor = initial;
    std::size_t remaining = 0;
    REQUIRE(!buffer.next_expired_gap(100U, cursor, remaining));
    REQUIRE_EQ(cursor, first);
    REQUIRE_EQ(remaining, 0U);

    remaining = 3;
    REQUIRE(!buffer.next_expired_gap(100U, cursor, remaining));
    REQUIRE_EQ(cursor, SequenceNumber {0});
    REQUIRE_EQ(remaining, 0U);

    remaining = 1;
    REQUIRE_EQ(buffer.next_expired_gap(100U, cursor, remaining),
        std::optional<SequenceNumber> {SequenceNumber {0}});
    REQUIRE_EQ(cursor, SequenceNumber {1});
    REQUIRE_EQ(remaining, 0U);

    remaining = 5;
    REQUIRE_EQ(buffer.next_expired_gap(100U, cursor, remaining),
        std::optional<SequenceNumber> {SequenceNumber {1}});
    REQUIRE_EQ(cursor, SequenceNumber {2});
    REQUIRE_EQ(remaining, 4U);
    // The walk ends behind the last armed gap, here offset 4. The two slots
    // behind it cannot hold a deadline; they are not inspected and the
    // budget for them is kept.
    REQUIRE(!buffer.next_expired_gap(100U, cursor, remaining));
    REQUIRE_EQ(cursor, SequenceNumber {2});
    REQUIRE_EQ(remaining, 4U);
    REQUIRE(!buffer.next_expired_gap(100U, cursor, remaining));
    REQUIRE_EQ(cursor, SequenceNumber {2});
    REQUIRE_EQ(remaining, 4U);
}

TEST(receive_buffer_rejected_solo_cycle_has_no_stale_message_state)
{
    ReceiveBuffer buffer {SequenceNumber {SequenceNumber::mask - 100U}, 8192};
    const std::array<std::byte, 1> payload {std::byte {'r'}};
    for (std::uint32_t i = 0; i < 16384; ++i) {
        const auto sequence = buffer.first_stored_sequence();
        REQUIRE(buffer.insert(
            data_packet(sequence, i, MessageBoundary::solo, payload)));
        buffer.discard_message_payload(sequence);
        REQUIRE_EQ(buffer.occupied(), 0U);
        REQUIRE_EQ(buffer.first_stored_sequence(), sequence.next());
        REQUIRE(detail::ReceiveBufferTestAccess::rejections_empty(buffer));
    }
}

TEST(receive_buffer_rejected_message_index_is_bounded_and_recycles_across_gaps)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 1024};
    const std::array<std::byte, 1> payload {std::byte {'r'}};
    // Every other slot has a different rejected message. Distinct keys also
    // exercise long common prefixes, both trie branches, and duplicate counts.
    for (std::uint32_t i = 1; i < 1024; ++i) {
        const auto message = (i / 2U) * 2654435761U;
        REQUIRE(buffer.insert(data_packet(SequenceNumber {100U + i}, message,
            MessageBoundary::solo, payload)));
        buffer.discard_message_payload(SequenceNumber {100U + i});
    }
    for (std::uint32_t i = 0; i < 1024; ++i) {
        std::size_t inspected = 0;
        REQUIRE_EQ(detail::ReceiveBufferTestAccess::rejected(
                       buffer, i * 2654435761U, inspected),
            i < 512U);
        REQUIRE(inspected <= 33U);
    }
    auto copy = buffer;
    REQUIRE_EQ(buffer.drop_range({SequenceNumber {100}, SequenceNumber {1123}}),
        Error::none);
    REQUIRE(detail::ReceiveBufferTestAccess::rejections_empty(buffer));
    REQUIRE(!detail::ReceiveBufferTestAccess::rejections_empty(copy));
    for (std::uint32_t i = 0; i < 2048; ++i) {
        const auto sequence = buffer.first_stored_sequence();
        REQUIRE(buffer.insert(
            data_packet(sequence, i, MessageBoundary::solo, payload)));
        buffer.discard_message_payload(sequence);
        REQUIRE(detail::ReceiveBufferTestAccess::rejections_empty(buffer));
    }
    REQUIRE(copy.insert(data_packet(
        SequenceNumber {100}, 9000000U, MessageBoundary::solo, payload)));
    std::array<std::byte, 1> output {};
    REQUIRE(copy.pop_message(output));
    REQUIRE_EQ(copy.occupied(), 0U);
    REQUIRE(detail::ReceiveBufferTestAccess::rejections_empty(copy));
}

TEST(receive_buffer_rejection_timestamp_refresh_skips_sparse_ring_gaps)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 8192};
    const std::array<std::byte, 1> payload {std::byte {'r'}};
    REQUIRE(buffer.insert(
        data_packet(SequenceNumber {8291}, 2, MessageBoundary::solo, payload)));
    for (std::uint32_t i = 0; i < 8191; ++i) {
        REQUIRE(buffer.insert(data_packet(
            SequenceNumber {100 + i}, 1, MessageBoundary::solo, payload)));
        buffer.discard_message_payload(SequenceNumber {100 + i});
        std::size_t inspected = 0;
        detail::ReceiveBufferTestAccess::timestamp_bounds(buffer, inspected);
        REQUIRE(inspected <= 20U);
    }
    REQUIRE_EQ(buffer.occupied(), 1U);
    REQUIRE(buffer.has_complete_message());
}

TEST(
    receive_buffer_discard_before_clears_gap_deadlines_and_stale_discarding_message)
{
    ReceiveBuffer buffer {SequenceNumber {100}, 8};
    const std::array<std::byte, 1> payload {std::byte {'m'}};

    // Arm gap deadlines and verify both partial and full-window discard_before
    // clear armed_gap_deadlines_ so future wraps still expire sensor gaps.
    buffer.mark_gap({SequenceNumber {100}, SequenceNumber {103}}, 500U);
    REQUIRE_EQ(
        detail::ReceiveBufferTestAccess::armed_gap_deadlines(buffer), 4U);
    REQUIRE_EQ(buffer.discard_before(SequenceNumber {102}), Error::none);
    REQUIRE_EQ(
        detail::ReceiveBufferTestAccess::armed_gap_deadlines(buffer), 2U);
    REQUIRE_EQ(buffer.next_gap_deadline(), std::optional<std::uint64_t> {500U});

    REQUIRE_EQ(buffer.discard_before(SequenceNumber {120}), Error::none);
    REQUIRE_EQ(
        detail::ReceiveBufferTestAccess::armed_gap_deadlines(buffer), 0U);
    REQUIRE(!buffer.next_gap_deadline().has_value());

    // Advance across more than half the sequence space via bounded steps and
    // confirm a newly marked gap is not masked by stale armed_gap_end_ state.
    for (unsigned step = 0; step < 3; ++step) {
        const auto next = buffer.first_stored_sequence().advanced(
            SequenceNumber::half_range - 10U);
        REQUIRE_EQ(buffer.discard_before(next), Error::none);
    }
    const auto wrapped_head = buffer.first_stored_sequence();
    buffer.mark_gap({wrapped_head, wrapped_head}, 900U);
    REQUIRE_EQ(buffer.next_gap_deadline(), std::optional<std::uint64_t> {900U});
    REQUIRE_EQ(buffer.next_expired_gap(900U),
        std::optional<SequenceNumber> {wrapped_head});
    REQUIRE_EQ(buffer.discard_before(wrapped_head.next()), Error::none);
    REQUIRE_EQ(
        detail::ReceiveBufferTestAccess::armed_gap_deadlines(buffer), 0U);

    // Start discarding a multi-packet rejected message so discarding_message_
    // is active. Dropping a middle fragment must keep discarding_message_
    // armed so a trailing fragment cannot land as an orphan at the head.
    const auto base = buffer.first_stored_sequence();
    REQUIRE(
        buffer.insert(data_packet(base, 77, MessageBoundary::first, payload)));
    buffer.discard_message_payload(base);
    REQUIRE_EQ(detail::ReceiveBufferTestAccess::discarding_message(buffer),
        std::optional<std::uint32_t> {77U});
    REQUIRE_EQ(buffer.drop_range({base.next(), base.next()}), Error::none);
    REQUIRE_EQ(detail::ReceiveBufferTestAccess::discarding_message(buffer),
        std::optional<std::uint32_t> {77U});
    REQUIRE(buffer.insert(
        data_packet(base.advanced(2), 77, MessageBoundary::last, payload)));
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.first_stored_sequence(), base.advanced(3));
    REQUIRE(!detail::ReceiveBufferTestAccess::discarding_message(buffer)
            .has_value());
    REQUIRE(buffer.insert(
        data_packet(base.advanced(3), 78, MessageBoundary::solo, payload)));
    std::array<std::byte, 4> delivered {};
    const auto msg78 = buffer.pop_message(delivered);
    REQUIRE(msg78);
    REQUIRE_EQ(msg78.message_number, 78U);

    // Partial discard_before also keeps discarding_message_ armed for any
    // in-window trailing fragment, while full-window discard_before and new
    // solo/first message starts clear stale discarding_message_ state.
    const auto partial_base = buffer.first_stored_sequence();
    REQUIRE(buffer.insert(
        data_packet(partial_base, 85, MessageBoundary::first, payload)));
    buffer.discard_message_payload(partial_base);
    REQUIRE_EQ(buffer.discard_before(partial_base.advanced(2)), Error::none);
    REQUIRE_EQ(detail::ReceiveBufferTestAccess::discarding_message(buffer),
        std::optional<std::uint32_t> {85U});
    REQUIRE(buffer.insert(data_packet(
        partial_base.advanced(2), 85, MessageBoundary::last, payload)));
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE(!detail::ReceiveBufferTestAccess::discarding_message(buffer)
            .has_value());

    const auto next_base = buffer.first_stored_sequence();
    REQUIRE(buffer.insert(
        data_packet(next_base, 88, MessageBoundary::first, payload)));
    buffer.discard_message_payload(next_base);
    REQUIRE_EQ(detail::ReceiveBufferTestAccess::discarding_message(buffer),
        std::optional<std::uint32_t> {88U});
    REQUIRE_EQ(buffer.discard_before(
                   buffer.first_stored_sequence().advanced(buffer.capacity())),
        Error::none);
    REQUIRE(!detail::ReceiveBufferTestAccess::discarding_message(buffer)
            .has_value());

    const auto wrap_msg_base = buffer.first_stored_sequence();
    REQUIRE(buffer.insert(
        data_packet(wrap_msg_base, 99, MessageBoundary::first, payload)));
    buffer.discard_message_payload(wrap_msg_base);
    REQUIRE_EQ(buffer.drop_range({wrap_msg_base.next(), wrap_msg_base.next()}),
        Error::none);
    REQUIRE(buffer.insert(data_packet(
        wrap_msg_base.advanced(2), 99, MessageBoundary::solo, payload)));
    const auto msg99 = buffer.pop_message(delivered);
    REQUIRE(msg99);
    REQUIRE_EQ(msg99.message_number, 99U);

    // If the last fragment of a rejected message is already buffered beyond a
    // gap when discard_before advances up to that fragment, trimming that
    // fragment must not leave next_ack_sequence_ behind first_stored_sequence_,
    // and the next ordinary DATA packet must advance the cumulative ACK.
    const auto buffered_tail_base = buffer.first_stored_sequence();
    REQUIRE(buffer.insert(
        data_packet(buffered_tail_base, 105, MessageBoundary::first, payload)));
    buffer.discard_message_payload(buffered_tail_base);
    REQUIRE(buffer.insert(data_packet(
        buffered_tail_base.advanced(2), 105, MessageBoundary::last, payload)));
    REQUIRE_EQ(buffer.next_ack_sequence(), buffered_tail_base.next());
    REQUIRE_EQ(
        buffer.discard_before(buffered_tail_base.advanced(2)), Error::none);
    REQUIRE_EQ(buffer.occupied(), 0U);
    REQUIRE_EQ(buffer.first_stored_sequence(), buffered_tail_base.advanced(3));
    REQUIRE_EQ(buffer.next_ack_sequence(), buffered_tail_base.advanced(3));
    REQUIRE(!detail::ReceiveBufferTestAccess::discarding_message(buffer)
            .has_value());

    const auto next_insert = buffer.insert(data_packet(
        buffered_tail_base.advanced(3), 106, MessageBoundary::solo, payload));
    REQUIRE(next_insert);
    REQUIRE_EQ(next_insert.status, ReceiveStatus::accepted_in_order);
    REQUIRE_EQ(next_insert.contiguous_advance, 1U);
    REQUIRE_EQ(buffer.next_ack_sequence(), buffered_tail_base.advanced(4));
    const auto msg106 = buffer.pop_message(delivered);
    REQUIRE(msg106);
    REQUIRE_EQ(msg106.message_number, 106U);
}

TEST(receive_buffer_peer_drop_from_mid_message_removes_earlier_fragments)
{
    // A reference sender whose message TTL expires while it retransmits a
    // later fragment requests a drop from that fragment to the end of the
    // message, naming the message number. The fragments already received
    // can never complete and must not block the messages behind them.
    const std::array<std::byte, 1> payload {std::byte {'m'}};
    const SequenceNumber initial {SequenceNumber::mask - 1U};
    ReceiveBuffer buffer {initial, 16};
    REQUIRE(buffer.insert(
        data_packet(initial, 7, MessageBoundary::first, payload)));
    REQUIRE(buffer.insert(data_packet(
        initial.advanced(1), 7, MessageBoundary::subsequent, payload)));
    // Fragments 2 and 3 of message 7 are lost; message 8 arrived complete.
    REQUIRE(buffer.insert(
        data_packet(initial.advanced(4), 8, MessageBoundary::solo, payload)));
    REQUIRE(!buffer.first_complete_message()
        || buffer.first_complete_message()->first_sequence
            == initial.advanced(4));

    std::size_t dropped = 0;
    REQUIRE_EQ(buffer.drop_peer_requested_range(
                   {initial.advanced(2), initial.advanced(3)}, 7, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 4U);
    REQUIRE_EQ(buffer.first_stored_sequence(), initial.advanced(4));
    REQUIRE_EQ(buffer.next_ack_sequence(), initial.advanced(5));
    std::array<std::byte, 4> output {};
    const auto popped = buffer.pop_message(output);
    REQUIRE(popped);
    REQUIRE_EQ(popped.message_number, 8U);
    REQUIRE_EQ(buffer.occupied(), 0U);

    // A different message number in front of the range is left alone, and so
    // is a range that starts on the first fragment.
    ReceiveBuffer other {SequenceNumber {100}, 16};
    REQUIRE(other.insert(
        data_packet(SequenceNumber {100}, 3, MessageBoundary::solo, payload)));
    REQUIRE(other.insert(
        data_packet(SequenceNumber {103}, 5, MessageBoundary::solo, payload)));
    REQUIRE_EQ(other.drop_peer_requested_range(
                   {SequenceNumber {101}, SequenceNumber {102}}, 4, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 2U);
    REQUIRE_EQ(other.first_stored_sequence(), SequenceNumber {100});
    REQUIRE_EQ(other.pop_message(output).message_number, 3U);
    REQUIRE_EQ(other.pop_message(output).message_number, 5U);

    // A message that completed before the request arrived is preserved whole,
    // even though the range names its tail.
    ReceiveBuffer complete {SequenceNumber {200}, 16};
    REQUIRE(complete.insert(
        data_packet(SequenceNumber {200}, 9, MessageBoundary::first, payload)));
    REQUIRE(complete.insert(
        data_packet(SequenceNumber {201}, 9, MessageBoundary::last, payload)));
    REQUIRE_EQ(complete.drop_peer_requested_range(
                   {SequenceNumber {201}, SequenceNumber {201}}, 9, &dropped),
        Error::none);
    REQUIRE_EQ(dropped, 0U);
    const auto kept = complete.pop_message(output);
    REQUIRE(kept);
    REQUIRE_EQ(kept.bytes_written, 2U);
}
