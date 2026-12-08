#include "test.hpp"

#include "robotweax/srt/packet.hpp"
#include "robotweax/srt/control.hpp"
#include "compat/group_registry.hpp"
#include "compat/readiness.hpp"
#include "compat/epoll.hpp"
#include "compat/socket_registry.hpp"
#include "srt/srt.h"

#include <array>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <future>
#include <memory>
#include <span>
#include <set>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#  include <unistd.h>
#endif

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

namespace {

UdpIoResult accept_datagram(
    std::span<const std::byte> bytes,
    Ipv4Endpoint,
    void*) noexcept
{
    return {.bytes_transferred = bytes.size()};
}

std::shared_ptr<ConnectionRuntime> attach_test_runtime(
    SRTSOCKET socket,
    Ipv4Endpoint peer,
    SequenceNumber initial_sequence,
    NegotiatedLiveOptions negotiated_options = {})
{
    const auto record = SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(accept_datagram, nullptr);
    auto runtime = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration{
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 700,
            .initial_sequence = initial_sequence,
            .flow_window_packets = 256,
            .options = record->native_options,
            .negotiated_options = negotiated_options,
            .origin = ConnectionRuntime::Clock::now(),
        });
    {
        std::lock_guard lock(record->mutex);
        record->channel = std::move(channel);
        record->runtime = runtime;
        record->peer_endpoint = peer;
        record->has_peer_endpoint = true;
        record->peer_protocol_socket_id = 700;
        record->connection_initial_sequence =
            initial_sequence.value();
        record->state = SRTS_CONNECTED;
    }
    ReadinessSignal::notify();
    return runtime;
}

PacketView single_packet(
    SequenceNumber sequence,
    std::uint32_t message_number,
    std::span<const std::byte> payload)
{
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = sequence;
    packet.data.boundary = MessageBoundary::solo;
    packet.data.in_order = true;
    packet.data.message_number = message_number;
    packet.data.timestamp = PacketTimestamp{
        static_cast<std::uint32_t>(message_number)};
    packet.data.destination_socket_id = 1;
    packet.payload = payload;
    return packet;
}

} // namespace

TEST(compat_epoll_lifecycle_flags_and_connection_events_match_contract)
{
    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);

    std::array<SRT_EPOLL_EVENT, 2> events{};
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPOLLEMPTY);

    REQUIRE_EQ(srt_epoll_set(eid, SRT_EPOLL_ENABLE_EMPTY), 0);
    REQUIRE_EQ(srt_epoll_set(eid, -1), SRT_EPOLL_ENABLE_EMPTY);
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        0);
    REQUIRE_EQ(srt_epoll_set(eid, 0), SRT_EPOLL_ENABLE_EMPTY);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const int watched = SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        0);

    const auto record = SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTING;
        record->connect_error = SRT_ENOSERVER;
    }
    ReadinessSignal::notify();
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].fd, socket);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_ERR);

    SRTSOCKET read_ready = SRT_INVALID_SOCK;
    int read_count = 1;
    SRTSOCKET write_ready = SRT_INVALID_SOCK;
    int write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(eid,
                   &read_ready, &read_count,
                   &write_ready, &write_count, 0,
                   nullptr, nullptr, nullptr, nullptr),
        2);
    REQUIRE_EQ(read_count, 1);
    REQUIRE_EQ(write_count, 1);
    REQUIRE_EQ(read_ready, socket);
    REQUIRE_EQ(write_ready, socket);

    REQUIRE_EQ(srt_epoll_clear_usocks(eid), 0);
    REQUIRE_EQ(srt_epoll_remove_usock(eid, socket), 0);
    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_epoll_release(eid), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPOLLID);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_reports_level_and_edge_triggered_message_readiness)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 10},
        .port = 9'000,
    };
    const SequenceNumber initial{4'000};
    const auto runtime =
        attach_test_runtime(socket, peer, initial);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    int watched = SRT_EPOLL_OUT;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);

    std::array<SRT_EPOLL_EVENT, 2> events {};
    REQUIRE_EQ(
        srt_epoll_uwait(eid, events.data(), static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_OUT);
    REQUIRE_EQ(
        srt_epoll_uwait(eid, events.data(), static_cast<int>(events.size()), 0),
        1);

    watched = SRT_EPOLL_IN | SRT_EPOLL_ET;
    REQUIRE_EQ(srt_epoll_update_usock(eid, socket, &watched), 0);
    const int second_eid = srt_epoll_create();
    REQUIRE(second_eid >= 0);
    REQUIRE_EQ(srt_epoll_add_usock(second_eid, socket, &watched), 0);
    REQUIRE_EQ(
        srt_epoll_uwait(eid, events.data(), static_cast<int>(events.size()), 0),
        0);
    REQUIRE_EQ(srt_epoll_uwait(second_eid, events.data(),
                   static_cast<int>(events.size()), 0),
        0);

    const std::array<std::byte, 4> first_payload {
        std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
    const PacketView first = single_packet(initial, 1, first_payload);
    runtime->process_packet(first, peer);
    REQUIRE_EQ(
        srt_epoll_uwait(eid, events.data(), static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_IN);
    REQUIRE_EQ(srt_epoll_uwait(second_eid, events.data(),
                   static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_IN);
    REQUIRE_EQ(
        srt_epoll_uwait(eid, events.data(), static_cast<int>(events.size()), 0),
        0);

    std::array<std::byte, 32> received {};
    REQUIRE_EQ(runtime->receive_message(received, false, -1).status,
        MessageIoStatus::success);

    const std::array<std::byte, 2> second_payload {
        std::byte {5}, std::byte {6}};
    const PacketView second = single_packet(initial.next(), 2, second_payload);
    runtime->process_packet(second, peer);
    REQUIRE_EQ(
        srt_epoll_uwait(eid, events.data(), static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_IN);
    REQUIRE_EQ(srt_epoll_uwait(second_eid, events.data(),
                   static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_IN);

    REQUIRE_EQ(srt_epoll_release(second_eid), 0);
    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_rearms_out_after_full_buffer_drains_before_wait)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const auto record = SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    REQUIRE_EQ(record->native_options.set(SocketOption::send_buffer_packets, 1),
        Error::none);
    const Ipv4Endpoint peer = Ipv4Endpoint::loopback(9'002);
    const SequenceNumber initial {5'000};
    const auto runtime = attach_test_runtime(socket, peer, initial);
    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched = SRT_EPOLL_OUT | SRT_EPOLL_ET;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);
    SRT_EPOLL_EVENT event {};
    REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 1);
    REQUIRE_EQ(event.events, SRT_EPOLL_OUT);
    REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 0);

    const std::array<std::byte, 1> payload {std::byte {'x'}};
    REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    REQUIRE(!runtime->writable());
    (void)runtime->poll();
    std::array<std::byte, 32> bytes {};
    const Acknowledgement acknowledgement {
        .kind = AcknowledgementKind::full,
        .acknowledgement_number = 1,
        .next_sequence = initial.next(),
        .available_receive_buffer_packets = 256,
    };
    const auto encoded = encode_acknowledgement_payload(acknowledgement, bytes);
    REQUIRE(encoded);
    const PacketView packet {
        .kind = PacketKind::control,
        .control =
            {
                .type = ControlType::acknowledgement,
                .type_specific = 1,
                .destination_socket_id = 1,
            },
        .payload = std::span {bytes}.first(encoded.bytes_written),
    };
    runtime->process_packet(packet, peer);
    REQUIRE(runtime->writable());
    REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 1);
    REQUIRE_EQ(event.events, SRT_EPOLL_OUT);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_rearms_out_after_message_exceeds_remaining_capacity)
{
    const SRTSOCKET socket = srt_create_socket();
    const auto record = SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    REQUIRE_EQ(record->native_options.set(SocketOption::send_buffer_packets, 4),
        Error::none);
    REQUIRE_EQ(
        record->native_options.set(SocketOption::maximum_payload_size, 1),
        Error::none);
    const auto peer = Ipv4Endpoint::loopback(9'002);
    const SequenceNumber initial {SequenceNumber::mask - 1U};
    const auto runtime = attach_test_runtime(socket, peer, initial);
    const int eid = srt_epoll_create();
    struct Cleanup {
        SRTSOCKET socket;
        int eid;
        ~Cleanup()
        {
            (void)srt_epoll_release(eid);
            (void)srt_close(socket);
        }
    } cleanup {socket, eid};
    const int watched = SRT_EPOLL_OUT | SRT_EPOLL_ET;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);
    SRT_EPOLL_EVENT event {};
    REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 1);
    const std::array<std::byte, 2> first {};
    const std::array<std::byte, 3> larger {};
    REQUIRE_EQ(runtime->queue_message(first, 0, true, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(runtime->queue_message(larger, 0, true, false, -1).status,
        MessageIoStatus::would_block);
    REQUIRE(runtime->writable());
    // Submit the first datagram before a cumulative ACK frees room for
    // the larger message. One queued packet remains unacknowledged.
    (void)runtime->poll();
    std::array<std::byte, 4> bytes {};
    const auto encoded = encode_acknowledgement_payload(
        {
            .kind = AcknowledgementKind::lite,
            .next_sequence = initial.next(),
        },
        bytes);
    REQUIRE(encoded);
    PacketView acknowledgement;
    acknowledgement.kind = PacketKind::control;
    acknowledgement.control.type = ControlType::acknowledgement;
    acknowledgement.payload = bytes;
    runtime->process_packet(acknowledgement, peer);
    REQUIRE_EQ(runtime->sender_buffer_status().packets, 1U);
    REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 1);
    REQUIRE_EQ(event.events, SRT_EPOLL_OUT);
    REQUIRE_EQ(srt_epoll_uwait(eid, &event, 1, 0), 0);
    REQUIRE_EQ(runtime->queue_message(larger, 0, true, false, -1).status,
        MessageIoStatus::success);
}

TEST(compat_readiness_options_share_epoll_and_buffer_state)
{
    const auto read_option = [](SRTSOCKET socket, SRT_SOCKOPT option) {
        std::int32_t value = -1;
        int size = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(socket, option, &value, &size), 0);
        REQUIRE_EQ(size, static_cast<int>(sizeof(value)));
        return value;
    };

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(read_option(socket, SRTO_EVENT), 0);
    REQUIRE_EQ(read_option(socket, SRTO_SNDDATA), 0);
    REQUIRE_EQ(read_option(socket, SRTO_RCVDATA), 0);

    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 11},
        .port = 9'001,
    };
    const SequenceNumber initial{5'000};
    const auto runtime = attach_test_runtime(socket, peer, initial);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    int watched = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);

    std::array<SRT_EPOLL_EVENT, 1> events{};
    REQUIRE_EQ(srt_epoll_uwait(eid, events.data(), 1, 0), 1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_OUT);
    REQUIRE_EQ(read_option(socket, SRTO_EVENT), SRT_EPOLL_OUT);

    const std::array<std::byte, 4> inbound{
        std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
    runtime->process_packet(single_packet(initial, 1, inbound), peer);
    REQUIRE_EQ(read_option(socket, SRTO_RCVDATA), 1);
    REQUIRE_EQ(read_option(socket, SRTO_EVENT),
        SRT_EPOLL_IN | SRT_EPOLL_OUT);
    REQUIRE_EQ(srt_epoll_uwait(eid, events.data(), 1, 0), 1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_IN | SRT_EPOLL_OUT);

    const std::array<std::byte, 3> outbound{
        std::byte{5}, std::byte{6}, std::byte{7}};
    const auto queued = runtime->queue_message(
        outbound, 0, true, false, -1);
    REQUIRE_EQ(queued.status, MessageIoStatus::success);
    REQUIRE_EQ(read_option(socket, SRTO_SNDDATA), 1);

    std::array<std::byte, 16> received{};
    REQUIRE_EQ(runtime->receive_message(received, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(read_option(socket, SRTO_RCVDATA), 0);
    REQUIRE_EQ(read_option(socket, SRTO_EVENT), SRT_EPOLL_OUT);

    std::int32_t replacement = 0;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_EVENT,
                   &replacement, static_cast<int>(sizeof(replacement))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_SNDDATA,
                   &replacement, static_cast<int>(sizeof(replacement))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVDATA,
                   &replacement, static_cast<int>(sizeof(replacement))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(group != SRT_INVALID_SOCK);
    int size = static_cast<int>(sizeof(replacement));
    REQUIRE_EQ(srt_getsockflag(
                   group, SRTO_EVENT, &replacement, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    size = static_cast<int>(sizeof(replacement));
    REQUIRE_EQ(srt_getsockflag(
                   group, SRTO_SNDDATA, &replacement, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    size = static_cast<int>(sizeof(replacement));
    REQUIRE_EQ(srt_getsockflag(
                   group, SRTO_RCVDATA, &replacement, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    const SRTSOCKET delayed = srt_create_socket();
    REQUIRE(delayed != SRT_INVALID_SOCK);
    const auto delayed_runtime = attach_test_runtime(
        delayed, peer, SequenceNumber{6'000},
        NegotiatedLiveOptions{
            .receive_tsbpd = true,
            .receive_delay_milliseconds = 1'000,
        });
    delayed_runtime->process_packet(
        single_packet(SequenceNumber{6'000}, 2, inbound), peer);
    REQUIRE_EQ(read_option(delayed, SRTO_RCVDATA), 1);
    REQUIRE_EQ(read_option(delayed, SRTO_EVENT), SRT_EPOLL_OUT);

    const SRTSOCKET file = srt_create_socket();
    REQUIRE(file != SRT_INVALID_SOCK);
    const std::int32_t file_type = SRTT_FILE;
    REQUIRE_EQ(srt_setsockflag(file, SRTO_TRANSTYPE,
                   &file_type, static_cast<int>(sizeof(file_type))),
        0);
    const linger no_linger{};
    REQUIRE_EQ(srt_setsockflag(file, SRTO_LINGER,
                   &no_linger, static_cast<int>(sizeof(no_linger))),
        0);
    const auto file_runtime = attach_test_runtime(
        file, peer, SequenceNumber{7'000});
    std::array<std::byte, 2'000> file_payload{};
    const auto file_queued = file_runtime->queue_stream(
        file_payload, false, -1);
    REQUIRE_EQ(file_queued.status, MessageIoStatus::success);
    REQUIRE_EQ(file_queued.bytes, file_payload.size());
    REQUIRE_EQ(read_option(file, SRTO_SNDDATA), 2);
    file_runtime->process_packet(
        single_packet(SequenceNumber{7'000}, 3, inbound), peer);
    REQUIRE_EQ(read_option(file, SRTO_RCVDATA), 1);
    REQUIRE_EQ(read_option(file, SRTO_EVENT),
        SRT_EPOLL_IN | SRT_EPOLL_OUT);

    runtime->mark_broken(0);
    REQUIRE_EQ(read_option(socket, SRTO_EVENT),
        SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR);

    REQUIRE_EQ(srt_close(group), 0);
    REQUIRE_EQ(srt_close(delayed), 0);
    REQUIRE_EQ(srt_close(file), 0);
    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_wakes_at_the_next_tsbpd_delivery_deadline)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const auto record =
        SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);

    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 12},
        .port = 9'002,
    };
    const SequenceNumber initial{6'000};
    const auto channel =
        std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        accept_datagram, nullptr);
    const auto origin =
        ConnectionRuntime::Clock::now();
    const auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 701,
            .initial_sequence = initial,
            .flow_window_packets = 256,
            .options = record->native_options,
            .negotiated_options =
                {
                    .receive_tsbpd = true,
                    .receive_delay_milliseconds = 100,
                },
            .origin = origin,
            .handshake_arrival_microseconds = 0,
            .peer_handshake_timestamp = PacketTimestamp {0},
        });
    {
        std::lock_guard lock(record->mutex);
        record->channel = channel;
        record->runtime = runtime;
        record->peer_endpoint = peer;
        record->has_peer_endpoint = true;
        record->peer_protocol_socket_id = 701;
        record->connection_initial_sequence =
            initial.value();
        record->state = SRTS_CONNECTED;
    }

    const std::array<std::byte, 1> payload{
        std::byte{'t'}};
    auto packet = single_packet(initial, 1, payload);
    const auto packet_time =
        std::chrono::duration_cast<std::chrono::microseconds>(
            ConnectionRuntime::Clock::now() - origin)
            .count();
    REQUIRE(packet_time >= 0);
    packet.data.timestamp =
        PacketTimestamp {static_cast<std::uint32_t>(packet_time)};
    runtime->process_packet(packet, peer);
    const auto expected_deadline = runtime->next_readable_deadline();
    REQUIRE(expected_deadline.has_value());

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched = SRT_EPOLL_IN;
    REQUIRE_EQ(srt_epoll_add_usock(
                   eid, socket, &watched),
        0);
    std::array<SRT_EPOLL_EVENT, 1> events{};
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(), 1, 500),
        1);
    const auto wait_completed = ConnectionRuntime::Clock::now();
    REQUIRE(wait_completed >= *expected_deadline);
    REQUIRE(
        wait_completed - *expected_deadline < std::chrono::milliseconds {250});
    REQUIRE_EQ(events[0].fd, socket);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_IN);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_reports_group_updates_once_and_only_through_uwait)
{
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    const SRTSOCKET first = srt_create_socket();
    const SRTSOCKET second = srt_create_socket();
    const SRTSOCKET third = srt_create_socket();
    REQUIRE(group != SRT_INVALID_SOCK);
    REQUIRE(first != SRT_INVALID_SOCK);
    REQUIRE(second != SRT_INVALID_SOCK);
    REQUIRE(third != SRT_INVALID_SOCK);

    sockaddr_storage peer{};
    peer.ss_family = AF_INET;
    std::uint64_t group_generation = 0;
    std::array<std::uint64_t, 3> member_generations{};
    const std::array<SRTSOCKET, 3> members{first, second, third};
    for (std::size_t index = 0; index < members.size(); ++index) {
        REQUIRE(GroupRegistry::instance().add_member(
            group, members[index], peer, 0U,
            static_cast<int>(index), group_generation,
            member_generations[index]));
        GroupRegistry::instance().update_member(
            group, group_generation, members[index],
            member_generations[index], SRTS_CONNECTED,
            SRT_SUCCESS);
    }
    GroupRegistry::instance().mark_opened(group, group_generation);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched = SRT_EPOLL_UPDATE;
    REQUIRE_EQ(srt_epoll_add_usock(eid, group, &watched), 0);
    std::array<SRT_EPOLL_EVENT, 2> events{};
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        0);

    GroupRegistry::instance().update_member(
        group, group_generation, first, member_generations[0],
        SRTS_BROKEN, SRT_ECONNLOST, true);
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].fd, group);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_UPDATE);
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        0);

    GroupRegistry::instance().update_member(
        group, group_generation, second, member_generations[1],
        SRTS_BROKEN, SRT_ECONNLOST, true);
    SRTSOCKET read_ready = SRT_INVALID_SOCK;
    int read_count = 1;
    SRTSOCKET write_ready = SRT_INVALID_SOCK;
    int write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(eid,
                   &read_ready, &read_count,
                   &write_ready, &write_count, 0,
                   nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(read_count, 0);
    REQUIRE_EQ(write_count, 0);
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_UPDATE);

    GroupRegistry::instance().update_member(
        group, group_generation, third, member_generations[2],
        SRTS_BROKEN, SRT_ECONNLOST, true);
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        0);

    // Closing a group with a previously observed update does not publish
    // a new UPDATE when its readiness record disappears.
    REQUIRE_EQ(srt_close(group), 0);
    REQUIRE_EQ(srt_epoll_uwait(eid, events.data(), 2, 0), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPOLLEMPTY);
    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_group_epoll_observes_runtime_break_without_state_polling)
{
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BACKUP);
    const SRTSOCKET first = srt_create_socket();
    const SRTSOCKET second = srt_create_socket();
    REQUIRE(group != SRT_INVALID_SOCK);
    REQUIRE(first != SRT_INVALID_SOCK);
    REQUIRE(second != SRT_INVALID_SOCK);
    const Ipv4Endpoint peer{
        .address = {203, 0, 113, 40},
        .port = 10'040,
    };
    const auto first_runtime =
        attach_test_runtime(first, peer, SequenceNumber{10'000});
    (void)attach_test_runtime(second, peer, SequenceNumber{10'000});

    sockaddr_storage peer_address{};
    peer_address.ss_family = AF_INET;
    std::uint64_t group_generation = 0;
    std::array<std::uint64_t, 2> member_generations{};
    const std::array<SRTSOCKET, 2> members{first, second};
    for (std::size_t index = 0; index < members.size(); ++index) {
        REQUIRE(GroupRegistry::instance().add_member(
            group, members[index], peer_address, 0U,
            static_cast<int>(index), group_generation,
            member_generations[index]));
        GroupRegistry::instance().update_member(
            group, group_generation, members[index],
            member_generations[index], SRTS_CONNECTED,
            SRT_SUCCESS);
        const auto socket =
            SocketRegistry::instance().find(members[index]);
        REQUIRE(socket != nullptr);
        std::lock_guard lock(socket->mutex);
        socket->group_id = group;
        socket->group_generation = group_generation;
        socket->member_generation = member_generations[index];
    }
    GroupRegistry::instance().mark_opened(group, group_generation);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched = SRT_EPOLL_UPDATE;
    REQUIRE_EQ(srt_epoll_add_usock(eid, group, &watched), 0);

    PacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id =
        static_cast<std::uint32_t>(first);
    const std::array<std::byte, 4> shutdown_padding {};
    shutdown.payload = shutdown_padding;
    first_runtime->process_packet(shutdown, peer);

    std::array<SRT_EPOLL_EVENT, 1> events{};
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].fd, group);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_UPDATE);
    REQUIRE_EQ(srt_getsockstate(first), SRTS_BROKEN);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(group), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_live_message_receive_enforces_the_maximum_payload_buffer)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 11},
        .port = 9'001,
    };
    const SequenceNumber initial{5'000};
    const auto runtime =
        attach_test_runtime(socket, peer, initial);
    const std::array payload{
        std::byte{'s'}, std::byte{'m'}, std::byte{'a'},
        std::byte{'l'}, std::byte{'l'}};

    runtime->process_packet(
        single_packet(initial, 1, payload), peer);
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recvmsg(socket, received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(payload.size()));
    REQUIRE(std::memcmp(received.data(), payload.data(),
                payload.size())
        == 0);

    runtime->process_packet(
        single_packet(initial.next(), 2, payload), peer);
    std::array<char, 64> too_small {};
    REQUIRE_EQ(srt_recvmsg(socket, too_small.data(),
                   static_cast<int>(too_small.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);

    received.fill(0);
    REQUIRE_EQ(srt_recvmsg(socket, received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(payload.size()));
    REQUIRE(std::memcmp(received.data(), payload.data(),
                payload.size())
        == 0);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_wait_wakes_on_runtime_events_and_release)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const Ipv4Endpoint peer{
        .address = {198, 51, 100, 20},
        .port = 10'000,
    };
    const SequenceNumber initial{8'000};
    const auto runtime =
        attach_test_runtime(socket, peer, initial);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched = SRT_EPOLL_IN;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);

    std::promise<void> waiting;
    auto entered = waiting.get_future();
    auto result = std::async(std::launch::async,
        [eid, &waiting] {
            std::array<SRT_EPOLL_EVENT, 1> events{};
            waiting.set_value();
            const int count = srt_epoll_uwait(
                eid, events.data(),
                static_cast<int>(events.size()), 1'000);
            return std::pair{count, events[0]};
        });
    entered.wait();

    const std::array<std::byte, 1> payload{std::byte{9}};
    const PacketView packet =
        single_packet(initial, 1, payload);
    runtime->process_packet(packet, peer);
    const auto wake_result = result.get();
    REQUIRE_EQ(wake_result.first, 1);
    REQUIRE_EQ(wake_result.second.fd, socket);
    REQUIRE_EQ(wake_result.second.events, SRT_EPOLL_IN);

    REQUIRE_EQ(srt_epoll_release(eid), 0);

    const int empty_eid = srt_epoll_create();
    REQUIRE(empty_eid >= 0);
    REQUIRE_EQ(srt_epoll_set(
                   empty_eid, SRT_EPOLL_ENABLE_EMPTY),
        0);
    std::promise<void> release_waiting;
    auto release_entered = release_waiting.get_future();
    auto release_result = std::async(std::launch::async,
        [empty_eid, &release_waiting] {
            std::array<SRT_EPOLL_EVENT, 1> events{};
            release_waiting.set_value();
            const int value = srt_epoll_uwait(
                empty_eid, events.data(),
                static_cast<int>(events.size()), -1);
            return std::pair{
                value, srt_getlasterror(nullptr)};
        });
    release_entered.wait();
    REQUIRE_EQ(srt_epoll_release(empty_eid), 0);
    const auto released = release_result.get();
    REQUIRE_EQ(released.first, SRT_ERROR);
    REQUIRE_EQ(released.second, SRT_EINVPOLLID);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_readiness_signal_wakes_all_registered_waiters)
{
    const std::uint64_t observed = ReadinessSignal::generation();
    const auto deadline =
        ReadinessSignal::Clock::now() + std::chrono::seconds {2};

    std::promise<void> first_entering;
    std::promise<void> second_entering;
    auto first_entered = first_entering.get_future();
    auto second_entered = second_entering.get_future();
    auto first =
        std::async(std::launch::async, [observed, deadline, &first_entering] {
            first_entering.set_value();
            ReadinessSignal::wait_until(observed, deadline);
        });
    auto second =
        std::async(std::launch::async, [observed, deadline, &second_entering] {
            second_entering.set_value();
            ReadinessSignal::wait_until(observed, deadline);
        });
    first_entered.wait();
    second_entered.wait();

    ReadinessSignal::notify();
    REQUIRE_EQ(
        first.wait_for(std::chrono::seconds {1}), std::future_status::ready);
    REQUIRE_EQ(
        second.wait_for(std::chrono::seconds {1}), std::future_status::ready);
    first.get();
    second.get();
}

TEST(compat_epoll_reports_peer_shutdown_as_a_broken_connection)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const Ipv4Endpoint peer{
        .address = {203, 0, 113, 25},
        .port = 10'025,
    };
    const auto runtime =
        attach_test_runtime(socket, peer, SequenceNumber{9'000});

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched =
        SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);

    PacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id =
        static_cast<std::uint32_t>(socket);
    const std::array<std::byte, 4> shutdown_padding {};
    shutdown.payload = shutdown_padding;
    runtime->process_packet(shutdown, peer);

    REQUIRE_EQ(srt_getsockstate(socket), SRTS_BROKEN);
    std::array<SRT_EPOLL_EVENT, 1> events{};
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        1);
    REQUIRE_EQ(events[0].fd, socket);
    REQUIRE_EQ(events[0].events, watched);

    std::array<char, 1'500> buffer{};
    REQUIRE_EQ(srt_recv(socket, buffer.data(),
                   static_cast<int>(buffer.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNLOST);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_drains_tsbpd_data_before_peer_shutdown_error)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const Ipv4Endpoint peer {
        .address = {203, 0, 113, 26},
        .port = 10'026,
    };
    const SequenceNumber initial {9'100};
    const auto runtime = attach_test_runtime(socket, peer, initial,
        NegotiatedLiveOptions {
            .receive_tsbpd = true,
            .receive_delay_milliseconds = 100,
        });

    const std::array<std::byte, 4> payload {
        std::byte {'t'}, std::byte {'a'}, std::byte {'i'}, std::byte {'l'}};
    runtime->process_packet(single_packet(initial, 1, payload), peer);

    PacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id = static_cast<std::uint32_t>(socket);
    const std::array<std::byte, 4> shutdown_padding {};
    shutdown.payload = shutdown_padding;
    runtime->process_packet(shutdown, peer);
    // SHUTDOWN may arrive after socket_readiness captures CONNECTED but before
    // it inspects the runtime. That stale snapshot must still drain TSBPD data.
    const auto stale_pending = connection_readiness(*runtime, false);
    REQUIRE_EQ(stale_pending.events & SRT_EPOLL_ERR, 0);
    REQUIRE(stale_pending.read_wakeup.has_value()
        || (stale_pending.events & SRT_EPOLL_IN) != 0);
    REQUIRE_EQ(srt_getsockstate(socket), SRTS_BROKEN);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);

    std::array<SRT_EPOLL_EVENT, 1> events {};
    REQUIRE_EQ(srt_epoll_uwait(eid, events.data(), 1, 0), 0);
    REQUIRE_EQ(srt_epoll_uwait(eid, events.data(), 1, 500), 1);
    REQUIRE_EQ(events[0].fd, socket);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_IN);

    const auto stale_ready = connection_readiness(*runtime, false);
    REQUIRE_EQ(stale_ready.events, SRT_EPOLL_IN);

    SRTSOCKET read_ready = SRT_INVALID_SOCK;
    int read_count = 1;
    SRTSOCKET write_ready = SRT_INVALID_SOCK;
    int write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(eid, &read_ready, &read_count, &write_ready,
                   &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        1);
    REQUIRE_EQ(read_count, 1);
    REQUIRE_EQ(write_count, 0);
    REQUIRE_EQ(read_ready, socket);

    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(
        srt_recvmsg(socket, received.data(), static_cast<int>(received.size())),
        static_cast<int>(payload.size()));
    REQUIRE(std::equal(payload.begin(), payload.end(),
        reinterpret_cast<const std::byte*>(received.data())));

    REQUIRE_EQ(srt_epoll_uwait(eid, events.data(), 1, 0), 1);
    REQUIRE_EQ(events[0].events, watched);
    REQUIRE_EQ(connection_readiness(*runtime, false).events, watched);
    REQUIRE_EQ(
        srt_recvmsg(socket, received.data(), static_cast<int>(received.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNLOST);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

#if !defined(_WIN32)
TEST(compat_epoll_wait_integrates_system_socket_readiness)
{
    std::array<int, 2> pipe_fds{};
    REQUIRE_EQ(pipe(pipe_fds.data()), 0);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    const int watched = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_ssock(eid, -1, &watched),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSETUP);
    REQUIRE_EQ(
        srt_epoll_add_ssock(eid, pipe_fds[0], &watched), 0);

    std::array<SYSSOCKET, 1> readable{};
    int readable_count = static_cast<int>(readable.size());
    REQUIRE_EQ(srt_epoll_wait(eid,
                   nullptr, nullptr, nullptr, nullptr, 0,
                   readable.data(), &readable_count,
                   nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(readable_count, 0);

    const char byte = 'x';
    REQUIRE_EQ(write(pipe_fds[1], &byte, 1), 1);
    readable[0] = -1;
    REQUIRE_EQ(srt_epoll_wait(eid, nullptr, nullptr, nullptr, nullptr, 100,
                   readable.data(), &readable_count, nullptr, nullptr),
        1);
    REQUIRE_EQ(readable_count, 0);
    REQUIRE_EQ(readable[0], -1);
    readable_count = static_cast<int>(readable.size());
    REQUIRE_EQ(srt_epoll_wait(eid,
                   nullptr, nullptr, nullptr, nullptr, 100,
                   readable.data(), &readable_count,
                   nullptr, nullptr),
        1);
    REQUIRE_EQ(readable_count, 1);
    REQUIRE_EQ(readable[0], pipe_fds[0]);

    std::array<SRT_EPOLL_EVENT, 1> events{};
    REQUIRE_EQ(srt_epoll_uwait(
                   eid, events.data(),
                   static_cast<int>(events.size()), 0),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(close(pipe_fds[0]), 0);
    REQUIRE_EQ(close(pipe_fds[1]), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}
#endif

namespace {
struct SparseEpollFixture {
    std::vector<SRTSOCKET> sockets;
    std::vector<int> polls;
    ~SparseEpollFixture()
    {
        for (auto poll : polls)
            (void)srt_epoll_release(poll);
        for (auto socket : sockets)
            (void)srt_close(socket);
        (void)srt_cleanup();
    }
    SRTSOCKET socket()
    {
        auto handle = srt_create_socket();
        REQUIRE(handle != SRT_INVALID_SOCK);
        sockets.push_back(handle);
        auto record = SocketRegistry::instance().find(handle);
        REQUIRE_EQ(
            record->native_options.set(SocketOption::send_buffer_packets, 8),
            Error::none);
        REQUIRE_EQ(
            record->native_options.set(SocketOption::receive_buffer_packets, 8),
            Error::none);
        return handle;
    }
    int poll()
    {
        auto id = srt_epoll_create();
        REQUIRE(id >= 0);
        polls.push_back(id);
        return id;
    }
};
}

TEST(compat_epoll_sparse_queries_only_changed_runtime_and_caches_idle_state)
{
    SparseEpollFixture fixture;
    const auto poll = fixture.poll();
    const auto other = fixture.poll();
    const int mask = SRT_EPOLL_IN;
    for (unsigned index = 0; index < 128; ++index) {
        const auto socket = fixture.socket();
        REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);
        REQUIRE_EQ(srt_epoll_add_usock(other, socket, &mask), 0);
    }
    const auto active = fixture.socket();
    const auto peer = Ipv4Endpoint::loopback(9000);
    const auto runtime =
        attach_test_runtime(active, peer, SequenceNumber {100});
    REQUIRE_EQ(srt_epoll_add_usock(poll, active, &mask), 0);
    SRT_EPOLL_EVENT event;
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
    REQUIRE_EQ(srt_epoll_uwait(other, &event, 1, 0), 0);
    const auto before = epoll_readiness_queries_for_testing(poll);
    const auto other_before = epoll_readiness_queries_for_testing(other);
    for (unsigned index = 0; index < 8; ++index)
        REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
    REQUIRE_EQ(epoll_readiness_queries_for_testing(poll), before);
    const std::array payload {std::byte {7}};
    runtime->process_packet(
        single_packet(SequenceNumber {100}, 1, payload), peer);
    // Repeated notifications for the same subscription coalesce into one query.
    for (unsigned index = 0; index < 8; ++index)
        ReadinessSignal::notify(*runtime->readiness_source());
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 1);
    REQUIRE_EQ(event.fd, active);
    REQUIRE_EQ(epoll_readiness_queries_for_testing(poll), before + 1);
    REQUIRE_EQ(srt_epoll_uwait(other, &event, 1, 0), 0);
    REQUIRE_EQ(epoll_readiness_queries_for_testing(other), other_before);
    std::array<std::byte, 1> received {};
    REQUIRE_EQ(runtime->receive_message(received, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
    REQUIRE_EQ(epoll_readiness_queries_for_testing(poll), before + 2);
    // Local mask changes do not invalidate unrelated subscriptions or pollers.
    const int output = SRT_EPOLL_OUT;
    REQUIRE_EQ(srt_epoll_update_usock(poll, active, &output), 0);
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 1);
    REQUIRE_EQ(srt_epoll_uwait(other, &event, 1, 0), 0);
    REQUIRE_EQ(epoll_readiness_queries_for_testing(other), other_before);
}

TEST(compat_epoll_racing_source_bind_sees_publication_or_wake)
{
    auto source = std::make_shared<ReadinessSource>();
    ReadinessObserver observer;
    ReadinessWatch watch {observer, 1, false};
    std::atomic_bool ready {false};
    std::barrier phase {2};
    constexpr unsigned rounds = 4096;
    std::thread producer([&] {
        for (unsigned round = 0; round < rounds; ++round) {
            phase.arrive_and_wait();
            ready.store(true, std::memory_order_release);
            ReadinessSignal::notify(*source);
            phase.arrive_and_wait();
        }
    });
    unsigned missed = 0;
    for (unsigned round = 0; round < rounds; ++round) {
        ready.store(false, std::memory_order_relaxed);
        const auto before = observer.arm_wait();
        phase.arrive_and_wait();
        (void)watch.bind(source);
        const bool seen = ready.load(std::memory_order_acquire);
        phase.arrive_and_wait();
        if (!seen && observer.generation() == before)
            ++missed;
        (void)watch.bind({});
    }
    producer.join();
    REQUIRE_EQ(missed, 0U);
}

TEST(compat_epoll_observers_target_waiters_and_preserve_legacy_broadcast)
{
    ReadinessObserver first, second;
    auto source = std::make_shared<ReadinessSource>();
    auto other_source = std::make_shared<ReadinessSource>();
    ReadinessWatch first_watch {first, 1, false},
        second_watch {second, 2, false};
    REQUIRE(first_watch.bind(source));
    REQUIRE(second_watch.bind(other_source));
    std::vector<SRTSOCKET> dirty;
    dirty.reserve(2);
    REQUIRE(first.take_changes(dirty));
    REQUIRE(second.take_changes(dirty));
    const auto observed_first = first.generation();
    const auto observed_second = second.generation();
    const auto legacy = ReadinessSignal::generation();
    auto waiting = std::async(std::launch::async, [&] {
        first.wait_until(observed_first,
            std::chrono::steady_clock::now() + std::chrono::seconds {2});
    });
    ReadinessSignal::notify(*source);
    REQUIRE_EQ(
        waiting.wait_for(std::chrono::seconds {1}), std::future_status::ready);
    waiting.get();
    REQUIRE(first.generation() != observed_first);
    REQUIRE_EQ(second.generation(), observed_second);
    REQUIRE(ReadinessSignal::generation() != legacy);
    REQUIRE(!first.take_changes(dirty));
    REQUIRE_EQ(dirty, std::vector<SRTSOCKET> {1});
    REQUIRE(!second.take_changes(dirty));
    REQUIRE(dirty.empty());
    ReadinessSignal::notify();
    REQUIRE(first.take_changes(dirty));
    REQUIRE(second.take_changes(dirty));

    // A member notifies its own source and its group's source in one call:
    // both bound watches become dirty, no observer is invalidated wholesale.
    ReadinessSignal::notify(*source, other_source.get());
    REQUIRE(!first.take_changes(dirty));
    REQUIRE_EQ(dirty, std::vector<SRTSOCKET> {1});
    REQUIRE(!second.take_changes(dirty));
    REQUIRE_EQ(dirty, std::vector<SRTSOCKET> {2});

    // Waking legacy waiters alone leaves every observer untouched.
    const auto quiet_first = first.generation();
    const auto quiet_second = second.generation();
    const auto before_waiters = ReadinessSignal::generation();
    ReadinessSignal::notify_waiters();
    REQUIRE(ReadinessSignal::generation() != before_waiters);
    REQUIRE_EQ(first.generation(), quiet_first);
    REQUIRE_EQ(second.generation(), quiet_second);
    REQUIRE(!first.take_changes(dirty));
    REQUIRE(dirty.empty());
}

TEST(compat_epoll_small_outputs_rotate_levels_and_preserve_pending_edges)
{
    for (bool edge : {false, true}) {
        for (bool legacy : {false, true}) {
            SparseEpollFixture fixture;
            auto poll = fixture.poll();
            const int mask = SRT_EPOLL_ERR | (edge ? SRT_EPOLL_ET : 0);
            std::set<SRTSOCKET> expected;
            for (unsigned index = 0; index < 3; ++index) {
                auto socket = fixture.socket();
                expected.insert(socket);
                REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);
                REQUIRE_EQ(srt_close(socket), 0);
            }
            // A closed socket is reported once, level or edge, and then
            // leaves the set.
            for (unsigned round = 0; round < 1U; ++round) {
                std::set<SRTSOCKET> seen;
                for (unsigned index = 0; index < 3; ++index) {
                    if (legacy) {
                        SRTSOCKET socket = SRT_INVALID_SOCK;
                        int count = 1;
                        // Like Haivision SRT 1.5.7, srt_epoll_wait counts
                        // every ready socket, also those beyond the array.
                        REQUIRE_EQ(
                            srt_epoll_wait(poll, &socket, &count, nullptr,
                                nullptr, 0, nullptr, nullptr, nullptr, nullptr),
                            static_cast<int>(3U - index));
                        REQUIRE_EQ(count, 1);
                        seen.insert(socket);
                    } else {
                        SRT_EPOLL_EVENT event;
                        REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 1);
                        seen.insert(event.fd);
                    }
                }
                REQUIRE_EQ(seen, expected);
            }
            SRT_EPOLL_EVENT event;
            REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPOLLEMPTY);
        }
    }
}

TEST(compat_epoll_reports_a_closed_socket_once_and_then_removes_it)
{
    SparseEpollFixture fixture;
    const auto poll = fixture.poll();
    REQUIRE_EQ(srt_epoll_set(poll, SRT_EPOLL_ENABLE_EMPTY), 0);
    std::array<SRT_EPOLL_EVENT, 4> events {};

    // Watching for errors: one report, then the subscription is gone and a
    // wait runs to its timeout instead of returning at once for ever.
    const auto watched_socket = fixture.socket();
    const int watched = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(poll, watched_socket, &watched), 0);
    REQUIRE_EQ(srt_epoll_uwait(poll, events.data(), 4, 0), 0);
    REQUIRE_EQ(srt_close(watched_socket), 0);
    REQUIRE_EQ(srt_epoll_uwait(poll, events.data(), 4, 0), 1);
    REQUIRE_EQ(events[0].fd, watched_socket);
    REQUIRE_EQ(events[0].events, SRT_EPOLL_ERR);
    const auto before = std::chrono::steady_clock::now();
    REQUIRE_EQ(srt_epoll_uwait(poll, events.data(), 4, 30), 0);
    REQUIRE(std::chrono::steady_clock::now() - before
        >= std::chrono::milliseconds(25));

    // Not watching for errors: nothing to report, removed all the same.
    const auto silent_socket = fixture.socket();
    const int silent = SRT_EPOLL_IN;
    REQUIRE_EQ(srt_epoll_add_usock(poll, silent_socket, &silent), 0);
    REQUIRE_EQ(srt_close(silent_socket), 0);
    REQUIRE_EQ(srt_epoll_uwait(poll, events.data(), 4, 0), 0);
    REQUIRE_EQ(srt_epoll_set(poll, 0), SRT_EPOLL_ENABLE_EMPTY);
    REQUIRE_EQ(srt_epoll_uwait(poll, events.data(), 4, 0), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPOLLEMPTY);

    // The legacy wait delivers the one report in its read and write sets.
    const auto legacy_socket = fixture.socket();
    REQUIRE_EQ(srt_epoll_add_usock(poll, legacy_socket, nullptr), 0);
    REQUIRE_EQ(srt_close(legacy_socket), 0);
    std::array<SRTSOCKET, 2> readable {};
    std::array<SRTSOCKET, 2> writable {};
    int read_count = 2;
    int write_count = 2;
    REQUIRE(srt_epoll_wait(poll, readable.data(), &read_count, writable.data(),
                &write_count, 0, nullptr, nullptr, nullptr, nullptr)
        > 0);
    REQUIRE_EQ(read_count, 1);
    REQUIRE_EQ(readable[0], legacy_socket);
    read_count = write_count = 2;
    REQUIRE_EQ(
        srt_epoll_wait(poll, readable.data(), &read_count, writable.data(),
            &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPOLLEMPTY);
}

TEST(compat_epoll_silent_close_checks_empty_in_the_same_wait)
{
    SparseEpollFixture fixture;
    const int poll = fixture.poll();
    const int watched = SRT_EPOLL_IN;
    for (const bool legacy : {false, true}) {
        const auto socket = fixture.socket();
        REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &watched), 0);
        REQUIRE_EQ(srt_close(socket), 0);
        if (legacy) {
            SRTSOCKET readable {};
            int count = 1;
            REQUIRE_EQ(srt_epoll_wait(poll, &readable, &count, nullptr, nullptr,
                           0, nullptr, nullptr, nullptr, nullptr),
                SRT_ERROR);
        } else {
            SRT_EPOLL_EVENT event {};
            REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), SRT_ERROR);
        }
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPOLLEMPTY);
    }
}

TEST(compat_epoll_subscription_churn_unlinks_queued_notifications)
{
    SparseEpollFixture fixture;
    const auto socket = fixture.socket();
    const auto runtime = attach_test_runtime(
        socket, Ipv4Endpoint::loopback(9000), SequenceNumber {100});
    const auto poll = fixture.poll();
    std::jthread notifier(
        [source = runtime->readiness_source()](std::stop_token stop) {
            while (!stop.stop_requested()) {
                ReadinessSignal::notify(*source);
                std::this_thread::yield();
            }
        });
    for (unsigned index = 0; index < 100; ++index) {
        const int mask = SRT_EPOLL_OUT | SRT_EPOLL_ET;
        REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);
        SRT_EPOLL_EVENT event;
        REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 1);
        REQUIRE_EQ(event.events, SRT_EPOLL_OUT);
        REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
        REQUIRE_EQ(srt_epoll_remove_usock(poll, socket), 0);
    }
    notifier.request_stop();
    notifier.join();
}

TEST(compat_epoll_deadline_heap_handles_multiple_deliveries_and_removal)
{
    SparseEpollFixture fixture;
    const auto poll = fixture.poll();
    const auto peer = Ipv4Endpoint::loopback(9000);
    const int mask = SRT_EPOLL_IN | SRT_EPOLL_ET;
    std::vector<std::shared_ptr<ConnectionRuntime>> runtimes;
    std::set<SRTSOCKET> expected;
    const std::array payload {std::byte {1}};
    for (unsigned index = 0; index < 6; ++index) {
        const auto socket = fixture.socket();
        auto runtime = attach_test_runtime(socket, peer, SequenceNumber {100},
            {.receive_tsbpd = true,
                .receive_delay_milliseconds =
                    static_cast<std::uint16_t>(100 + index * 15)});
        runtime->process_packet(
            single_packet(SequenceNumber {100}, 1, payload), peer);
        REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);
        expected.insert(socket);
        runtimes.push_back(std::move(runtime));
    }
    SRT_EPOLL_EVENT event;
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
    // Remove both the minimum deadline and an interior heap slot.
    REQUIRE_EQ(srt_epoll_remove_usock(poll, fixture.sockets[0]), 0);
    REQUIRE_EQ(srt_epoll_remove_usock(poll, fixture.sockets[3]), 0);
    expected.erase(fixture.sockets[0]);
    expected.erase(fixture.sockets[3]);
    std::set<SRTSOCKET> seen;
    for (unsigned index = 0; index < 4; ++index) {
        REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 1000), 1);
        seen.insert(event.fd);
    }
    REQUIRE_EQ(seen, expected);
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
}

TEST(compat_epoll_consumed_peer_error_clears_cached_write_readiness)
{
    SparseEpollFixture fixture;
    const auto socket = fixture.socket();
    const auto peer = Ipv4Endpoint::loopback(9000);
    const auto runtime =
        attach_test_runtime(socket, peer, SequenceNumber {100});
    const auto poll = fixture.poll();
    const int mask = SRT_EPOLL_OUT;
    REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);
    const std::array payload {std::byte {7}};
    for (unsigned index = 0; index < 8; ++index) {
        REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    SRT_EPOLL_EVENT event;
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
    PacketView error;
    error.kind = PacketKind::control;
    error.control.type = ControlType::peer_error;
    error.control.type_specific = SRT_EFILE;
    const std::array<std::byte, 4> padding {};
    error.payload = padding;
    runtime->process_packet(error, peer);
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 1);
    REQUIRE_EQ(event.events, SRT_EPOLL_OUT);
    REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::peer_error);
    REQUIRE_EQ(srt_epoll_uwait(poll, &event, 1, 0), 0);
}

TEST(compat_epoll_wait_counts_readiness_with_zero_capacity_outputs)
{
    SparseEpollFixture fixture;
    const int poll = fixture.poll();
    const auto socket = fixture.socket();
    const auto peer = Ipv4Endpoint::loopback(9'040);
    const auto runtime =
        attach_test_runtime(socket, peer, SequenceNumber {100});
    const std::array<std::byte, 1> payload {std::byte {1}};
    runtime->process_packet(
        single_packet(SequenceNumber {100}, 1, payload), peer);
    const int mask = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ET;
    REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);
    REQUIRE_EQ(srt_epoll_set(poll, SRT_EPOLL_ENABLE_OUTPUTCHECK), 0);

    SRTSOCKET read_fd = SRT_INVALID_SOCK;
    SRTSOCKET write_fd = SRT_INVALID_SOCK;
    int reads = 0;
    int writes = 0;
    // A pending wake bounds the unlimited wait if readiness is missed.
    REQUIRE_EQ(robotweax_srt_epoll_wake(poll), 0);
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &reads, &write_fd, &writes, -1,
                   nullptr, nullptr, nullptr, nullptr),
        2);
    REQUIRE_EQ(reads, 0);
    REQUIRE_EQ(writes, 0);
    REQUIRE_EQ(read_fd, SRT_INVALID_SOCK);
    REQUIRE_EQ(write_fd, SRT_INVALID_SOCK);

    reads = 1;
    writes = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &reads, &write_fd, &writes, 0,
                   nullptr, nullptr, nullptr, nullptr),
        2);
    REQUIRE_EQ(read_fd, socket);
    REQUIRE_EQ(write_fd, socket);
}

TEST(compat_epoll_wait_arguments_follow_the_reference)
{
    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    REQUIRE_EQ(srt_epoll_set(eid, SRT_EPOLL_ENABLE_EMPTY), 0);
    std::array<SRTSOCKET, 2> sockets {};
    const auto timed_out = [&](int result) {
        return result == SRT_ERROR && srt_getlasterror(nullptr) == SRT_ETIMEOUT;
    };

    // libsrt 1.5.7 ignores an output that lacks its array or its count.
    REQUIRE(timed_out(srt_epoll_wait(eid, sockets.data(), nullptr, nullptr,
        nullptr, 0, nullptr, nullptr, nullptr, nullptr)));
    int count = 2;
    REQUIRE(timed_out(srt_epoll_wait(eid, nullptr, &count, nullptr, nullptr, 0,
        nullptr, nullptr, nullptr, nullptr)));
    REQUIRE_EQ(count, 2);
    // A negative capacity holds nothing; it is not an argument error.
    count = -1;
    REQUIRE(timed_out(srt_epoll_wait(eid, sockets.data(), &count, nullptr,
        nullptr, 0, nullptr, nullptr, nullptr, nullptr)));

    // Without one complete output an unlimited wait is still refused.
    count = 2;
    REQUIRE_EQ(srt_epoll_wait(eid, nullptr, &count, sockets.data(), nullptr, -1,
                   nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    // Every negative timeout waits without limit; the pending wake ends it.
    REQUIRE_EQ(robotweax_srt_epoll_wake(eid), 0);
    REQUIRE(timed_out(srt_epoll_wait(eid, sockets.data(), &count, nullptr,
        nullptr, -5, nullptr, nullptr, nullptr, nullptr)));
    REQUIRE_EQ(robotweax_srt_epoll_wake(eid), 0);
    std::array<SRT_EPOLL_EVENT, 1> events {};
    REQUIRE_EQ(srt_epoll_uwait(eid, events.data(), 1, -5), 0);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
}

TEST(compat_epoll_wake_extension_ends_one_empty_wait_and_stays_pending)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    REQUIRE_EQ(robotweax_srt_epoll_wake(987'654), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPOLLID);

    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    REQUIRE_EQ(srt_epoll_set(eid, SRT_EPOLL_ENABLE_EMPTY), 0);
    std::array<SRT_EPOLL_EVENT, 1> events {};
    const auto uwait = [&](std::int64_t timeout) {
        return srt_epoll_uwait(
            eid, events.data(), static_cast<int>(events.size()), timeout);
    };

    // A blocked indefinite wait returns as a timeout would, without an error.
    {
        std::promise<void> waiting;
        auto entered = waiting.get_future();
        auto result = std::async(std::launch::async, [&] {
            waiting.set_value();
            return uwait(-1);
        });
        entered.wait();
        std::this_thread::sleep_for(20ms);
        const auto signalled = Clock::now();
        REQUIRE_EQ(robotweax_srt_epoll_wake(eid), 0);
        REQUIRE(result.wait_for(2s) == std::future_status::ready);
        REQUIRE_EQ(result.get(), 0);
        REQUIRE(Clock::now() - signalled < 1s);
    }

    // Sticky and coalescing: repeated wakes with no waiter end exactly one
    // later wait; the wait after that runs to its own timeout.
    REQUIRE_EQ(robotweax_srt_epoll_wake(eid), 0);
    REQUIRE_EQ(robotweax_srt_epoll_wake(eid), 0);
    auto started = Clock::now();
    REQUIRE_EQ(uwait(5'000), 0);
    REQUIRE(Clock::now() - started < 1s);
    started = Clock::now();
    REQUIRE_EQ(uwait(60), 0);
    REQUIRE(Clock::now() - started >= 50ms);

    // The separate-set form reports the same outcome as its own timeout.
    REQUIRE_EQ(robotweax_srt_epoll_wake(eid), 0);
    std::array<SRTSOCKET, 1> readable {};
    int readable_count = static_cast<int>(readable.size());
    started = Clock::now();
    REQUIRE_EQ(srt_epoll_wait(eid, readable.data(), &readable_count, nullptr,
                   nullptr, 5'000, nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE(Clock::now() - started < 1s);

    // Readiness is reported first and does not consume the pending wake.
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const Ipv4Endpoint peer {
        .address = {198, 51, 100, 21},
        .port = 10'001,
    };
    const SequenceNumber initial {9'000};
    const auto runtime = attach_test_runtime(socket, peer, initial);
    const int watched = SRT_EPOLL_IN;
    REQUIRE_EQ(srt_epoll_add_usock(eid, socket, &watched), 0);
    const std::array<std::byte, 1> payload {std::byte {7}};
    runtime->process_packet(single_packet(initial, 1, payload), peer);
    REQUIRE_EQ(robotweax_srt_epoll_wake(eid), 0);
    REQUIRE_EQ(uwait(5'000), 1);
    REQUIRE_EQ(events[0].fd, socket);
    REQUIRE_EQ(srt_epoll_remove_usock(eid, socket), 0);
    started = Clock::now();
    REQUIRE_EQ(uwait(5'000), 0);
    REQUIRE(Clock::now() - started < 1s);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(robotweax_srt_epoll_wake(eid), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPOLLID);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_epoll_legacy_wait_consumes_unrequested_direction_edges)
{
    SparseEpollFixture fixture;
    const int poll = fixture.poll();
    const Ipv4Endpoint peer = Ipv4Endpoint::loopback(9'040);
    const int mask = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ET;

    // 1. Socket with only OUT ready: a read-only srt_epoll_wait visits the
    // socket and clears the unrequested OUT edge per Haivision CEPoll::wait.
    const SRTSOCKET out_only = fixture.socket();
    const auto out_runtime =
        attach_test_runtime(out_only, peer, SequenceNumber {100});
    REQUIRE_EQ(srt_epoll_add_usock(poll, out_only, &mask), 0);

    SRTSOCKET read_fd = SRT_INVALID_SOCK;
    int read_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &read_count, nullptr, nullptr, 0,
                   nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(read_count, 0);

    SRTSOCKET write_fd = SRT_INVALID_SOCK;
    int write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, nullptr, nullptr, &write_fd, &write_count,
                   0, nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(write_count, 0);

    // An incoming data packet still delivers a fresh IN edge on the same socket.
    const std::array<std::byte, 1> payload {std::byte {0x11}};
    out_runtime->process_packet(
        single_packet(SequenceNumber {100}, 1, payload), peer);
    read_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &read_count, nullptr, nullptr, 0,
                   nullptr, nullptr, nullptr, nullptr),
        1);
    REQUIRE_EQ(read_count, 1);
    REQUIRE_EQ(read_fd, out_only);
    REQUIRE_EQ(srt_epoll_remove_usock(poll, out_only), 0);

    // 2. Socket with IN | OUT ready: write-only srt_epoll_wait delivers OUT
    // and clears the unrequested IN edge on that visited socket.
    const SRTSOCKET both_ready = fixture.socket();
    const auto both_runtime =
        attach_test_runtime(both_ready, peer, SequenceNumber {150});
    both_runtime->process_packet(
        single_packet(SequenceNumber {150}, 1, payload), peer);
    REQUIRE_EQ(srt_epoll_add_usock(poll, both_ready, &mask), 0);

    write_fd = SRT_INVALID_SOCK;
    write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, nullptr, nullptr, &write_fd, &write_count,
                   0, nullptr, nullptr, nullptr, nullptr),
        1);
    REQUIRE_EQ(write_count, 1);
    REQUIRE_EQ(write_fd, both_ready);

    read_fd = SRT_INVALID_SOCK;
    read_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &read_count, nullptr, nullptr, 0,
                   nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(srt_epoll_remove_usock(poll, both_ready), 0);

    // 3. A null fd-array paired with a non-null zero count (nullptr, &zero) is
    // accepted by valid_output() and still represents an unrequested direction
    // rather than a truncated requested array.
    const SRTSOCKET null_write_zero_count = fixture.socket();
    const auto null_write_runtime =
        attach_test_runtime(null_write_zero_count, peer, SequenceNumber {200});
    REQUIRE_EQ(srt_epoll_add_usock(poll, null_write_zero_count, &mask), 0);

    read_fd = SRT_INVALID_SOCK;
    read_count = 1;
    int zero_write = 0;
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &read_count, nullptr, &zero_write,
                   0, nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(read_count, 0);
    REQUIRE_EQ(zero_write, 0);

    write_fd = SRT_INVALID_SOCK;
    write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, nullptr, nullptr, &write_fd, &write_count,
                   0, nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(srt_epoll_remove_usock(poll, null_write_zero_count), 0);
    (void)null_write_runtime;

    const SRTSOCKET null_read_zero_count = fixture.socket();
    const auto null_read_runtime =
        attach_test_runtime(null_read_zero_count, peer, SequenceNumber {250});
    null_read_runtime->process_packet(
        single_packet(SequenceNumber {250}, 1, payload), peer);
    REQUIRE_EQ(srt_epoll_add_usock(poll, null_read_zero_count, &mask), 0);

    int zero_read = 0;
    write_fd = SRT_INVALID_SOCK;
    write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, nullptr, &zero_read, &write_fd,
                   &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        1);
    REQUIRE_EQ(zero_read, 0);
    REQUIRE_EQ(write_count, 1);
    REQUIRE_EQ(write_fd, null_read_zero_count);

    read_fd = SRT_INVALID_SOCK;
    read_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &read_count, nullptr, nullptr, 0,
                   nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
}

TEST(compat_epoll_wait_preserves_undelivered_edges_across_directions_and_caps)
{
    SparseEpollFixture fixture;
    const int poll = fixture.poll();
    const Ipv4Endpoint peer = Ipv4Endpoint::loopback(9'050);
    const int mask = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ET;
    const std::array<std::byte, 1> payload {std::byte {0x42}};

    // Case 1: Two ET sockets with IN | OUT ready and rnum == 1, writefds ==
    // nullptr. Socket 1 is visited (delivering IN and clearing its unrequested
    // OUT), while socket 2 is truncated by rnum == 1 and retains both IN and
    // OUT edges for the next wait.
    const SRTSOCKET first = fixture.socket();
    const SRTSOCKET second = fixture.socket();
    const auto first_runtime =
        attach_test_runtime(first, peer, SequenceNumber {300});
    const auto second_runtime =
        attach_test_runtime(second, peer, SequenceNumber {400});
    first_runtime->process_packet(
        single_packet(SequenceNumber {300}, 1, payload), peer);
    second_runtime->process_packet(
        single_packet(SequenceNumber {400}, 1, payload), peer);
    REQUIRE_EQ(srt_epoll_add_usock(poll, first, &mask), 0);
    REQUIRE_EQ(srt_epoll_add_usock(poll, second, &mask), 0);

    SRTSOCKET read_fd = SRT_INVALID_SOCK;
    int read_count = 1;
    // The result counts both ready IN events (as Haivision SRT 1.5.7 does);
    // only the written one is consumed.
    REQUIRE_EQ(srt_epoll_wait(poll, &read_fd, &read_count, nullptr, nullptr, 0,
                   nullptr, nullptr, nullptr, nullptr),
        2);
    REQUIRE_EQ(read_count, 1);
    const SRTSOCKET first_delivered = read_fd;
    const SRTSOCKET remaining = first_delivered == first ? second : first;

    SRTSOCKET next_read_fd = SRT_INVALID_SOCK;
    SRTSOCKET next_write_fd = SRT_INVALID_SOCK;
    read_count = 1;
    int write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, &next_read_fd, &read_count, &next_write_fd,
                   &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        2);
    REQUIRE_EQ(read_count, 1);
    REQUIRE_EQ(write_count, 1);
    REQUIRE_EQ(next_read_fd, remaining);
    REQUIRE_EQ(next_write_fd, remaining);

    read_count = 1;
    write_count = 1;
    REQUIRE_EQ(srt_epoll_wait(poll, &next_read_fd, &read_count, &next_write_fd,
                   &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(srt_epoll_remove_usock(poll, first), 0);
    REQUIRE_EQ(srt_epoll_remove_usock(poll, second), 0);

    // Case 2: Asymmetric truncation (rnum == 1, wnum == 2) when two ET sockets
    // both have IN | OUT ready. Both OUT edges are delivered, while the second
    // socket's truncated IN edge remains pending for the following wait.
    const SRTSOCKET third = fixture.socket();
    const SRTSOCKET fourth = fixture.socket();
    const auto third_runtime =
        attach_test_runtime(third, peer, SequenceNumber {500});
    const auto fourth_runtime =
        attach_test_runtime(fourth, peer, SequenceNumber {600});
    third_runtime->process_packet(
        single_packet(SequenceNumber {500}, 1, payload), peer);
    fourth_runtime->process_packet(
        single_packet(SequenceNumber {600}, 1, payload), peer);
    REQUIRE_EQ(srt_epoll_add_usock(poll, third, &mask), 0);
    REQUIRE_EQ(srt_epoll_add_usock(poll, fourth, &mask), 0);

    std::array<SRTSOCKET, 1> reads {SRT_INVALID_SOCK};
    std::array<SRTSOCKET, 2> writes {SRT_INVALID_SOCK, SRT_INVALID_SOCK};
    read_count = 1;
    write_count = 2;
    // Three entries are written; the truncated IN still counts.
    REQUIRE_EQ(srt_epoll_wait(poll, reads.data(), &read_count, writes.data(),
                   &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        4);
    REQUIRE_EQ(read_count, 1);
    REQUIRE_EQ(write_count, 2);
    REQUIRE_EQ((std::set<SRTSOCKET> {writes[0], writes[1]}),
        (std::set<SRTSOCKET> {third, fourth}));
    const SRTSOCKET truncated_in = reads[0] == third ? fourth : third;

    read_count = 1;
    write_count = 2;
    REQUIRE_EQ(srt_epoll_wait(poll, reads.data(), &read_count, writes.data(),
                   &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        1);
    REQUIRE_EQ(read_count, 1);
    REQUIRE_EQ(write_count, 0);
    REQUIRE_EQ(reads[0], truncated_in);

    read_count = 1;
    write_count = 2;
    REQUIRE_EQ(srt_epoll_wait(poll, reads.data(), &read_count, writes.data(),
                   &write_count, 0, nullptr, nullptr, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
}

TEST(compat_epoll_et_concurrent_drain_and_refill_never_drops_in_edge)
{
    SparseEpollFixture fixture;
    const int poll = fixture.poll();
    const SRTSOCKET socket = fixture.socket();
    const Ipv4Endpoint peer = Ipv4Endpoint::loopback(9'060);
    const auto runtime = attach_test_runtime(socket, peer, SequenceNumber {1});
    const int mask = SRT_EPOLL_IN | SRT_EPOLL_ET;
    REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);

    constexpr std::uint32_t rounds = 400;
    std::barrier sync(2);
    const std::array<std::byte, 4> payload {
        std::byte {0x5a}, std::byte {0x5b}, std::byte {0x5c}, std::byte {0x5d}};

    bool stop = false;
    MessageIoStatus drain_status = MessageIoStatus::would_block;
    std::thread drainer([&] {
        std::array<std::byte, 64> scratch {};
        for (;;) {
            sync.arrive_and_wait();
            if (stop)
                break;
            drain_status = runtime->receive_message(scratch, false, -1).status;
            // Typical ET drain loop polls once more to observe would-block.
            (void)runtime->receive_message(scratch, false, -1);
            sync.arrive_and_wait();
        }
    });

    std::uint32_t seq = 1;
    std::array<std::byte, 64> verify_scratch {};
    bool refill_edge_seen = true;
    bool refill_drained = true;
    for (std::uint32_t i = 0; i < rounds; ++i) {
        runtime->process_packet(
            single_packet(SequenceNumber {seq}, seq, payload), peer);
        ++seq;

        // Race epoll refresh/consume against concurrent final-item drain.
        sync.arrive_and_wait();
        SRT_EPOLL_EVENT race_event {};
        (void)srt_epoll_uwait(poll, &race_event, 1, 0);
        sync.arrive_and_wait();
        if (drain_status != MessageIoStatus::success)
            break;

        // A fresh arrival after the drain must always produce a new ET IN edge.
        runtime->process_packet(
            single_packet(SequenceNumber {seq}, seq, payload), peer);
        ++seq;

        SRT_EPOLL_EVENT refill_event {};
        const int ready = srt_epoll_uwait(poll, &refill_event, 1, 0);
        refill_edge_seen =
            ready == 1 && (refill_event.events & SRT_EPOLL_IN) != 0;
        refill_drained =
            runtime->receive_message(verify_scratch, false, -1).status
            == MessageIoStatus::success;
        if (!refill_edge_seen || !refill_drained)
            break;
    }
    stop = true;
    sync.arrive_and_wait();
    drainer.join();
    REQUIRE_EQ(drain_status, MessageIoStatus::success);
    REQUIRE(refill_edge_seen);
    REQUIRE(refill_drained);
}

TEST(compat_epoll_add_and_update_reject_a_closed_socket)
{
    SparseEpollFixture fixture;
    const auto poll = fixture.poll();
    const int mask = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    const auto closed = fixture.socket();
    REQUIRE_EQ(srt_close(closed), 0);
    // Haivision SRT 1.5.7 does not find a closed socket: SRT_EINVSOCK.
    REQUIRE_EQ(srt_epoll_add_usock(poll, closed, &mask), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_epoll_update_usock(poll, closed, &mask), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    const auto open = fixture.socket();
    REQUIRE_EQ(srt_epoll_add_usock(poll, open, &mask), 0);
    REQUIRE_EQ(srt_epoll_update_usock(poll, open, &mask), 0);
}

TEST(compat_epoll_wait_retains_the_truncated_error_direction)
{
    SparseEpollFixture fixture;
    for (const bool read_first : {true, false}) {
        const auto poll = fixture.poll();
        const auto socket = fixture.socket();
        const int mask = SRT_EPOLL_ERR | static_cast<int>(SRT_EPOLL_ET);
        REQUIRE_EQ(srt_epoll_add_usock(poll, socket, &mask), 0);
        REQUIRE_EQ(srt_close(socket), 0);

        SRTSOCKET read = SRT_INVALID_SOCK;
        SRTSOCKET write = SRT_INVALID_SOCK;
        int reads = read_first ? 1 : 0;
        int writes = read_first ? 0 : 1;
        REQUIRE_EQ(srt_epoll_wait(poll, &read, &reads, &write, &writes, 0,
                       nullptr, nullptr, nullptr, nullptr),
            2);
        REQUIRE_EQ(reads, read_first ? 1 : 0);
        REQUIRE_EQ(writes, read_first ? 0 : 1);
        REQUIRE_EQ(read_first ? read : write, socket);
        REQUIRE_EQ(read_first ? write : read, SRT_INVALID_SOCK);

        reads = 1;
        writes = 1;
        REQUIRE_EQ(srt_epoll_wait(poll, &read, &reads, &write, &writes, 0,
                       nullptr, nullptr, nullptr, nullptr),
            1);
        REQUIRE_EQ(reads, read_first ? 0 : 1);
        REQUIRE_EQ(writes, read_first ? 1 : 0);
        REQUIRE_EQ(read_first ? write : read, socket);
        REQUIRE_EQ(srt_epoll_wait(poll, &read, &reads, &write, &writes, 0,
                       nullptr, nullptr, nullptr, nullptr),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPOLLEMPTY);
    }
}
