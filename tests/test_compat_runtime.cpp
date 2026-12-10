#if defined(__APPLE__) && !defined(__APPLE_USE_RFC_3542)
#define __APPLE_USE_RFC_3542 1
#endif

#include "test.hpp"
#include "crypto_test_helpers.hpp"

#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/control.hpp"
#include "compat/readiness.hpp"
#include "compat/group_registry.hpp"
#include "compat/retransmission_budget.hpp"
#include "compat/transport_runtime.hpp"
#include "compat/runtime_work_executor.hpp"
#include "compat/socket_registry.hpp"
#include "compat/submillisecond_pacing_platform.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <cstddef>
#include <cstdint>
#include <future>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <semaphore>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <winsock2.h>
#else
#include <unistd.h>
#endif

#if defined(__APPLE__)
#include <TargetConditionals.h>
#include <net/if.h>
#include <sys/ioctl.h>
#endif

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

namespace {

struct InboxReadinessObserver {
    std::mutex mutex;
    std::condition_variable changed;
    std::size_t notifications = 0;
};

void record_inbox_readiness(void* context) noexcept
{
    auto& observer = *static_cast<InboxReadinessObserver*>(context);
    {
        std::lock_guard lock(observer.mutex);
        ++observer.notifications;
    }
    observer.changed.notify_all();
}

struct CapturedDatagrams {
    std::mutex mutex;
    std::vector<std::vector<std::byte>> values;
};

UdpIoResult capture_datagram(
    std::span<const std::byte> bytes,
    Ipv4Endpoint,
    void* context) noexcept
{
    auto& captured = *static_cast<CapturedDatagrams*>(context);
    try {
        std::lock_guard lock(captured.mutex);
        captured.values.emplace_back(bytes.begin(), bytes.end());
        return {.bytes_transferred = bytes.size()};
    } catch (...) {
        return {.error = Error::io_error};
    }
}

std::vector<std::vector<std::byte>> take_datagrams(
    CapturedDatagrams& captured)
{
    std::lock_guard lock(captured.mutex);
    std::vector<std::vector<std::byte>> values;
    values.swap(captured.values);
    return values;
}

void deliver(
    CapturedDatagrams& captured,
    ConnectionRuntime& destination,
    Ipv4Endpoint source)
{
    for (const auto& datagram : take_datagrams(captured)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        destination.process_packet(decoded.packet, source);
    }
}

std::uint64_t injected_now(void* context) noexcept
{
    return *static_cast<const std::uint64_t*>(context);
}

std::vector<std::byte> encrypt_fixture(
    CryptoSession& sender,
    SequenceNumber sequence,
    std::span<const std::byte> plaintext,
    EncryptionKey& key)
{
    std::vector<std::byte> ciphertext(plaintext.size());
    REQUIRE_EQ(sender.encrypt(
                   sequence, plaintext, ciphertext, key),
        Error::none);
    return ciphertext;
}

void exercise_gcm_fec_geometry(std::string_view filter,
    std::uint32_t source_count, std::span<const std::uint32_t> dropped_sources,
    std::size_t expected_filter_packets, std::size_t expected_supplied_packets,
    bool corrupt_parity = false, bool protect_parity = false,
    bool full_payload = false, bool acp1 = false, bool npd = false,
    std::size_t key_length = 32, bool reorder = false,
    CryptoMode mode = CryptoMode::aes_gcm, bool rotate = false)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 71},
        .port = 14'501,
    };
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 72},
        .port = 14'502,
    };

    const CryptoConfiguration crypto_configuration {
        .passphrase = "authenticated fec geometry fixture",
        .mode = mode,
        .enable_aes_gcm = true,
        .key_length = key_length,
        .refresh_rate_packets = rotate ? 5U : 64U,
        .preannouncement_packets = rotate ? 1U : 8U,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 64), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 64), Error::none);
    REQUIRE_EQ(options.set_packet_filter(filter), Error::none);
    if (acp1)
        REQUIRE_EQ(
            options.set(SocketOption::experimental_acp1, 1), Error::none);
    if (protect_parity) {
        REQUIRE_EQ(
            options.set(SocketOption::session_authentication, 1), Error::none);
        REQUIRE_EQ(
            sender_crypto->start_session_authentication(true,
                acp1 ? acp1_session_version : session_authentication_version),
            Error::none);
        REQUIRE_EQ(
            receiver_crypto->start_session_authentication(false,
                acp1 ? acp1_session_version : session_authentication_version),
            Error::none);
        REQUIRE_EQ(receiver_crypto->establish_session_authentication(
                       sender_crypto->session_authentication()->parameters(),
                       720, 710),
            Error::none);
        REQUIRE_EQ(sender_crypto->establish_session_authentication(
                       receiver_crypto->session_authentication()->parameters(),
                       710, 720),
            Error::none);
    }
    if (npd)
        REQUIRE_EQ(options.reserve_npd_prefix(true), Error::none);
    const bool sensor = options.packet_filter_configuration().sensor_profile();
#ifdef ENABLE_AEAD_API_PREVIEW
    REQUIRE_EQ(options.set(SocketOption::crypto_mode,
                   mode == CryptoMode::aes_gcm ? 2 : 1),
        Error::none);
#endif
    const auto payload_size = full_payload
        ? options.maximum_payload_size_limit(mode)
        : (npd ? 1316U : 1U);
    if (full_payload || npd)
        REQUIRE_EQ(options.set(SocketOption::maximum_payload_size,
                       static_cast<std::int64_t>(payload_size)),
            Error::none);
    const SequenceNumber initial {sensor ? SequenceNumber::mask - 1U : 900U};
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t sender_now = 1'500'000;
    std::uint64_t receiver_now = 1'500'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 720,
        .initial_sequence = initial,
        .flow_window_packets = 256,
        .npd_enabled = npd,
        .options = options,
        .negotiated_options =
            {
                .periodic_nak = !sensor,
                .retransmit_flag = !sensor,
            },
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 710,
        .initial_sequence = initial,
        .flow_window_packets = 256,
        .npd_enabled = npd,
        .options = options,
        .negotiated_options =
            {
                .periodic_nak = !sensor,
                .retransmit_flag = !sensor,
            },
        .origin = origin,
        .peer_idle_timeout_milliseconds = 5,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    const auto make_payload = [&](std::uint32_t index) {
        std::vector<std::byte> payload(payload_size,
            static_cast<std::byte>(static_cast<unsigned char>('A') + index));
        if (npd && !full_payload) {
            for (std::size_t unit = 0; unit < 7; ++unit) {
                const auto offset = unit * 188;
                payload[offset] = std::byte {0x47};
                if (unit == index % 7)
                    continue;
                std::fill_n(
                    payload.begin() + offset + 4, 184, std::byte {0xff});
                payload[offset + 1] = std::byte {0x1f};
                payload[offset + 2] = std::byte {0xff};
                payload[offset + 3] = std::byte {0x10};
            }
        }
        return payload;
    };
    for (std::uint32_t index = 0; index < source_count; ++index) {
        if (rotate && index == 4U) {
            REQUIRE_EQ(sender_crypto->packets_on_active_key(), 4U);
            REQUIRE_EQ(sender_crypto->prepare_rotation(), Error::none);
            REQUIRE(!sender_crypto->pending_key_material().empty());
            REQUIRE_EQ(receiver_crypto->accept_key_material(
                           sender_crypto->pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                           receiver_crypto->key_material_response(), false),
                Error::none);
        }
        const auto payload = make_payload(index);
        REQUIRE_EQ(sender.queue_message(payload, 0, false, false, -1).status,
            MessageIoStatus::success);
        if (rotate) {
            // Windows starts each pacing slot at its actual submission time.
            // Advance until this source was captured before announcing the
            // successor key; one poll need not drain DATA behind FEC parity.
            std::size_t captured_sources = 0;
            for (unsigned attempt = 0;
                attempt < 100U && captured_sources < index + 1U; ++attempt) {
                sender_now += 100U;
                (void)sender.poll();
                captured_sources = 0;
                std::lock_guard lock(sender_output.mutex);
                for (const auto& datagram : sender_output.values) {
                    const auto decoded = decode_packet(datagram);
                    REQUIRE(decoded);
                    if (decoded.packet.kind == PacketKind::data
                        && decoded.packet.data.message_number != 0U)
                        ++captured_sources;
                }
            }
            REQUIRE_EQ(captured_sources, index + 1U);
        }
    }
    if (rotate)
        REQUIRE_EQ(sender_crypto->active_sender_key(), EncryptionKey::even);
    for (std::size_t attempt = 0; attempt < 80U; ++attempt) {
        (void)sender.poll();
        sender_now += 10U;
    }
    REQUIRE(!sender.broken());

    std::vector<std::byte> last_parity;
    std::size_t source_packets = 0;
    std::size_t even_sources = 0, odd_sources = 0;
    std::size_t filter_packets = 0;
    auto datagrams = take_datagrams(sender_output);
    if (reorder) {
        // Swap adjacent DATA sources without moving parity or key material.
        for (std::size_t index = 1; index < datagrams.size(); ++index) {
            const auto previous = decode_packet(datagrams[index - 1]);
            const auto current = decode_packet(datagrams[index]);
            REQUIRE(previous);
            REQUIRE(current);
            if (previous.packet.kind == PacketKind::data
                && current.packet.kind == PacketKind::data
                && previous.packet.data.message_number != 0U
                && current.packet.data.message_number != 0U) {
                std::swap(datagrams[index - 1], datagrams[index]);
                ++index;
            }
        }
    }
    for (const auto& datagram : datagrams) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::data) {
            receiver.process_packet(decoded.packet, sender_endpoint);
            continue;
        }
        if (decoded.packet.data.message_number == 0U) {
            ++filter_packets;
            last_parity = datagram;
            if (protect_parity) {
                // Neither a bad MAC nor bare legacy parity may consume the
                // counter or touch decoder state before the genuine packet.
                auto corrupted = datagram;
                corrupted.back() ^= std::byte {1};
                const auto invalid = decode_packet(corrupted);
                REQUIRE(invalid);
                receiver.process_packet(invalid.packet, sender_endpoint);
                auto bare = decoded.packet;
                bare.payload = bare.payload.subspan(
                    8, bare.payload.size() - authenticated_fec_overhead);
                receiver.process_packet(bare, sender_endpoint);
            }
        } else {
            ++source_packets;
            if (decoded.packet.data.encryption_key == EncryptionKey::even)
                ++even_sources;
            if (decoded.packet.data.encryption_key == EncryptionKey::odd)
                ++odd_sources;
            REQUIRE_EQ(decoded.packet.payload.size(),
                (npd && !full_payload ? 188U : payload_size) + (npd ? 1U : 0U)
                    + (mode == CryptoMode::aes_gcm
                            ? srt_gcm_authentication_tag_size
                            : 0U));
            const std::uint32_t index =
                (decoded.packet.data.sequence.value() - initial.value())
                & SequenceNumber::mask;
            if (std::find(dropped_sources.begin(), dropped_sources.end(), index)
                != dropped_sources.end()) {
                continue;
            }
        }
        if (sensor && decoded.packet.data.message_number != 0U) {
            for (const auto offset :
                {11U, static_cast<unsigned>(packet_header_size),
                    static_cast<unsigned>(datagram.size() - 1U)}) {
                auto corrupted = datagram;
                corrupted[offset] ^= std::byte {1};
                const auto invalid = decode_packet(corrupted);
                REQUIRE(invalid);
                receiver.process_packet(invalid.packet, sender_endpoint);
            }
        }
        if (corrupt_parity && decoded.packet.data.message_number == 0U) {
            auto corrupted = datagram;
            corrupted[packet_header_size + fec_filter_header_size + 10U] ^=
                std::byte {1};
            const auto invalid = decode_packet(corrupted);
            REQUIRE(invalid);
            receiver.process_packet(invalid.packet, sender_endpoint);
        } else {
            receiver.process_packet(decoded.packet, sender_endpoint);
            if (protect_parity && decoded.packet.data.message_number == 0U)
                receiver.process_packet(decoded.packet, sender_endpoint);
            if (sensor && decoded.packet.data.message_number != 0U) {
                receiver.process_packet(decoded.packet, sender_endpoint);
            }
        }
        ++receiver_now;
    }
    REQUIRE_EQ(source_packets, source_count);
    if (rotate) {
        REQUIRE_EQ(even_sources, 4U);
        REQUIRE_EQ(odd_sources, 5U);
    }
    REQUIRE_EQ(filter_packets, expected_filter_packets);

    std::array<std::byte, maximum_data_payload_size> received_bytes {};
    std::vector<bool> delivered(source_count, false);
    const auto expected_messages =
        source_count - (corrupt_parity ? dropped_sources.size() : 0U);
    for (std::size_t index = 0; index < expected_messages; ++index) {
        const auto received =
            receiver.receive_message(received_bytes, false, -1);
        REQUIRE_EQ(received.status, MessageIoStatus::success);
        const auto offset = received.first_sequence.distance_from(initial);
        REQUIRE(
            offset >= 0 && static_cast<std::uint32_t>(offset) < source_count);
        REQUIRE(!delivered[offset]);
        delivered[offset] = true;
        REQUIRE_EQ(
            received.message_number, static_cast<std::uint32_t>(offset) + 1U);
        if (!sensor) {
            REQUIRE_EQ(static_cast<std::size_t>(offset), index);
        }
        REQUIRE_EQ(received.bytes, payload_size);
        const auto expected = make_payload(static_cast<std::uint32_t>(offset));
        REQUIRE(std::equal(
            expected.begin(), expected.end(), received_bytes.begin()));
    }
    REQUIRE_EQ(receiver.receive_message(received_bytes, false, -1).status,
        MessageIoStatus::would_block);
    if (npd) {
        const auto deleted = full_payload ? 0U : 6U * source_count;
        REQUIRE_EQ(sender.npd_statistics().deleted_units, deleted);
        REQUIRE_EQ(receiver.npd_statistics().restored_units, deleted);
        REQUIRE_EQ(receiver.npd_statistics().malformed_payloads, 0U);
    }
    const auto statistics = receiver.statistics(false, true);
    REQUIRE_EQ(statistics.total.receiver_filter_extra, expected_filter_packets);
    REQUIRE_EQ(
        statistics.total.receiver_filter_supply, expected_supplied_packets);
    REQUIRE_EQ(statistics.total.receiver_filter_loss, 0U);
    REQUIRE_EQ(statistics.total.receiver_undecryptable.packets,
        (sensor ? 3U * (source_count - dropped_sources.size())
                    + (corrupt_parity ? 1U : 0U)
                : 0U)
            + (protect_parity ? 3U * filter_packets : 0U));
    REQUIRE(!last_parity.empty());
    // Legacy CTR parity has no authentication and can refresh liveness.
    if (mode == CryptoMode::aes_ctr && !protect_parity)
        return;
    last_parity.back() ^= std::byte {1};
    const auto replay = decode_packet(last_parity);
    REQUIRE(replay);
    receiver_now += 5'110'001;
    receiver.process_packet(replay.packet, sender_endpoint);
    (void)receiver.poll();
    REQUIRE(receiver.broken());
}

} // namespace

TEST(npd_encrypted_fec_policy_key_sizes_and_reordering_matrix)
{
    constexpr std::array missing {0U};
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
#ifndef ENABLE_AEAD_API_PREVIEW
        if (mode == CryptoMode::aes_gcm)
            continue;
#endif
        for (const auto key_length : {16U, 24U, 32U}) {
            for (const auto policy : {"always", "onreq", "never"}) {
                for (const bool authenticated : {false, true}) {
                    for (const bool full_payload : {false, true}) {
                        const auto run = [&](std::string_view geometry,
                                             std::uint32_t sources,
                                             std::size_t parity) {
                            const auto filter = std::string {geometry} + policy;
                            exercise_gcm_fec_geometry(filter, sources, missing,
                                parity, 1U, false, authenticated, full_payload,
                                false, true, key_length, true, mode);
                        };
                        run("fec,cols:2,rows:1,arq:", 2U, 1U);
                        run("fec,cols:2,rows:-2,layout:even,arq:", 4U, 2U);
                        run("fec,cols:3,rows:3,layout:even,arq:", 9U, 6U);
                        const auto rotating_filter =
                            std::string {"fec,cols:3,rows:3,layout:even,arq:"}
                            + policy;
                        exercise_gcm_fec_geometry(rotating_filter, 9U, missing,
                            6U, 1U, false, authenticated, full_payload, false,
                            true, key_length, true, mode, true);
                    }
                }
            }
        }
    }
}

TEST(compat_runtime_injected_clock_initializes_keepalive_deadline)
{
    for (const auto origin_offset :
        {std::chrono::seconds {-10}, std::chrono::seconds {10}}) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        std::uint64_t now = 5'000;
        ConnectionRuntime runtime {{
            .channel = channel,
            .peer = {.address = {192, 0, 2, 42}, .port = 16'002},
            .peer_socket_id = 420,
            .initial_sequence = SequenceNumber {100},
            .origin = ConnectionRuntime::Clock::now() + origin_offset,
            .now_function = injected_now,
            .now_context = &now,
        }};
        (void)runtime.poll();
        REQUIRE(take_datagrams(output).empty());
        now += 999'999;
        (void)runtime.poll();
        REQUIRE(take_datagrams(output).empty());
        ++now;
        (void)runtime.poll();
        const auto packets = take_datagrams(output);
        REQUIRE_EQ(packets.size(), 1U);
        const auto packet = decode_packet(packets.front());
        REQUIRE(packet);
        REQUIRE_EQ(packet.packet.kind, PacketKind::control);
        REQUIRE_EQ(packet.packet.control.type, ControlType::keepalive);
    }
}

#ifdef ENABLE_AEAD_API_PREVIEW
TEST(compat_runtime_gcm_sensor_authenticates_fec_and_duplicate_data)
{
    const std::array<std::uint32_t, 1> missing {1};
    exercise_gcm_fec_geometry(
        "fec-sensor-v1,cols:4,rows:1,arq:never", 4, missing, 1, 1);
}
TEST(compat_runtime_gcm_sensor_rejects_corrupted_parity_reconstruction)
{
    const std::array<std::uint32_t, 1> missing {1};
    exercise_gcm_fec_geometry(
        "fec-sensor-v1,cols:4,rows:1,arq:never", 4, missing, 1, 0, true);
}
#endif

TEST(compat_handshake_inbox_is_bounded_ordered_and_closeable)
{
    HandshakeInbox inbox{2};
    HandshakeEnvelope first;
    first.message.packet.socket_id = 10;
    HandshakeEnvelope second;
    second.message.packet.socket_id = 20;
    REQUIRE(inbox.push(first));
    REQUIRE(inbox.push(second));
    REQUIRE(!inbox.push(first));

    HandshakeEnvelope received;
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds{0}),
        InboxPopStatus::received);
    REQUIRE_EQ(received.message.packet.socket_id, 10U);
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds{0}),
        InboxPopStatus::received);
    REQUIRE_EQ(received.message.packet.socket_id, 20U);
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds{0}),
        InboxPopStatus::timeout);
    inbox.close();
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds{0}),
        InboxPopStatus::closed);
}

TEST(compat_handshake_inbox_extracts_only_the_matching_connection)
{
    HandshakeInbox inbox {4};
    const Ipv4Endpoint first_peer {
        .address = {192, 0, 2, 1},
        .port = 10'001,
    };
    const Ipv4Endpoint second_peer {
        .address = {192, 0, 2, 2},
        .port = 10'002,
    };
    HandshakeEnvelope first;
    first.message.packet.socket_id = 10;
    first.peer = first_peer;
    HandshakeEnvelope matching;
    matching.message.packet.socket_id = 20;
    matching.peer = second_peer;
    HandshakeEnvelope last;
    last.message.packet.socket_id = 30;
    last.peer = first_peer;
    REQUIRE(inbox.push(first));
    REQUIRE(inbox.push(matching));
    REQUIRE(inbox.push(last));

    HandshakeEnvelope received;
    REQUIRE_EQ(inbox.pop_matching(received, second_peer, 20U),
        InboxPopStatus::received);
    REQUIRE_EQ(received.message.packet.socket_id, 20U);
    REQUIRE_EQ(inbox.pop_matching(received, second_peer, 30U),
        InboxPopStatus::timeout);
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds {0}),
        InboxPopStatus::received);
    REQUIRE_EQ(received.message.packet.socket_id, 10U);
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds {0}),
        InboxPopStatus::received);
    REQUIRE_EQ(received.message.packet.socket_id, 30U);
}

TEST(compat_handshake_inbox_bulk_extraction_bounds_full_duplicate_handoff)
{
    HandshakeInbox inbox {4096};
    HandshakeEnvelope duplicate;
    duplicate.peer = IpEndpoint::loopback(10'001);
    duplicate.message.packet.socket_id = 7;
    for (std::uint32_t index = 0; index < 4096; ++index) {
        duplicate.message.packet.syn_cookie = index;
        REQUIRE(inbox.push(duplicate));
    }
    std::vector<HandshakeEnvelope> output(256);
    const auto result = inbox.extract_matching(output, duplicate.peer, 7);
    REQUIRE_EQ(result.copied, 256U);
    REQUIRE_EQ(result.discarded, 3840U);
    REQUIRE_EQ(result.examined, 4096U);
    REQUIRE_EQ(result.moved, 0U);
    for (std::size_t index = 0; index < output.size(); ++index) {
        REQUIRE_EQ(output[index].message.packet.syn_cookie, index);
    }
    REQUIRE(!inbox.ready());
    REQUIRE(inbox.push(duplicate));
}

TEST(compat_handshake_inbox_bulk_extraction_preserves_wrapped_unrelated_order)
{
    HandshakeInbox inbox {8};
    const auto peer = IpEndpoint::loopback(10'001);
    HandshakeEnvelope entry;
    entry.peer = peer;
    entry.message.packet.socket_id = 7;
    for (unsigned index = 0; index < 5; ++index) {
        REQUIRE(inbox.push(entry));
    }
    for (unsigned index = 0; index < 5; ++index) {
        REQUIRE_EQ(inbox.pop_for(entry, std::chrono::milliseconds {0}),
            InboxPopStatus::received);
    }
    // The occupied range now crosses the ring's physical end. Endpoint and
    // socket identity must both match; all other entries keep their order.
    for (unsigned index = 0; index < 8; ++index) {
        entry.peer = index % 3 == 1 ? IpEndpoint::ipv6_loopback(10'001) : peer;
        entry.message.packet.socket_id = index % 3 == 2 ? 8 : 7;
        entry.message.packet.syn_cookie = index;
        REQUIRE(inbox.push(entry));
    }
    std::array<HandshakeEnvelope, 2> output;
    const auto result = inbox.extract_matching(output, peer, 7);
    REQUIRE_EQ(result.copied, 2U);
    REQUIRE_EQ(result.discarded, 1U);
    REQUIRE_EQ(result.examined, 8U);
    REQUIRE_EQ(result.moved, 5U);
    REQUIRE_EQ(output[0].message.packet.syn_cookie, 0U);
    REQUIRE_EQ(output[1].message.packet.syn_cookie, 3U);
    for (const auto index : {1U, 2U, 4U, 5U, 7U}) {
        REQUIRE_EQ(inbox.pop_for(entry, std::chrono::milliseconds {0}),
            InboxPopStatus::received);
        REQUIRE_EQ(entry.message.packet.syn_cookie, index);
    }
    REQUIRE(!inbox.ready());
    for (unsigned index = 0; index < 8; ++index) {
        REQUIRE(inbox.push(entry));
    }
    REQUIRE(!inbox.push(entry));
}

TEST(compat_handshake_inbox_bulk_extraction_handles_empty_output_and_close)
{
    HandshakeInbox inbox {4};
    HandshakeEnvelope entry;
    entry.peer = IpEndpoint::loopback(10'001);
    entry.message.packet.socket_id = 7;
    const auto empty = inbox.extract_matching({}, entry.peer, 7);
    REQUIRE_EQ(empty.examined, 0U);
    REQUIRE(inbox.push(entry));
    const auto unmatched = inbox.extract_matching({}, entry.peer, 8);
    REQUIRE_EQ(unmatched.copied, 0U);
    REQUIRE_EQ(unmatched.discarded, 0U);
    REQUIRE_EQ(unmatched.examined, 1U);
    REQUIRE_EQ(unmatched.moved, 0U);
    REQUIRE(inbox.ready());
    inbox.close();
    const auto removed = inbox.extract_matching({}, entry.peer, 7);
    REQUIRE_EQ(removed.copied, 0U);
    REQUIRE_EQ(removed.discarded, 1U);
    REQUIRE_EQ(removed.examined, 1U);
    REQUIRE_EQ(inbox.pop_for(entry, std::chrono::milliseconds {0}),
        InboxPopStatus::closed);
    REQUIRE(!inbox.push(entry));
}

TEST(compat_datagram_setup_inbox_is_bounded_ordered_and_closeable)
{
    DatagramInbox inbox{2};
    const std::array<std::byte, 3> first{
        std::byte{1}, std::byte{2}, std::byte{3}};
    const std::array<std::byte, 2> second{
        std::byte{4}, std::byte{5}};
    const Ipv4Endpoint first_peer{
        .address = {192, 0, 2, 1},
        .port = 10'001,
    };
    const Ipv4Endpoint second_peer{
        .address = {192, 0, 2, 2},
        .port = 10'002,
    };
    REQUIRE(inbox.push(first, first_peer));
    REQUIRE(inbox.push(second, second_peer));
    REQUIRE(!inbox.push(first, first_peer));

    DatagramEnvelope received;
    REQUIRE_EQ(inbox.pop_for(
                   received,
                   std::chrono::milliseconds{0}),
        InboxPopStatus::received);
    REQUIRE_EQ(received.size, first.size());
    REQUIRE_EQ(received.peer, first_peer);
    REQUIRE(std::equal(
        first.begin(), first.end(),
        received.bytes.begin()));

    REQUIRE_EQ(inbox.pop_for(
                   received,
                   std::chrono::milliseconds{0}),
        InboxPopStatus::received);
    REQUIRE_EQ(received.size, second.size());
    REQUIRE_EQ(received.peer, second_peer);
    REQUIRE(std::equal(
        second.begin(), second.end(),
        received.bytes.begin()));
    REQUIRE_EQ(inbox.pop_for(
                   received,
                   std::chrono::milliseconds{0}),
        InboxPopStatus::timeout);
    inbox.close();
    REQUIRE_EQ(inbox.pop_for(
                   received,
                   std::chrono::milliseconds{0}),
        InboxPopStatus::closed);
}

TEST(compat_datagram_inbox_notifies_one_weak_readiness_subscriber)
{
    DatagramInbox inbox {2};
    const auto observer = std::make_shared<InboxReadinessObserver>();
    REQUIRE(inbox.set_ready_handler(record_inbox_readiness, observer));
    REQUIRE(!inbox.set_ready_handler(record_inbox_readiness, observer));

    constexpr std::array<std::byte, 1> payload {std::byte {1}};
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 7},
        .port = 10'007,
    };
    REQUIRE(inbox.push(payload, peer));
    REQUIRE(inbox.push(payload, peer));
    {
        std::lock_guard lock(observer->mutex);
        REQUIRE_EQ(observer->notifications, 1U);
    }

    DatagramEnvelope received;
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds {0}),
        InboxPopStatus::received);
    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds {0}),
        InboxPopStatus::received);
    REQUIRE(inbox.push(payload, peer));
    {
        std::lock_guard lock(observer->mutex);
        REQUIRE_EQ(observer->notifications, 2U);
    }

    REQUIRE_EQ(inbox.pop_for(received, std::chrono::milliseconds {0}),
        InboxPopStatus::received);
    inbox.close();
    inbox.close();
    {
        std::lock_guard lock(observer->mutex);
        REQUIRE_EQ(observer->notifications, 3U);
    }
    inbox.clear_ready_handler();
    inbox.close();
    {
        std::lock_guard lock(observer->mutex);
        REQUIRE_EQ(observer->notifications, 3U);
    }
}

TEST(compat_datagram_inbox_reports_existing_readiness_when_subscribed)
{
    DatagramInbox inbox {1};
    constexpr std::array<std::byte, 1> payload {std::byte {2}};
    REQUIRE(inbox.push(payload, Ipv4Endpoint::loopback()));

    const auto observer = std::make_shared<InboxReadinessObserver>();
    REQUIRE(inbox.set_ready_handler(record_inbox_readiness, observer));
    std::lock_guard lock(observer->mutex);
    REQUIRE_EQ(observer->notifications, 1U);
}

TEST(compat_setup_route_factory_failure_preserves_queued_data_order)
{
    constexpr std::uint32_t local_socket_id = 100;
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 10},
        .port = 10'010,
    };
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const auto inbox = std::make_shared<DatagramInbox>(4);
    REQUIRE(channel->register_setup_inbox(
        local_socket_id, peer, inbox));

    constexpr std::array<std::byte, 2> first_payload{
        std::byte{'a'}, std::byte{'b'}};
    constexpr std::array<std::byte, 2> second_payload{
        std::byte{'c'}, std::byte{'d'}};
    const auto queue_packet = [&](SequenceNumber sequence,
                                  std::uint32_t message_number,
                                  std::span<const std::byte> payload) {
        MutablePacketView packet;
        packet.kind = PacketKind::data;
        packet.data.sequence = sequence;
        packet.data.message_number = message_number;
        packet.data.boundary = MessageBoundary::solo;
        packet.data.in_order = true;
        packet.data.destination_socket_id = local_socket_id;
        packet.payload = payload;
        std::array<std::byte, 64> datagram{};
        const auto encoded = encode_packet(packet, datagram);
        REQUIRE(encoded);
        REQUIRE(inbox->push(
            std::span{datagram}.first(encoded.bytes_written), peer));
    };
    queue_packet(SequenceNumber{500}, 1, first_payload);
    queue_packet(SequenceNumber{501}, 2, second_payload);

    SocketOptions options;
    ConnectionRuntime::Configuration configuration {
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 200,
        .initial_sequence = SequenceNumber {700},
        .peer_initial_sequence = SequenceNumber {500},
        .has_distinct_peer_initial_sequence = true,
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
    };

    bool factory_called = false;
    const auto empty_factory =
        [](void* context) -> std::shared_ptr<ConnectionRuntime> {
        *static_cast<bool*>(context) = true;
        return {};
    };
    REQUIRE(channel->promote_setup_connection(
                local_socket_id + 1, inbox, empty_factory, &factory_called)
        == nullptr);
    REQUIRE(
        channel->promote_setup_connection(local_socket_id,
            std::make_shared<DatagramInbox>(1), empty_factory, &factory_called)
        == nullptr);
    REQUIRE(!factory_called);
    REQUIRE(channel->promote_setup_connection(
                local_socket_id, inbox, nullptr, nullptr)
        == nullptr);
    REQUIRE(channel->promote_setup_connection(
                local_socket_id, inbox, empty_factory, &factory_called)
        == nullptr);
    REQUIRE(factory_called);

    bool allocation_failed = false;
    try {
        (void)channel->promote_setup_connection(
            local_socket_id, inbox,
            [](void*) -> std::shared_ptr<ConnectionRuntime> {
                throw std::bad_alloc {};
            },
            nullptr);
    } catch (const std::bad_alloc&) {
        allocation_failed = true;
    }
    REQUIRE(allocation_failed);
    const auto runtime = channel->promote_setup_connection(
        local_socket_id, inbox,
        [](void* context) {
            return std::make_shared<ConnectionRuntime>(std::move(
                *static_cast<ConnectionRuntime::Configuration*>(context)));
        },
        &configuration);
    REQUIRE(runtime != nullptr);
    DatagramEnvelope leftover;
    REQUIRE_EQ(inbox->pop_for(
                   leftover, std::chrono::milliseconds{0}),
        InboxPopStatus::timeout);

    std::array<std::byte, 8> received{};
    const auto first = runtime->receive_message(
        received, false, -1);
    REQUIRE_EQ(first.status, MessageIoStatus::success);
    REQUIRE_EQ(first.bytes, first_payload.size());
    REQUIRE(std::equal(first_payload.begin(), first_payload.end(),
        received.begin()));
    const auto second = runtime->receive_message(
        received, false, -1);
    REQUIRE_EQ(second.status, MessageIoStatus::success);
    REQUIRE_EQ(second.bytes, second_payload.size());
    REQUIRE(std::equal(second_payload.begin(), second_payload.end(),
        received.begin()));

    channel->unregister_connection(local_socket_id);
    runtime->close();
}

TEST(compat_listener_setup_route_uses_peer_socket_identity)
{
    constexpr std::uint32_t accepted_socket_id = 701U;
    constexpr std::uint32_t listener_socket_id = 501U;
    constexpr std::uint32_t caller_socket_id = 601U;
    const auto channel = std::make_shared<DatagramChannel>();
    REQUIRE(channel->socket.valid());
    REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
    const auto channel_endpoint = channel->socket.local_endpoint();
    REQUIRE(channel_endpoint);

    UdpSocket sender;
    REQUIRE(sender.valid());
    REQUIRE_EQ(sender.bind(IpEndpoint::loopback()), Error::none);
    const auto sender_endpoint = sender.local_endpoint();
    REQUIRE(sender_endpoint);

    const auto listener_inbox = std::make_shared<HandshakeInbox>(4);
    const auto setup_inbox = std::make_shared<DatagramInbox>(4);
    REQUIRE(channel->set_listener_inbox(listener_inbox));
    REQUIRE(channel->register_setup_inbox(accepted_socket_id,
        sender_endpoint.endpoint, setup_inbox, caller_socket_id));
    REQUIRE(channel->start());

    HandshakeAction repeated;
    repeated.kind = HandshakeActionKind::send;
    repeated.packet.version = handshake_version_5;
    repeated.packet.request = HandshakeRequest::conclusion;
    repeated.packet.socket_id = caller_socket_id;
    repeated.packet.syn_cookie = 0x1234'5678U;
    std::array<std::byte, 1'500> datagram {};
    auto encoded = encode_handshake_datagram(
        repeated, PacketTimestamp {42U}, listener_socket_id, datagram);
    REQUIRE(encoded);
    REQUIRE(sender.send_to(std::span {datagram}.first(encoded.bytes_written),
        channel_endpoint.endpoint));

    DatagramEnvelope routed;
    REQUIRE_EQ(setup_inbox->pop_for(routed, std::chrono::seconds {2}),
        InboxPopStatus::received);
    const auto decoded =
        decode_handshake_datagram(std::span {routed.bytes}.first(routed.size));
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.message.packet.socket_id, caller_socket_id);
    HandshakeEnvelope listener_received;
    REQUIRE_EQ(listener_inbox->pop_for(
                   listener_received, std::chrono::milliseconds {0}),
        InboxPopStatus::timeout);

    // Ambiguous peer identities must go to the listener, then become unique
    // again when one route disappears. A mismatched inbox cannot remove it.
    const auto other_setup = std::make_shared<DatagramInbox>(4);
    REQUIRE(channel->register_setup_inbox(accepted_socket_id + 1U,
        sender_endpoint.endpoint, other_setup, caller_socket_id));
    REQUIRE(!channel->register_setup_inbox(accepted_socket_id + 1U,
        sender_endpoint.endpoint, other_setup, caller_socket_id));
    REQUIRE(sender.send_to(std::span {datagram}.first(encoded.bytes_written),
        channel_endpoint.endpoint));
    REQUIRE_EQ(
        listener_inbox->pop_for(listener_received, std::chrono::seconds {2}),
        InboxPopStatus::received);
    channel->unregister_setup_inbox(accepted_socket_id + 1U, setup_inbox);
    REQUIRE(sender.send_to(std::span {datagram}.first(encoded.bytes_written),
        channel_endpoint.endpoint));
    REQUIRE_EQ(
        listener_inbox->pop_for(listener_received, std::chrono::seconds {2}),
        InboxPopStatus::received);
    channel->unregister_setup_inbox(accepted_socket_id + 1U, other_setup);
    REQUIRE(sender.send_to(std::span {datagram}.first(encoded.bytes_written),
        channel_endpoint.endpoint));
    REQUIRE_EQ(setup_inbox->pop_for(routed, std::chrono::seconds {2}),
        InboxPopStatus::received);

    repeated.packet.socket_id = caller_socket_id + 1U;
    encoded = encode_handshake_datagram(
        repeated, PacketTimestamp {43U}, listener_socket_id, datagram);
    REQUIRE(encoded);
    REQUIRE(sender.send_to(std::span {datagram}.first(encoded.bytes_written),
        channel_endpoint.endpoint));
    REQUIRE_EQ(
        listener_inbox->pop_for(listener_received, std::chrono::seconds {2}),
        InboxPopStatus::received);
    REQUIRE_EQ(
        listener_received.message.packet.socket_id, caller_socket_id + 1U);
    REQUIRE_EQ(setup_inbox->pop_for(routed, std::chrono::milliseconds {0}),
        InboxPopStatus::timeout);

    channel->unregister_setup_inbox(accepted_socket_id, setup_inbox);
    channel->clear_listener_inbox(listener_inbox);
}

TEST(compat_dispatcher_scheduler_starts_and_stops_without_network_traffic)
{
    auto channel = std::make_shared<DatagramChannel>();
    REQUIRE(channel->socket.valid());
    REQUIRE(channel->start());
    REQUIRE(channel->running());
    channel.reset();
}

namespace {
struct ChannelOwnerObservation {
    std::mutex mutex;
    std::condition_variable changed;
    std::thread::id application_thread = std::this_thread::get_id();
    std::thread::id worker;
    bool changed_worker = false;
};

std::uint64_t observe_channel_owner(void* context) noexcept
{
    auto& observation = *static_cast<ChannelOwnerObservation*>(context);
    const auto thread = std::this_thread::get_id();
    if (thread != observation.application_thread) {
        std::lock_guard lock(observation.mutex);
        if (observation.worker == std::thread::id {})
            observation.worker = thread;
        else if (observation.worker != thread)
            observation.changed_worker = true;
        observation.changed.notify_all();
    }
    return 0U;
}
} // namespace

TEST(compat_dispatcher_repeated_start_preserves_default_shard_distribution)
{
    REQUIRE_EQ(srt_startup(), 0);
    std::array<ChannelOwnerObservation, 8> observations;
    std::vector<std::shared_ptr<DatagramChannel>> channels;
    std::array<std::thread::id, 8> owners;
    bool all_observed = true;
    bool stable = true;
    for (std::size_t index = 0; index < observations.size(); ++index) {
        auto channel = std::make_shared<DatagramChannel>();
        REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = IpEndpoint::loopback(9),
                .peer_socket_id = 1U,
                .initial_sequence = SequenceNumber {1},
                .flow_window_packets = 32,
                .origin = ConnectionRuntime::Clock::now(),
                .now_function = observe_channel_owner,
                .now_context = &observations[index],
            });
        REQUIRE(channel->register_connection(
            static_cast<std::uint32_t>(index + 1U), runtime));
        REQUIRE(channel->start());
        // Caller setup and established-runtime installation both start the
        // same channel. The second call must not consume another placement.
        REQUIRE(channel->start());
        channels.push_back(channel);
        auto& observation = observations[index];
        std::unique_lock lock(observation.mutex);
        all_observed &=
            observation.changed.wait_for(lock, std::chrono::seconds {2}, [&] {
                return observation.worker != std::thread::id {};
            });
        owners[index] = observation.worker;
    }
    // Join the service workers before their observation contexts leave scope.
    REQUIRE_EQ(srt_cleanup(), 0);
    channels.clear();
    for (auto& observation : observations) {
        std::lock_guard lock(observation.mutex);
        stable &= !observation.changed_worker;
    }
    REQUIRE(all_observed);
    REQUIRE(stable);
    REQUIRE(owners[0] != owners[1]);
    for (std::size_t index = 2; index < owners.size(); ++index)
        REQUIRE_EQ(owners[index], owners[index % 2U]);
}

TEST(compat_dispatcher_rearms_a_timed_channel_for_send_work_notification)
{
    auto scheduler =
        std::make_shared<RuntimeScheduler>(RuntimeScheduler::Configuration {
            .shard_count = 1,
            .queue_capacity_per_shard = 8,
            .timer_capacity_per_shard = 8,
        });
    REQUIRE(scheduler->start());

    auto channel = std::make_shared<DatagramChannel>();
    channel->set_idle_wait_for_testing(std::chrono::milliseconds {5'000});
    REQUIRE(channel->start(scheduler, 0U));

    const auto idle_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    RuntimeScheduler::Snapshot idle = scheduler->snapshot();
    while (
        idle.timers != 1U && std::chrono::steady_clock::now() < idle_deadline) {
        std::this_thread::yield();
        idle = scheduler->snapshot();
    }
    REQUIRE_EQ(idle.timers, 1U);
    channel->notify_send_work();

    const auto wake_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds {100};
    RuntimeScheduler::Snapshot active = scheduler->snapshot();
    while ((active.timers_canceled == 0U || active.completed == idle.completed)
        && std::chrono::steady_clock::now() < wake_deadline) {
        std::this_thread::yield();
        active = scheduler->snapshot();
    }
    REQUIRE_EQ(active.timers_canceled, 1U);
    REQUIRE(active.completed > idle.completed);

    channel.reset();
    scheduler->stop();
}

TEST(compat_runtime_short_ttl_queue_wakes_timed_channel_when_flow_blocked)
{
    auto scheduler =
        std::make_shared<RuntimeScheduler>(RuntimeScheduler::Configuration {
            .shard_count = 1,
            .queue_capacity_per_shard = 8,
            .timer_capacity_per_shard = 8,
        });
    REQUIRE(scheduler->start());

    auto channel = std::make_shared<DatagramChannel>();
    REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
    channel->set_idle_wait_for_testing(std::chrono::milliseconds {5'000});
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    std::atomic<std::uint64_t> now {1'000'000U};
    const auto atomic_now = [](void* context) noexcept -> std::uint64_t {
        return static_cast<const std::atomic<std::uint64_t>*>(context)->load(
            std::memory_order_acquire);
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::too_late_packet_drop, 0), Error::none);
    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = {.address = {192, 0, 2, 22}, .port = 10'022},
            .peer_socket_id = 0x3402U,
            .initial_sequence = SequenceNumber {100U},
            .flow_window_packets = 1U,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .now_function = atomic_now,
            .now_context = &now,
        });
    REQUIRE(channel->register_connection(78U, runtime));
    REQUIRE(channel->start(scheduler, 0U));

    const std::array<std::byte, 4> payload {
        std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
    // Message 1 fills the 1-packet flow window; message 2 stays unsent with a
    // long TTL so has_ordinary_unsent() is already true when message 3 arrives.
    REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, 0, 5'000).status,
        MessageIoStatus::success);
    REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, 0, 5'000).status,
        MessageIoStatus::success);

    const auto parked_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    RuntimeScheduler::Snapshot parked {};
    while (std::chrono::steady_clock::now() < parked_deadline) {
        parked = scheduler->snapshot();
        std::size_t sent = 0;
        {
            std::lock_guard lock(output.mutex);
            sent = output.values.size();
        }
        if (sent >= 1U && parked.timers == 1U) {
            break;
        }
        std::this_thread::yield();
    }
    REQUIRE_EQ(parked.timers, 1U);

    // Enqueueing a shorter-TTL message advances next_sender_retirement_deadline
    // and must cancel the long timer to rearm the channel immediately.
    REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, 0, 20).status,
        MessageIoStatus::success);

    const auto wake_deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds {500};
    RuntimeScheduler::Snapshot woke = scheduler->snapshot();
    while ((woke.timers_canceled <= parked.timers_canceled
               || woke.completed <= parked.completed)
        && std::chrono::steady_clock::now() < wake_deadline) {
        std::this_thread::yield();
        woke = scheduler->snapshot();
    }
    REQUIRE(woke.timers_canceled > parked.timers_canceled);
    REQUIRE(woke.completed > parked.completed);

    channel->unregister_connection(78U);
    runtime.reset();
    channel.reset();
    scheduler->stop();
}

TEST(compat_dispatcher_many_channels_share_fixed_scheduler_shards)
{
    constexpr std::size_t channel_count = 64U;
    constexpr std::size_t shard_count = 2U;
    auto scheduler =
        std::make_shared<RuntimeScheduler>(RuntimeScheduler::Configuration {
            .shard_count = shard_count,
            .queue_capacity_per_shard = channel_count,
            .timer_capacity_per_shard = channel_count,
        });
    REQUIRE(scheduler->start());

    std::vector<std::shared_ptr<DatagramChannel>> channels;
    channels.reserve(channel_count);
    for (std::size_t index = 0; index < channel_count; ++index) {
        auto channel = std::make_shared<DatagramChannel>();
        REQUIRE(channel->socket.valid());
        REQUIRE(channel->start(scheduler, index));
        channels.push_back(std::move(channel));
    }

    const auto running_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    while (scheduler->snapshot().accepted < channel_count
        && std::chrono::steady_clock::now() < running_deadline) {
        std::this_thread::yield();
    }
    const RuntimeScheduler::Snapshot running = scheduler->snapshot();
    REQUIRE_EQ(running.shard_count, shard_count);
    REQUIRE(running.accepted >= channel_count);
    REQUIRE(running.executing <= shard_count);
    REQUIRE_EQ(running.rejected_full, 0U);
    for (const auto& channel : channels) {
        REQUIRE(channel->running());
    }

    channels.clear();
    const auto idle_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    RuntimeScheduler::Snapshot idle = scheduler->snapshot();
    while ((idle.queued != 0U || idle.timers != 0U || idle.executing != 0U)
        && std::chrono::steady_clock::now() < idle_deadline) {
        std::this_thread::yield();
        idle = scheduler->snapshot();
    }
    REQUIRE_EQ(idle.queued, 0U);
    REQUIRE_EQ(idle.timers, 0U);
    REQUIRE_EQ(idle.executing, 0U);
    scheduler->stop();
}

TEST(compat_channel_pacing_wait_excludes_time_spent_in_the_poll_slice)
{
    const auto channel = std::make_shared<DatagramChannel>();
    std::uint64_t now = 1'000;
    std::size_t sent = 0;
    struct SendClock {
        std::uint64_t* now;
        std::size_t* sent;
    } clock {&now, &sent};
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, IpEndpoint,
            void* context) noexcept -> UdpIoResult {
            auto& clock = *static_cast<SendClock*>(context);
            *clock.now += 400;
            ++*clock.sent;
            return {.bytes_transferred = bytes.size()};
        },
        &clock);
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_bandwidth_bytes_per_second, 16'000),
        Error::none);
    auto runtime = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.channel = channel,
            .peer = IpEndpoint::loopback(9'020),
            .peer_socket_id = 77,
            .initial_sequence = SequenceNumber {900},
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .now_function = injected_now,
            .now_context = &now});
    REQUIRE(channel->register_connection(77, runtime));
    const std::array<std::byte, 16> payload {};
    for (unsigned i = 0; i < 2; ++i) {
        REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, 0).status,
            MessageIoStatus::success);
    }
    const auto poll = channel->poll_connections_for_testing(
        std::nullopt,
        [](void* context) noexcept {
            return ConnectionRuntime::Clock::time_point {}
            + std::chrono::microseconds {*static_cast<std::uint64_t*>(context)};
        },
        &now);
    REQUIRE_EQ(sent, 1U);
    REQUIRE_EQ(now, 1'400U);
    REQUIRE(!poll.immediate_work);
    REQUIRE_EQ(poll.next_work_delay, std::chrono::microseconds {1'600});
    REQUIRE_EQ(poll.next_work_deadline,
        ConnectionRuntime::Clock::time_point {}
            + std::chrono::microseconds {3'000});
    channel->unregister_connection(77);
}

TEST(compat_runtime_pacing_deadline_retains_the_protocol_clock_origin)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_bandwidth_bytes_per_second, 16'000),
        Error::none);
    // A future origin keeps protocol time at zero without a wall-clock race.
    const auto origin =
        ConnectionRuntime::Clock::now() + std::chrono::seconds {1};
    ConnectionRuntime runtime {{.channel = channel,
        .peer = IpEndpoint::loopback(9'020),
        .peer_socket_id = 77,
        .initial_sequence = SequenceNumber {900},
        .options = options,
        .origin = origin}};
    const std::array<std::byte, 16> payload {};
    for (unsigned i = 0; i < 2; ++i) {
        REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, 0).status,
            MessageIoStatus::success);
    }
    const auto result = runtime.poll();
    REQUIRE_EQ(take_datagrams(output).size(), 1U);
    REQUIRE_EQ(result.next_work_delay, std::chrono::microseconds {2'000});
    REQUIRE_EQ(
        result.next_work_deadline, origin + std::chrono::microseconds {2'000});
}

TEST(compat_runtime_receive_snapshot_preserves_tsbpd_and_retirement)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    std::uint64_t now = 1'000;
    const auto peer = IpEndpoint::loopback(9'022);
    ConnectionRuntime runtime {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 77,
        .initial_sequence = SequenceNumber {900},
        .negotiated_options = {.receive_tsbpd = true,
            .receive_delay_milliseconds = 20},
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now}};
    const std::array payload {std::byte {'a'}};
    runtime.process_packet({.kind = PacketKind::data,
                               .data = {.sequence = SequenceNumber {900},
                                   .message_number = 1,
                                   .boundary = MessageBoundary::solo,
                                   .in_order = true,
                                   .timestamp = PacketTimestamp {1'000}},
                               .payload = payload},
        peer);
    const auto waiting = runtime.receive_snapshot(SequenceNumber {900}, false);
    REQUIRE(!waiting.terminal);
    REQUIRE(waiting.buffered);
    REQUIRE(waiting.complete_expected);
    REQUIRE(!waiting.readable_sequence.has_value());
    REQUIRE(waiting.next_delivery.has_value());
    const auto poll_waiting = connection_readiness(runtime, false);
    REQUIRE_EQ(poll_waiting.events, SRT_EPOLL_OUT);
    REQUIRE(poll_waiting.read_wakeup.has_value());
    now = 30'000;
    const auto ready = runtime.receive_snapshot(SequenceNumber {900}, false);
    REQUIRE_EQ(ready.readable_sequence, SequenceNumber {900});
    REQUIRE_EQ(ready.floor_sequence, SequenceNumber {900});
    REQUIRE_EQ(connection_readiness(runtime, false).events,
        SRT_EPOLL_IN | SRT_EPOLL_OUT);
    runtime.mark_broken(0);
    REQUIRE(runtime.terminal());
    const auto terminal = runtime.receive_snapshot(SequenceNumber {900}, false);
    REQUIRE(terminal.terminal);
    REQUIRE_EQ(connection_readiness(runtime, false).events,
        SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR);
    REQUIRE_EQ(terminal.readable_sequence, SequenceNumber {900});
    const auto retired = runtime.receive_snapshot(SequenceNumber {901}, true);
    REQUIRE_EQ(retired.floor_sequence, SequenceNumber {901});
    REQUIRE(!retired.buffered);
    REQUIRE(!retired.complete_expected);
    REQUIRE(!retired.readable_sequence.has_value());
}

TEST(compat_runtime_reports_the_next_paced_send_deadline)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer =
            {
                .address = {192, 0, 2, 20},
                .port = 10'020,
            },
        .peer_socket_id = 0x3400U,
        .initial_sequence = SequenceNumber {900},
        .flow_window_packets = 256,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1'200> payload {};
    REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, 0).status,
        MessageIoStatus::success);
    REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, 0).status,
        MessageIoStatus::success);

    const RuntimePollResult first = runtime.poll();
    REQUIRE(!first.immediate_work);
    REQUIRE(first.next_work_delay.has_value());
    REQUIRE_EQ(*first.next_work_delay, std::chrono::microseconds {10});
    REQUIRE_EQ(take_datagrams(output).size(), 1U);

    now += 9;
    const RuntimePollResult early = runtime.poll();
    REQUIRE(!early.immediate_work);
    REQUIRE(early.next_work_delay.has_value());
    REQUIRE_EQ(*early.next_work_delay, std::chrono::microseconds {1});
    REQUIRE(take_datagrams(output).empty());

    ++now;
    const RuntimePollResult ready = runtime.poll();
    REQUIRE(!ready.immediate_work);
    REQUIRE(!ready.next_work_delay.has_value());
    REQUIRE_EQ(take_datagrams(output).size(), 1U);
}

#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
TEST(compat_runtime_coalesces_live_pacing_waits_within_the_quantum)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer =
            {
                .address = {192, 0, 2, 22},
                .port = 10'022,
            },
        .peer_socket_id = 0x3402U,
        .initial_sequence = SequenceNumber {900},
        .flow_window_packets = 256,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
        .pacing_coalesce_microseconds = 40,
    }};

    // As in the test above, these packets are paced about 10 us apart.
    const std::array<std::byte, 1'200> payload {};
    for (int index = 0; index < 4; ++index) {
        REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, 0).status,
            MessageIoStatus::success);
    }

    // The first packet goes out at once. Three wait, and all three fit in
    // the 40 us quantum: the wait runs to the slot of the last one instead
    // of the 10 us to the next.
    const RuntimePollResult first = runtime.poll();
    REQUIRE(!first.immediate_work);
    REQUIRE(first.next_work_delay.has_value());
    REQUIRE(*first.next_work_delay >= std::chrono::microseconds {29});
    REQUIRE(*first.next_work_delay <= std::chrono::microseconds {33});
    REQUIRE_EQ(take_datagrams(output).size(), 1U);

    // An earlier wake-up sends what is due by then and waits for the rest.
    now += 10;
    const RuntimePollResult early = runtime.poll();
    REQUIRE_EQ(take_datagrams(output).size(), 1U);
    REQUIRE(!early.immediate_work);
    REQUIRE(early.next_work_delay.has_value());
    REQUIRE(*early.next_work_delay >= std::chrono::microseconds {19});
    REQUIRE(*early.next_work_delay <= std::chrono::microseconds {22});

    // At the deferred time both remaining packets are sent back to back.
    now += static_cast<std::uint64_t>(early.next_work_delay->count());
    const RuntimePollResult batch = runtime.poll();
    REQUIRE_EQ(take_datagrams(output).size(), 2U);
    REQUIRE(!batch.immediate_work);
    REQUIRE(!batch.next_work_delay.has_value());

    // More packets than the quantum holds: the wait is bounded by it, and
    // one wake-up then sends the packet that was due and those that fit.
    for (int index = 0; index < 8; ++index) {
        REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, 0).status,
            MessageIoStatus::success);
    }
    now += 10;
    const RuntimePollResult refill = runtime.poll();
    REQUIRE_EQ(take_datagrams(output).size(), 1U);
    REQUIRE(refill.next_work_delay.has_value());
    REQUIRE(*refill.next_work_delay > std::chrono::microseconds {40});
    REQUIRE(*refill.next_work_delay <= std::chrono::microseconds {50});
    now += static_cast<std::uint64_t>(refill.next_work_delay->count());
    const RuntimePollResult bounded = runtime.poll();
    const auto sent = take_datagrams(output).size();
    REQUIRE(sent >= 4U);
    REQUIRE(sent <= 5U);
    REQUIRE(bounded.next_work_delay.has_value());
}
#endif

TEST(compat_runtime_waits_for_key_response_without_runnable_send_work)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    auto crypto = std::make_shared<CryptoSession>(CryptoConfiguration {
        .passphrase = "poll waits for key response",
        .key_length = 16,
    });
    REQUIRE_EQ(crypto->start_initiator(), Error::none);
    std::uint64_t now = 1'000'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer =
            {
                .address = {192, 0, 2, 21},
                .port = 10'021,
            },
        .peer_socket_id = 0x3401U,
        .initial_sequence = SequenceNumber {901},
        .flow_window_packets = 256,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array<std::byte, 1> payload {std::byte {'k'}};
    REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, 0).status,
        MessageIoStatus::success);

    const RuntimePollResult waiting = runtime.poll();
    REQUIRE(!waiting.immediate_work);
    REQUIRE(!waiting.next_work_delay.has_value());
    const auto datagrams = take_datagrams(output);
    REQUIRE_EQ(datagrams.size(), 1U);
    const auto decoded = decode_packet(datagrams.front());
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.packet.kind, PacketKind::control);
    REQUIRE_EQ(decoded.packet.control.type, ControlType::user_defined);
    REQUIRE_EQ(decoded.packet.control.subtype, key_material_request_subtype);
}

TEST(compat_runtime_key_material_retry_tracks_rtt_and_timestamp_zero)
{
    for (const auto rtt : {0U, 4'000U, 40'000U, 200'000U}) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        auto crypto = std::make_shared<CryptoSession>(CryptoConfiguration {
            .passphrase = "RTT based retry fixture", .key_length = 16});
        REQUIRE_EQ(crypto->start_initiator(), Error::none);
        const Ipv4Endpoint peer {{192, 0, 2, 21}, 10'021};
        std::uint64_t now = 0;
        ConnectionRuntime runtime {{
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 77,
            .initial_sequence = SequenceNumber {901},
            .origin = ConnectionRuntime::Clock::now(),
            .crypto = crypto,
            .now_function = injected_now,
            .now_context = &now,
        }};
        std::array<std::byte, 64> storage {};
        const auto encoded = encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::small,
                .next_sequence = SequenceNumber {901},
                .round_trip_time_microseconds = rtt,
                .round_trip_time_variance_microseconds = 1,
                .available_receive_buffer_packets = 32},
            storage);
        REQUIRE(encoded);
        runtime.process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload = std::span {storage}.first(encoded.bytes_written)},
            peer);
        (void)runtime.poll();
        REQUIRE_EQ(take_datagrams(output).size(), 1U);
        (void)runtime.poll();
        REQUIRE(take_datagrams(output).empty());
        const auto interval = rtt == 0U
            ? 100'000U
            : std::max<std::uint64_t>(10'000U, rtt * 3ULL / 2ULL);
        now = interval - 1;
        (void)runtime.poll();
        REQUIRE(take_datagrams(output).empty());
        ++now;
        (void)runtime.poll();
        const auto retry = take_datagrams(output);
        REQUIRE_EQ(retry.size(), 1U);
        const auto decoded = decode_packet(retry[0]);
        REQUIRE(decoded);
        REQUIRE_EQ(
            decoded.packet.control.subtype, key_material_request_subtype);
        // Rewinding the injected clock permits one new attempt, then retains
        // its valid timestamp rather than continuously resending.
        now = 0;
        (void)runtime.poll();
        REQUIRE_EQ(take_datagrams(output).size(), 1U);
        (void)runtime.poll();
        REQUIRE(take_datagrams(output).empty());
        REQUIRE(!runtime.broken());
    }
}

TEST(
    compat_dispatcher_discards_oversized_datagrams_without_breaking_connections)
{
    constexpr std::uint32_t local_socket_id = 0x1234U;
    const auto channel = std::make_shared<DatagramChannel>();
    REQUIRE(channel->socket.valid());
    REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
    const auto channel_endpoint = channel->socket.local_endpoint();
    REQUIRE(channel_endpoint);

    UdpSocket sender;
    REQUIRE(sender.valid());
    REQUIRE_EQ(sender.bind(IpEndpoint::loopback()), Error::none);
    const auto sender_endpoint = sender.local_endpoint();
    REQUIRE(sender_endpoint);

    const auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = sender_endpoint.endpoint,
            .peer_socket_id = 0x5678U,
            .initial_sequence = SequenceNumber {500},
            .flow_window_packets = 256,
            .origin = ConnectionRuntime::Clock::now(),
        });
    REQUIRE(channel->register_connection(local_socket_id, runtime));
    REQUIRE(channel->start());

    std::array<std::byte,
        DatagramEnvelope::maximum_size + 1U - packet_header_size>
        oversized_payload {};
    MutablePacketView oversized_packet;
    oversized_packet.kind = PacketKind::data;
    oversized_packet.data.sequence = SequenceNumber {500};
    oversized_packet.data.boundary = MessageBoundary::solo;
    oversized_packet.data.in_order = true;
    oversized_packet.data.message_number = 1;
    oversized_packet.data.destination_socket_id = local_socket_id;
    oversized_packet.payload = oversized_payload;
    std::array<std::byte, DatagramEnvelope::maximum_size + 1U>
        oversized_datagram {};
    const auto oversized_encoded =
        encode_packet(oversized_packet, oversized_datagram);
    REQUIRE(oversized_encoded);
    REQUIRE_EQ(oversized_encoded.bytes_written, oversized_datagram.size());
    for (const auto length : {1457U, 1484U, 1485U}) {
        oversized_packet.payload = std::span {oversized_payload}.first(length);
        const auto invalid =
            encode_packet(oversized_packet, oversized_datagram);
        REQUIRE(invalid);
        REQUIRE(sender.send_to(
            std::span {oversized_datagram}.first(invalid.bytes_written),
            channel_endpoint.endpoint));
    }

    std::array<std::byte, maximum_data_payload_size> payload {};
    payload.fill(std::byte {'v'});
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = SequenceNumber {500};
    packet.data.boundary = MessageBoundary::solo;
    packet.data.in_order = true;
    packet.data.message_number = 1;
    packet.data.destination_socket_id = local_socket_id;
    packet.payload = payload;
    std::array<std::byte, maximum_data_payload_size + packet_header_size>
        datagram {};
    const auto encoded = encode_packet(packet, datagram);
    REQUIRE(encoded);
    REQUIRE(sender.send_to(std::span {datagram}.first(encoded.bytes_written),
        channel_endpoint.endpoint));

    std::array<std::byte, maximum_data_payload_size> received_payload {};
    MessageIoResult received {
        .status = MessageIoStatus::would_block,
    };
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    while (received.status == MessageIoStatus::would_block
        && std::chrono::steady_clock::now() < deadline) {
        received = runtime->receive_message(received_payload, false, 0);
        if (received.status == MessageIoStatus::would_block) {
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
    }

    REQUIRE_EQ(received.status, MessageIoStatus::success);
    REQUIRE_EQ(received.bytes, payload.size());
    REQUIRE_EQ(received_payload, payload);
    REQUIRE(!runtime->broken());

    channel->unregister_connection(local_socket_id);
    runtime->close();
}

TEST(compat_runtime_transfers_and_acknowledges_a_live_message)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);

    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 1},
        .port = 10'001,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 2},
        .port = 10'002,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 1'316),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::send_buffer_packets, 1),
        Error::none);
    NegotiatedLiveOptions negotiated;

    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t caller_now = 1'000'000;
    std::uint64_t listener_now = 1'000'000;
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 200,
        .initial_sequence = SequenceNumber{1'000},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = negotiated,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 100,
        .initial_sequence = SequenceNumber{1'000},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = negotiated,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    constexpr char text[] = "runtime message";
    const auto queued = caller.queue_message(
        std::as_bytes(std::span{text, sizeof(text)}),
        0, true, false, -1);
    REQUIRE_EQ(queued.status, MessageIoStatus::success);
    REQUIRE_EQ(queued.bytes, sizeof(text));
    REQUIRE_EQ(queued.message_number, 1U);
    const auto would_block = caller.queue_message(
        std::as_bytes(std::span{text, sizeof(text)}),
        0, true, false, -1);
    REQUIRE_EQ(would_block.status, MessageIoStatus::would_block);

    (void)caller.poll();
    deliver(caller_output, listener, caller_endpoint);
    listener_now += 10'000;
    (void)listener.poll();
    deliver(listener_output, caller, listener_endpoint);
    deliver(caller_output, listener, caller_endpoint);

    std::array<std::byte, 1'500> received_bytes{};
    const auto received =
        listener.receive_message(received_bytes, false, -1);
    REQUIRE_EQ(received.status, MessageIoStatus::success);
    REQUIRE_EQ(received.bytes, sizeof(text));
    REQUIRE_EQ(received.message_number, 1U);
    REQUIRE_EQ(received.first_sequence, SequenceNumber{1'000});
    REQUIRE(std::equal(std::as_bytes(std::span{text, sizeof(text)}).begin(),
        std::as_bytes(std::span{text, sizeof(text)}).end(),
        received_bytes.begin()));

    const auto caller_statistics =
        caller.statistics(false, true);
    REQUIRE_EQ(caller_statistics.total.sent.packets, 1U);
    REQUIRE_EQ(
        caller_statistics.total.sent_unique.packets, 1U);
    REQUIRE_EQ(
        caller_statistics.total
            .received_acknowledgements,
        1U);
    const auto listener_statistics =
        listener.statistics(false, true);
    REQUIRE_EQ(
        listener_statistics.total.received.packets, 1U);
    REQUIRE_EQ(
        listener_statistics.total.received_unique.packets,
        1U);
    REQUIRE_EQ(
        listener_statistics.total.sent_acknowledgements,
        1U);

    const auto timed_out =
        listener.receive_message(received_bytes, true, 0);
    REQUIRE_EQ(timed_out.status, MessageIoStatus::timeout);
}

TEST(compat_runtime_advertises_receive_window_after_application_read)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 30},
        .port = 12'030,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::receive_buffer_packets, 2),
        Error::none);
    std::uint64_t now = 100;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 300,
        .initial_sequence = SequenceNumber{10},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'w'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;
    packet.data.sequence = SequenceNumber{10};
    packet.data.message_number = 1;
    runtime.process_packet(packet, peer);
    now = 200;
    packet.data.sequence = SequenceNumber{11};
    packet.data.message_number = 2;
    runtime.process_packet(packet, peer);
    (void)take_datagrams(output);

    now = 10'000;
    (void)runtime.poll();
    (void)take_datagrams(output);

    std::array<std::byte, 1> received{};
    now = 10'001;
    REQUIRE_EQ(runtime.receive_message(
                   received, false, -1).status,
        MessageIoStatus::success);
    (void)runtime.poll();

    bool saw_reopened_window = false;
    for (const auto& datagram : take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type
                != ControlType::acknowledgement) {
            continue;
        }
        const auto acknowledgement =
            decode_acknowledgement(decoded.packet);
        REQUIRE(acknowledgement);
        saw_reopened_window = saw_reopened_window
            || acknowledgement.acknowledgement
                .available_receive_buffer_packets == 1U;
    }
    REQUIRE(saw_reopened_window);
}

namespace {
void exercise_full_ack_receive_window(std::string_view controller)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 31},
        .port = 12'031,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set_congestion_controller(controller), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 301,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 4,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload {std::byte {'x'}};
    REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    (void)runtime.poll();
    auto sent = take_datagrams(output);
    REQUIRE_EQ(sent.size(), 1U);
    const auto first_data = decode_packet(sent.front());
    REQUIRE(first_data);
    REQUIRE_EQ(first_data.packet.kind, PacketKind::data);

    std::array<std::byte, 32> acknowledgement_payload {};
    const auto deliver_window = [&](std::uint32_t number,
                                    SequenceNumber next_sequence,
                                    std::uint32_t packets) {
        const Acknowledgement acknowledgement {
            .kind = AcknowledgementKind::full,
            .acknowledgement_number = number,
            .next_sequence = next_sequence,
            .available_receive_buffer_packets = packets,
        };
        const auto encoded = encode_acknowledgement_payload(
            acknowledgement, acknowledgement_payload);
        REQUIRE(encoded);
        const PacketView packet {
            .kind = PacketKind::control,
            .control =
                {
                    .type = ControlType::acknowledgement,
                    .type_specific = number,
                    .destination_socket_id = 301,
                },
            .payload = std::span {acknowledgement_payload}.first(
                encoded.bytes_written),
        };
        runtime.process_packet(packet, peer);
        (void)take_datagrams(output);
    };

    deliver_window(1, SequenceNumber {700}, 0);
    REQUIRE_EQ(
        runtime.statistics(false, true).instantaneous.flow_window_packets, 0U);

    REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    now += 100'000;
    (void)runtime.poll();
    REQUIRE(take_datagrams(output).empty());

    std::array<std::byte, 8> loss_payload {};
    const std::array<SequenceRange, 1> losses {{
        {
            .first = SequenceNumber {700},
            .last = SequenceNumber {700},
        },
    }};
    const auto encoded_loss = encode_loss_ranges(losses, loss_payload);
    REQUIRE(encoded_loss);
    const PacketView loss {
        .kind = PacketKind::control,
        .control =
            {
                .type = ControlType::negative_acknowledgement,
                .destination_socket_id = 301,
            },
        .payload = std::span {loss_payload}.first(encoded_loss.bytes_written),
    };
    runtime.process_packet(loss, peer);
    now += 100'000;
    (void)runtime.poll();
    sent = take_datagrams(output);
    REQUIRE_EQ(sent.size(), 1U);
    const auto retransmission = decode_packet(sent.front());
    REQUIRE(retransmission);
    REQUIRE_EQ(retransmission.packet.kind, PacketKind::data);
    REQUIRE_EQ(retransmission.packet.data.sequence, SequenceNumber {700});
    REQUIRE(retransmission.packet.data.retransmitted);

    now += 100'000;
    (void)runtime.poll();
    REQUIRE(take_datagrams(output).empty());

    // A stale Full ACK must not reopen the peer's advertised window.
    deliver_window(2, SequenceNumber {699}, 4);
    REQUIRE_EQ(
        runtime.statistics(false, true).instantaneous.flow_window_packets, 0U);

    deliver_window(3, SequenceNumber {701}, 1);
    REQUIRE_EQ(
        runtime.statistics(false, true).instantaneous.flow_window_packets, 1U);
    now += 100'000;
    (void)runtime.poll();
    sent = take_datagrams(output);
    REQUIRE_EQ(sent.size(), 1U);
    const auto decoded = decode_packet(sent.front());
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.packet.kind, PacketKind::data);
    REQUIRE_EQ(decoded.packet.data.sequence, SequenceNumber {701});
}

} // namespace

TEST(compat_runtime_honors_peer_receive_window_from_full_ack)
{
    exercise_full_ack_receive_window("live");
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
TEST(compat_runtime_experimental_controller_honors_full_ack_peer_window)
{
    CongestionController selected {};
    SKIP_UNLESS(parse_congestion_controller("rwx-fixed-v1", selected),
        "test uses the bundled provider");
    exercise_full_ack_receive_window("rwx-fixed-v1");
}
#endif

namespace {

void exercise_lite_ack_receive_window(
    SequenceNumber initial, CongestionController controller)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 31},
        .port = 12'031,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);
    REQUIRE_EQ(options.set_congestion_controller(
                   congestion_controller_name(controller)),
        Error::none);
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 301,
        .initial_sequence = initial,
        .flow_window_packets = 4,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array<std::byte, 1> payload {std::byte {'x'}};
    for (int index = 0; index < 8; ++index) {
        REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    const auto poll_data = [&] {
        for (int index = 0; index < 4; ++index) {
            now += 1'000;
            (void)runtime.poll();
        }
        std::vector<SequenceNumber> sequences;
        for (const auto& datagram : take_datagrams(output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                REQUIRE(!decoded.packet.data.retransmitted);
                sequences.push_back(decoded.packet.data.sequence);
            }
        }
        return sequences;
    };
    std::uint32_t ack_number = 0;
    const auto acknowledge = [&](AcknowledgementKind kind,
                                 std::uint32_t advance, std::uint32_t free) {
        std::array<std::byte, 32> bytes {};
        const Acknowledgement acknowledgement {
            .kind = kind,
            .acknowledgement_number =
                kind == AcknowledgementKind::full ? ++ack_number : 0U,
            .next_sequence = initial.advanced(advance),
            .available_receive_buffer_packets = free,
        };
        const auto encoded =
            encode_acknowledgement_payload(acknowledgement, bytes);
        REQUIRE(encoded);
        runtime.process_packet(
            {
                .kind = PacketKind::control,
                .control =
                    {
                        .type = ControlType::acknowledgement,
                        .type_specific = acknowledgement.acknowledgement_number,
                        .destination_socket_id = 301,
                    },
                .payload = std::span {bytes}.first(encoded.bytes_written),
            },
            peer);
    };
    const auto window = [&] {
        return runtime.statistics(false, true)
            .instantaneous.flow_window_packets;
    };

    const auto first = poll_data();
    REQUIRE_EQ(first.size(), 4U);
    REQUIRE_EQ(first.front(), initial);
    REQUIRE_EQ(first.back(), initial.advanced(3));
    // Two packets received, two still in flight; the four-slot receiver
    // has not delivered anything to its application.
    acknowledge(AcknowledgementKind::full, 2, 2);
    REQUIRE_EQ(window(), 2U);
    REQUIRE(poll_data().empty());
    acknowledge(AcknowledgementKind::lite, 3, 0);
    REQUIRE_EQ(window(), 1U);
    REQUIRE(poll_data().empty());

    // Duplicated/stale ACKs and an invalid future ACK cannot consume credit
    // twice or reopen the window. No wall-clock sleeps or network are used.
    acknowledge(AcknowledgementKind::lite, 3, 0);
    acknowledge(AcknowledgementKind::lite, 2, 0);
    acknowledge(AcknowledgementKind::full, 2, 100);
    acknowledge(AcknowledgementKind::lite, 9, 0);
    REQUIRE_EQ(window(), 1U);
    acknowledge(AcknowledgementKind::lite, 4, 0);
    REQUIRE_EQ(window(), 0U);
    REQUIRE(poll_data().empty());

    // Only a fresh buffer advertisement permits new data again.
    acknowledge(AcknowledgementKind::full, 4, 2);
    REQUIRE_EQ(window(), 2U);
    const auto second = poll_data();
    REQUIRE_EQ(second.size(), 2U);
    REQUIRE_EQ(second.front(), initial.advanced(4));
    REQUIRE_EQ(second.back(), initial.advanced(5));
    // A shrinking advertisement can be smaller than the outstanding flight.
    // Its following Lite ACK must saturate at zero, not wrap to a huge window.
    acknowledge(AcknowledgementKind::full, 4, 1);
    acknowledge(AcknowledgementKind::lite, 6, 0);
    REQUIRE_EQ(window(), 0U);
    REQUIRE(poll_data().empty());
    acknowledge(AcknowledgementKind::small, 6, 2);
    REQUIRE_EQ(window(), 2U);
    const auto last = poll_data();
    REQUIRE_EQ(last.size(), 2U);
    REQUIRE_EQ(last.front(), initial.advanced(6));
    REQUIRE_EQ(last.back(), initial.advanced(7));
}

} // namespace

TEST(compat_runtime_lite_ack_consumes_live_receive_window_credit)
{
    exercise_lite_ack_receive_window(
        SequenceNumber {700}, CongestionController::live);
}

TEST(compat_runtime_lite_ack_consumes_file_receive_window_credit)
{
    exercise_lite_ack_receive_window(
        SequenceNumber {700}, CongestionController::file);
}

TEST(compat_runtime_lite_ack_receive_window_handles_live_sequence_rollover)
{
    exercise_lite_ack_receive_window(
        SequenceNumber {SequenceNumber::mask - 1}, CongestionController::live);
}

TEST(compat_runtime_lite_ack_receive_window_handles_file_sequence_rollover)
{
    exercise_lite_ack_receive_window(
        SequenceNumber {SequenceNumber::mask - 1}, CongestionController::file);
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
TEST(compat_runtime_experimental_controller_honors_lite_ack_window_and_rollover)
{
    CongestionController selected {};
    SKIP_UNLESS(parse_congestion_controller("rwx-fixed-v1", selected),
        "test uses the bundled provider");
    exercise_lite_ack_receive_window(SequenceNumber {700}, selected);
    exercise_lite_ack_receive_window(
        SequenceNumber {SequenceNumber::mask - 1}, selected);
}
#endif

TEST(compat_runtime_initializes_sender_window_from_peer_handshake)
{
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 8), Error::none);
    ConnectionRuntime runtime {{
        .peer =
            Ipv4Endpoint {
                .address = {192, 0, 2, 32},
                .port = 12'032,
            },
        .peer_socket_id = 302,
        .initial_sequence = SequenceNumber {800},
        .flow_window_packets = 8,
        .peer_flow_window_packets = 2,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
    }};

    REQUIRE_EQ(
        runtime.statistics(false, true).instantaneous.flow_window_packets, 2U);
}

TEST(compat_runtime_control_profile_forces_order_and_infinite_ttl)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::control)),
        Error::none);
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = {.address = {192, 0, 2, 20}, .port = 12'020},
        .peer_socket_id = 200,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array<std::byte, 3> command {
        std::byte {'r'}, std::byte {'u'}, std::byte {'n'}};
    REQUIRE_EQ(runtime.queue_message(command, 0, false, false, -1, 25).status,
        MessageIoStatus::invalid_state);
    REQUIRE_EQ(runtime.queue_message(command, 0, false, false, -1, -1).status,
        MessageIoStatus::success);
    (void)runtime.poll();
    const auto datagrams = take_datagrams(output);
    REQUIRE_EQ(datagrams.size(), 1U);
    const auto decoded = decode_packet(datagrams[0]);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.packet.kind, PacketKind::data);
    REQUIRE(decoded.packet.data.in_order);

    // Losing the last command must still trigger FileCC's sender RTO after
    // the idle-readiness merge, even without a later DATA packet or a NAK.
    now += 329'999U;
    const auto waiting = runtime.poll();
    REQUIRE(!waiting.receive_wait_safe);
    REQUIRE(take_datagrams(output).empty());
    ++now;
    (void)runtime.poll();
    const auto retries = take_datagrams(output);
    REQUIRE_EQ(retries.size(), 1U);
    const auto retry = decode_packet(retries.front());
    REQUIRE(retry);
    REQUIRE_EQ(retry.packet.kind, PacketKind::data);
    REQUIRE_EQ(retry.packet.data.sequence, decoded.packet.data.sequence);
    REQUIRE(retry.packet.data.in_order);
    REQUIRE(retry.packet.data.retransmitted);
    REQUIRE(std::equal(retry.packet.payload.begin(), retry.packet.payload.end(),
        command.begin(), command.end()));
}

TEST(compat_runtime_file_rate_control_starts_on_injected_clock)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer = Ipv4Endpoint::loopback(12'020);
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    std::uint64_t now = 50'000;
    const SequenceNumber first {700};
    ConnectionRuntime runtime {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 200,
        .initial_sequence = first,
        .options = options,
        .origin = ConnectionRuntime::Clock::now() - std::chrono::seconds {1},
        .now_function = injected_now,
        .now_context = &now}};
    const auto window = [&] {
        return runtime.statistics(false, true)
            .instantaneous.congestion_window_packets;
    };
    const auto initial_window = window();
    const auto send_and_ack = [&](SequenceNumber sequence, std::uint64_t time) {
        const std::array payload {std::byte {'x'}};
        REQUIRE_EQ(runtime.queue_stream(payload, false, -1).status,
            MessageIoStatus::success);
        (void)runtime.poll();
        const auto sent = take_datagrams(output);
        REQUIRE(std::ranges::any_of(sent, [&](const auto& datagram) {
            const auto packet = decode_packet(datagram);
            return packet && packet.packet.kind == PacketKind::data
                && packet.packet.data.sequence == sequence;
        }));
        now = time;
        std::array<std::byte, 64> bytes {};
        const auto encoded = encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::small,
                .next_sequence = sequence.next(),
                .round_trip_time_microseconds = 1'000,
                .available_receive_buffer_packets = 256},
            bytes);
        REQUIRE(encoded);
        runtime.process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload = std::span {bytes}.first(encoded.bytes_written)},
            peer);
    };
    send_and_ack(first, 51'000);
    REQUIRE_EQ(window(), initial_window);
    send_and_ack(first.next(), 60'000);
    REQUIRE_EQ(window(), initial_window + 2U);
}

TEST(compat_runtime_message_ttl_uses_injected_clock_and_sends_dropreq)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 20},
        .port = 12'020,
    };
    SocketOptions options;
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 200,
        .initial_sequence = SequenceNumber{700},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'x'}};
    REQUIRE_EQ(runtime.queue_message(
        payload, 0, true, false, -1, 2).status,
        MessageIoStatus::success);
    now = 3'001;
    (void)runtime.poll();

    const auto expired_output = take_datagrams(output);
    bool saw_drop_request = false;
    for (const auto& datagram : expired_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.kind != PacketKind::data);
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type
                == ControlType::drop_request) {
            const auto drop =
                decode_drop_request(decoded.packet);
            REQUIRE(drop);
            REQUIRE_EQ(drop.request.message_number, 1U);
            REQUIRE_EQ(drop.request.sequences.first,
                SequenceNumber{700});
            REQUIRE_EQ(drop.request.sequences.last,
                SequenceNumber{700});
            saw_drop_request = true;
        }
    }
    REQUIRE(saw_drop_request);
    const auto after_expiration =
        runtime.statistics(false, true);
    REQUIRE_EQ(
        after_expiration.total
            .sender_message_ttl_dropped.packets,
        1U);
    REQUIRE_EQ(
        after_expiration.total
            .sender_message_ttl_dropped.payload_bytes,
        payload.size());
    REQUIRE_EQ(
        after_expiration.total
            .sender_tlpktdrop_dropped.packets,
        0U);

    // As in the reference API, every negative value means unlimited TTL.
    REQUIRE_EQ(runtime.queue_message(
        payload, 0, true, false, -1, -2).status,
        MessageIoStatus::success);
    now = 4'000'000;
    (void)runtime.poll();
    const auto unlimited_output = take_datagrams(output);
    REQUIRE(std::any_of(
        unlimited_output.begin(), unlimited_output.end(),
        [](const auto& datagram) {
            const auto decoded = decode_packet(datagram);
            return decoded
                && decoded.packet.kind == PacketKind::data
                && decoded.packet.data.sequence
                    == SequenceNumber{701};
        }));
}

static void exercise_sensor_recovery(bool gcm)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 81},
        .port = 14'601,
    };
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 82},
        .port = 14'602,
    };
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 16), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 16), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::none);
    std::shared_ptr<CryptoSession> sender_crypto;
    std::shared_ptr<CryptoSession> receiver_crypto;
    if (gcm) {
#ifdef ENABLE_AEAD_API_PREVIEW
        REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
#endif
        const CryptoConfiguration configuration {
            .passphrase = "authenticated sensor test fixture",
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 32,
            .refresh_rate_packets = 64,
            .preannouncement_packets = 8,
        };
        sender_crypto = std::make_shared<CryptoSession>(configuration);
        receiver_crypto = std::make_shared<CryptoSession>(configuration);
        REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
        REQUIRE_EQ(receiver_crypto->accept_key_material(
                       sender_crypto->pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                       receiver_crypto->key_material_response(), true),
            Error::none);
        confirm_directional_test_keys(*sender_crypto, *receiver_crypto);
    }
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t sender_now = 1'000U;
    std::uint64_t receiver_now = 1'000U;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 820,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 810,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    // First row: lose one source, retain parity, and recover through FEC.
    for (std::uint32_t index = 0U; index < 4U; ++index) {
        const std::array payload {
            static_cast<std::byte>(static_cast<unsigned char>('a') + index)};
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    for (std::size_t attempt = 0U; attempt < 40U; ++attempt) {
        (void)sender.poll();
        sender_now += 10U;
    }
    for (const auto& datagram : take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE_EQ(decoded.packet.kind, PacketKind::data);
        if (decoded.packet.data.message_number == 0U
            || decoded.packet.data.sequence != SequenceNumber {701}) {
            receiver.process_packet(decoded.packet, sender_endpoint);
        }
    }
    std::array<std::byte, 4> output {};
    std::array<bool, 4> delivered_sources {};
    for (std::uint32_t index = 0U; index < 4U; ++index) {
        const auto received = receiver.receive_message(output, false, -1);
        REQUIRE_EQ(received.status, MessageIoStatus::success);
        const auto offset =
            received.first_sequence.distance_from(SequenceNumber {700});
        REQUIRE(offset >= 0);
        REQUIRE(offset < 4);
        REQUIRE(!delivered_sources[static_cast<std::size_t>(offset)]);
        delivered_sources[static_cast<std::size_t>(offset)] = true;
        REQUIRE_EQ(output[0],
            static_cast<std::byte>(static_cast<unsigned char>('a') + offset));
    }
    REQUIRE(std::all_of(
        delivered_sources.begin(), delivered_sources.end(), [](bool delivered) {
            return delivered;
        }));
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_filter_supply, 1U);
    receiver_now += 10'000U;
    (void)receiver.poll();
    deliver(receiver_output, sender, receiver_endpoint);
    (void)take_datagrams(sender_output); // ACKACK is unrelated to the fault.

    // Second row: lose one source and its parity, so only TTL retirement can
    // release the three later samples.
    sender_now = 20'000U;
    for (std::uint32_t index = 0U; index < 4U; ++index) {
        const std::array payload {
            static_cast<std::byte>(static_cast<unsigned char>('A') + index)};
        REQUIRE_EQ(sender
                       .queue_message(
                           payload, 0, true, false, -1, index == 0U ? 1 : -1)
                       .status,
            MessageIoStatus::success);
    }
    for (std::size_t attempt = 0U; attempt < 40U; ++attempt) {
        (void)sender.poll();
        sender_now += 10U;
    }
    std::size_t source_packets = 0U;
    std::size_t parity_packets = 0U;
    for (const auto& datagram : take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::data) {
            continue;
        }
        if (decoded.packet.data.message_number == 0U) {
            ++parity_packets;
            continue;
        }
        ++source_packets;
        if (decoded.packet.data.sequence != SequenceNumber {704}) {
            receiver.process_packet(decoded.packet, sender_endpoint);
        }
    }
    REQUIRE_EQ(source_packets, 4U);
    REQUIRE_EQ(parity_packets, 1U);
    for (std::uint32_t index = 1U; index < 4U; ++index) {
        const auto received = receiver.receive_message(output, false, -1);
        REQUIRE_EQ(received.status, MessageIoStatus::success);
        REQUIRE_EQ(received.first_sequence, SequenceNumber {704U + index});
        REQUIRE_EQ(output[0],
            static_cast<std::byte>(static_cast<unsigned char>('A') + index));
    }
    REQUIRE_EQ(receiver.receive_message(output, false, -1).status,
        MessageIoStatus::would_block);

    sender_now = 21'001U;
    const auto initial_poll = sender.poll();
    REQUIRE(initial_poll.next_work_delay.has_value());
    REQUIRE_EQ(
        *initial_poll.next_work_delay, std::chrono::microseconds {10'000});
    const auto initial_control = take_datagrams(sender_output);
    REQUIRE(std::any_of(initial_control.begin(), initial_control.end(),
        [](const auto& datagram) {
            const auto decoded = decode_packet(datagram);
            if (!decoded || decoded.packet.kind != PacketKind::control
                || decoded.packet.control.type != ControlType::drop_request) {
                return false;
            }
            const auto drop = decode_drop_request(decoded.packet);
            return drop && drop.request.message_number == 0U
                && drop.request.sequences.first == SequenceNumber {704}
            && drop.request.sequences.last == SequenceNumber {704};
        }));
    // The first DROPREQ is lost.

    sender_now = 31'001U;
    (void)sender.poll();
    auto retry_control = take_datagrams(sender_output);
    REQUIRE_EQ(retry_control.size(), 1U);
    auto retry_packet = decode_packet(retry_control.front());
    REQUIRE(retry_packet);
    REQUIRE_EQ(retry_packet.packet.control.type, ControlType::drop_request);
    receiver_now = sender_now;
    receiver.process_packet(retry_packet.packet, sender_endpoint);
    REQUIRE_EQ(take_datagrams(receiver_output).size(), 1U); // Lose the ACK.

    sender_now = 41'001U;
    (void)sender.poll();
    retry_control = take_datagrams(sender_output);
    REQUIRE_EQ(retry_control.size(), 1U);
    retry_packet = decode_packet(retry_control.front());
    REQUIRE(retry_packet);
    receiver_now = sender_now;
    receiver.process_packet(retry_packet.packet, sender_endpoint);
    auto second_ack = take_datagrams(receiver_output);
    REQUIRE_EQ(second_ack.size(), 1U);
    const auto ack_packet = decode_packet(second_ack.front());
    REQUIRE(ack_packet);
    sender.process_packet(ack_packet.packet, receiver_endpoint);
    REQUIRE_EQ(sender.buffer_packet_counts().unacknowledged_send, 0U);

    REQUIRE_EQ(receiver.receive_message(output, false, -1).status,
        MessageIoStatus::would_block);
    sender_now = 51'001U;
    (void)sender.poll();
    for (const auto& datagram : take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE_EQ(decoded.packet.kind, PacketKind::control);
        REQUIRE(decoded.packet.control.type != ControlType::drop_request);
    }
    REQUIRE_EQ(
        sender.statistics(false, true).total.sent_retransmitted.packets, 0U);
}

TEST(compat_runtime_sensor_fec_and_repeated_retirement_survive_faults)
{
    exercise_sensor_recovery(false);
}
#ifdef ENABLE_AEAD_API_PREVIEW
TEST(compat_runtime_gcm_sensor_fec_and_repeated_retirement_survive_faults)
{
    exercise_sensor_recovery(true);
}
#endif

TEST(compat_runtime_sensor_retirement_wait_respects_peer_timeout)
{
    for (const std::uint32_t timeout_ms : {5U, 6000U}) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(
            options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
            Error::none);
        std::uint64_t now = 1'000U;
        ConnectionRuntime sender {{
            .channel = channel,
            .peer = Ipv4Endpoint::loopback(14606),
            .peer_socket_id = 860,
            .initial_sequence = SequenceNumber {700},
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .peer_idle_timeout_milliseconds = timeout_ms,
            .now_function = injected_now,
            .now_context = &now,
        }};
        // Put the pending retirement just ahead of the response deadline.
        now = 5'108'000;
        const std::array payload {std::byte {'s'}};
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1, 1).status,
            MessageIoStatus::success);
        // Expire before sending: only a retained sequence marker remains.
        now = 5'109'001U;
        const auto waiting = sender.poll();
        REQUIRE(waiting.receive_wait_safe);
        REQUIRE(!waiting.immediate_work);
        REQUIRE_EQ(waiting.next_work_delay,
            std::chrono::microseconds {timeout_ms == 5 ? 1'000 : 10'000});
        auto packets = take_datagrams(output);
        REQUIRE_EQ(packets.size(), 1U);
        REQUIRE_EQ(decode_packet(packets.front()).packet.control.type,
            ControlType::drop_request);

        now += static_cast<std::uint64_t>(waiting.next_work_delay->count());
        (void)sender.poll();
        packets = take_datagrams(output);
        if (timeout_ms == 5) {
            REQUIRE(sender.broken());
            // Idle expiry retires the member without repeating DROPREQ;
            // its only final datagram is the best-effort close notice.
            REQUIRE_EQ(packets.size(), 1U);
            const auto terminal = decode_packet(packets.front());
            REQUIRE(terminal);
            REQUIRE_EQ(terminal.packet.control.type, ControlType::shutdown);
            REQUIRE_EQ(terminal.packet.control.destination_socket_id, 860U);
        } else {
            REQUIRE(!sender.broken());
            REQUIRE_EQ(packets.size(), 1U);
            REQUIRE_EQ(decode_packet(packets.front()).packet.control.type,
                ControlType::drop_request);
        }
    }
}

TEST(compat_runtime_sensor_gap_deadline_runs_during_silence)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::none);
    std::uint64_t now = 1'000U;
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 85},
        .port = 14'605,
    };
    ConnectionRuntime receiver {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 850,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload {std::byte {'s'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = SequenceNumber {701};
    packet.data.message_number = 2U;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;
    receiver.process_packet(packet, peer);
    std::array<std::byte, 1> received {};
    const auto immediate = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(immediate.status, MessageIoStatus::success);
    REQUIRE_EQ(immediate.first_sequence, SequenceNumber {701});
    REQUIRE_EQ(received, payload);

    (void)take_datagrams(output);
    const auto waiting = receiver.poll();
    // Unresolved receive-loss bookkeeping retains the short polling path.
    REQUIRE(!waiting.receive_wait_safe);
    REQUIRE(waiting.next_work_delay.has_value());
    REQUIRE_EQ(*waiting.next_work_delay, std::chrono::microseconds {20'000});
    now = 20'999U;
    const auto early = receiver.poll();
    REQUIRE(early.next_work_delay.has_value());
    REQUIRE_EQ(*early.next_work_delay, std::chrono::microseconds {1});
    (void)take_datagrams(output);

    now = 21'000U;
    (void)receiver.poll();
    const auto controls = take_datagrams(output);
    REQUIRE(
        std::any_of(controls.begin(), controls.end(), [](const auto& datagram) {
            const auto decoded = decode_packet(datagram);
            if (!decoded || decoded.packet.kind != PacketKind::control
                || decoded.packet.control.type
                    != ControlType::acknowledgement) {
                return false;
            }
            const auto acknowledgement = decode_acknowledgement(decoded.packet);
            return acknowledgement
                && acknowledgement.acknowledgement.next_sequence
                == SequenceNumber {702};
        }));
    REQUIRE(std::none_of(
        controls.begin(), controls.end(), [](const auto& datagram) {
            const auto decoded = decode_packet(datagram);
            return decoded && decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type
                == ControlType::negative_acknowledgement;
        }));
}

TEST(compat_runtime_stamps_an_explicit_application_source_time)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 21},
        .port = 12'021,
    };
    const auto origin = ConnectionRuntime::Clock::now();
    const auto origin_microseconds =
        std::chrono::duration_cast<std::chrono::microseconds>(
            origin.time_since_epoch()).count();
    std::uint64_t now = 200'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 201,
        .initial_sequence = SequenceNumber{710},
        .flow_window_packets = 256,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'s'}};
    constexpr std::int64_t source_offset_microseconds = 123'456;
    REQUIRE_EQ(runtime.queue_message(
        payload,
        origin_microseconds + source_offset_microseconds,
        true, false, -1).status,
        MessageIoStatus::success);
    (void)runtime.poll();

    const auto datagrams = take_datagrams(output);
    REQUIRE_EQ(datagrams.size(), 1U);
    const auto decoded = decode_packet(datagrams.front());
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.packet.kind, PacketKind::data);
    REQUIRE_EQ(decoded.packet.data.timestamp,
        PacketTimestamp{source_offset_microseconds});
}

TEST(compat_runtime_bounds_source_time_in_the_wire_timestamp)
{
    const auto origin = ConnectionRuntime::Clock::now();
    const auto origin_microseconds =
        std::chrono::duration_cast<std::chrono::microseconds>(
            origin.time_since_epoch())
            .count();
    const std::array<std::pair<std::int64_t, std::uint32_t>, 5> cases {{
        {origin_microseconds - 1'000, 0U},
        {origin_microseconds, 0U},
        {origin_microseconds + 123'456, 123'456U},
        {origin_microseconds + 0x1'0000'0000LL + 123'456, 123'456U},
        {0, 200'000U},
    }};
    for (const auto& [source_time, expected_timestamp] : cases) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        std::uint64_t now = 200'000;
        ConnectionRuntime runtime {{
            .channel = channel,
            .peer = {.address = {192, 0, 2, 21}, .port = 12'021},
            .peer_socket_id = 201,
            .initial_sequence = SequenceNumber {710},
            .flow_window_packets = 256,
            .origin = origin,
            .now_function = injected_now,
            .now_context = &now,
        }};
        const std::array payload {std::byte {'s'}};
        REQUIRE_EQ(
            runtime.queue_message(payload, source_time, true, false, -1).status,
            MessageIoStatus::success);
        (void)runtime.poll();
        // Inspect the encoded datagram without a receiving TSBPD clock:
        // receiver-side unwrapping must not mask a sender regression.
        const auto datagrams = take_datagrams(output);
        REQUIRE_EQ(datagrams.size(), 1U);
        const auto decoded = decode_packet(datagrams.front());
        REQUIRE(decoded);
        REQUIRE_EQ(decoded.packet.kind, PacketKind::data);
        REQUIRE_EQ(decoded.packet.data.timestamp,
            PacketTimestamp {expected_timestamp});
    }
}

TEST(compat_runtime_tlpktdrop_has_a_distinct_internal_counter)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 22},
        .port = 12'022,
    };
    std::uint64_t now = 1'000;
    NegotiatedLiveOptions negotiated;
    negotiated.too_late_packet_drop = true;
    negotiated.sender_too_late_packet_drop = true;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 220,
        .initial_sequence = SequenceNumber{720},
        .flow_window_packets = 256,
        .negotiated_options = negotiated,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 2> payload{
        std::byte{'t'}, std::byte{'l'}};
    REQUIRE_EQ(runtime.queue_message(
                   payload, 0, true, false, -1)
                   .status,
        MessageIoStatus::success);
    (void)runtime.poll();
    const auto submitted = take_datagrams(output);
    REQUIRE_EQ(submitted.size(), 1U);
    const auto submitted_packet = decode_packet(submitted.front());
    REQUIRE(submitted_packet);
    REQUIRE_EQ(submitted_packet.packet.kind, PacketKind::data);
    REQUIRE_EQ(submitted_packet.packet.data.sequence, SequenceNumber {720});

    // The deadline is evaluated while new DATA waits; queue the next message.
    now = 1'021'001;
    REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    (void)runtime.poll();
    const auto abandonment = take_datagrams(output);
    REQUIRE(!abandonment.empty());
    const auto drop_request = decode_packet(abandonment.front());
    REQUIRE(drop_request);
    REQUIRE_EQ(drop_request.packet.kind, PacketKind::control);
    REQUIRE_EQ(drop_request.packet.control.type, ControlType::drop_request);

    const auto snapshot = runtime.statistics(false, true);
    REQUIRE_EQ(
        snapshot.total.sender_tlpktdrop_dropped.packets,
        1U);
    REQUIRE_EQ(
        snapshot.total
            .sender_tlpktdrop_dropped.payload_bytes,
        payload.size());
    REQUIRE_EQ(
        snapshot.total
            .sender_message_ttl_dropped.packets,
        0U);
    SRT_TRACEBSTATS public_statistics{};
    populate_trace_statistics(
        snapshot, public_statistics);
    REQUIRE_EQ(public_statistics.pktSndDropTotal, 1);
    REQUIRE_EQ(public_statistics.byteSndDropTotal, 46U);
}

TEST(compat_runtime_counts_belated_packets_after_delivery)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 23},
        .port = 12'023,
    };
    std::uint64_t now = 1'050;
    NegotiatedLiveOptions negotiated{
        .receive_tsbpd = true,
        .retransmit_flag = true,
    };
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 230,
        .initial_sequence = SequenceNumber{10},
        .flow_window_packets = 256,
        .negotiated_options = negotiated,
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .peer_handshake_timestamp = PacketTimestamp{0},
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'b'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = SequenceNumber{10};
    packet.data.message_number = 1;
    packet.data.boundary = MessageBoundary::solo;
    packet.data.timestamp = PacketTimestamp{50};
    packet.payload = payload;
    runtime.process_packet(packet, peer);

    std::array<std::byte, 1> received{};
    REQUIRE_EQ(runtime.receive_message(
                   received, false, -1)
                   .status,
        MessageIoStatus::success);
    (void)take_datagrams(output);

    now = 2'050;
    packet.data.retransmitted = true;
    runtime.process_packet(packet, peer);
    const auto snapshot = runtime.statistics(false, true);
    REQUIRE_EQ(snapshot.total.received.packets, 2U);
    REQUIRE_EQ(
        snapshot.total.received_unique.packets, 1U);
    REQUIRE_EQ(
        snapshot.interval.receiver_belated.packets,
        1U);
    REQUIRE_EQ(snapshot.average_belated_milliseconds, 1.0);
    SRT_TRACEBSTATS public_statistics{};
    populate_trace_statistics(
        snapshot, public_statistics);
    REQUIRE_EQ(public_statistics.pktRcvBelated, 1);
    REQUIRE_EQ(public_statistics.pktRcvAvgBelatedTime, 1.0);
}

TEST(compat_runtime_reports_physical_loss_and_reorder_distance)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 24},
        .port = 12'024,
    };
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 240,
        .initial_sequence = SequenceNumber{10},
        .flow_window_packets = 256,
        .negotiated_options = {
            .retransmit_flag = true,
        },
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'r'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = SequenceNumber{12};
    packet.data.message_number = 3;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;
    runtime.process_packet(packet, peer);
    now = 1'100;
    packet.data.sequence = SequenceNumber{11};
    packet.data.message_number = 2;
    runtime.process_packet(packet, peer);

    const auto snapshot = runtime.statistics(false, true);
    REQUIRE_EQ(snapshot.total.receiver_loss.packets, 2U);
    REQUIRE_EQ(snapshot.reorder_distance_packets, 1U);
    SRT_TRACEBSTATS public_statistics{};
    populate_trace_statistics(
        snapshot, public_statistics);
    REQUIRE_EQ(public_statistics.pktRcvLossTotal, 2);
    REQUIRE_EQ(public_statistics.pktReorderDistance, 1);
}

namespace {

void exercise_runtime_lossmaxttl(TransmissionType transmission_type)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 25},
        .port = 12'025,
    };
    std::uint64_t now = 1'000;
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(transmission_type)),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_reorder_tolerance_packets,
                   2),
        Error::none);
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 250,
        .initial_sequence = SequenceNumber{10},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {
            .periodic_nak = false,
            .retransmit_flag = true,
        },
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'n'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;

    const auto has_nak = [](const auto& datagrams) {
        return std::any_of(
            datagrams.begin(), datagrams.end(),
            [](const auto& datagram) {
                const auto decoded = decode_packet(datagram);
                return decoded
                    && decoded.packet.kind
                        == PacketKind::control
                    && decoded.packet.control.type
                        == ControlType::negative_acknowledgement;
            });
    };

    packet.data.sequence = SequenceNumber{12};
    packet.data.message_number = 3;
    runtime.process_packet(packet, peer);
    REQUIRE(has_nak(take_datagrams(output)));

    now = 1'100;
    packet.data.sequence = SequenceNumber{10};
    packet.data.message_number = 1;
    runtime.process_packet(packet, peer);
    (void)take_datagrams(output);

    now = 1'150;
    packet.data.sequence = SequenceNumber{11};
    packet.data.message_number = 2;
    runtime.process_packet(packet, peer);
    (void)take_datagrams(output);

    now = 1'200;
    packet.data.sequence = SequenceNumber{15};
    packet.data.message_number = 6;
    runtime.process_packet(packet, peer);
    REQUIRE(!has_nak(take_datagrams(output)));

    now = 1'250;
    packet.data.sequence = SequenceNumber{13};
    packet.data.message_number = 4;
    runtime.process_packet(packet, peer);
    REQUIRE(!has_nak(take_datagrams(output)));

    now = 1'300;
    packet.data.sequence = SequenceNumber{16};
    packet.data.message_number = 7;
    runtime.process_packet(packet, peer);
    const auto matured = take_datagrams(output);
    REQUIRE(has_nak(matured));
    bool saw_remaining_sequence = false;
    for (const auto& datagram : matured) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type
                != ControlType::negative_acknowledgement) {
            continue;
        }
        const auto loss = decode_loss_range(
            decoded.packet.payload);
        REQUIRE(loss);
        REQUIRE_EQ(loss.range.first, SequenceNumber{14});
        REQUIRE_EQ(loss.range.last, SequenceNumber{14});
        saw_remaining_sequence = true;
    }
    REQUIRE(saw_remaining_sequence);

    auto snapshot = runtime.statistics(false, true);
    REQUIRE_EQ(snapshot.reorder_distance_packets, 2U);
    REQUIRE_EQ(snapshot.reorder_tolerance_packets, 2U);
    SRT_TRACEBSTATS public_statistics{};
    populate_trace_statistics(snapshot, public_statistics);
    REQUIRE_EQ(public_statistics.pktReorderDistance, 2);
    REQUIRE_EQ(public_statistics.pktReorderTolerance, 2);

    REQUIRE_EQ(options.set(
                   SocketOption::maximum_reorder_tolerance_packets,
                   1),
        Error::none);
    runtime.apply_options(options);
    snapshot = runtime.statistics(false, true);
    REQUIRE_EQ(snapshot.reorder_tolerance_packets, 1U);
}

} // namespace

TEST(compat_runtime_applies_lossmaxttl_and_delays_initial_nak)
{
    exercise_runtime_lossmaxttl(TransmissionType::live);
}

TEST(compat_runtime_file_applies_lossmaxttl_and_delays_initial_nak)
{
    exercise_runtime_lossmaxttl(TransmissionType::file);
}

TEST(compat_runtime_control_applies_lossmaxttl_and_delays_initial_nak)
{
    exercise_runtime_lossmaxttl(TransmissionType::control);
}

TEST(compat_runtime_sends_disjoint_losses_in_one_nak_datagram)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 26},
        .port = 12'026,
    };
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 260,
        .initial_sequence = SequenceNumber{10},
        .flow_window_packets = 256,
        .negotiated_options = {
            .periodic_nak = true,
            .retransmit_flag = true,
        },
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'b'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;

    packet.data.sequence = SequenceNumber{12};
    packet.data.message_number = 3;
    runtime.process_packet(packet, peer);
    (void)take_datagrams(output);

    now = 1'100;
    packet.data.sequence = SequenceNumber{14};
    packet.data.message_number = 5;
    runtime.process_packet(packet, peer);
    (void)take_datagrams(output);

    now = 1'200;
    packet.data.sequence = SequenceNumber{11};
    packet.data.message_number = 2;
    runtime.process_packet(packet, peer);
    (void)take_datagrams(output);

    now = 151'100;
    (void)runtime.poll();
    for (const auto& datagram : take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.control.type
            != ControlType::negative_acknowledgement);
    }
    now = 301'100;
    (void)runtime.poll();
    std::size_t nak_datagrams = 0;
    std::array<SequenceRange, 2> decoded_ranges{};
    std::size_t decoded_range_count = 0;
    for (const auto& datagram : take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type
                != ControlType::negative_acknowledgement) {
            continue;
        }
        ++nak_datagrams;
        auto loss_payload = decoded.packet.payload;
        while (!loss_payload.empty()) {
            const auto loss =
                decode_loss_range(loss_payload);
            REQUIRE(loss);
            REQUIRE(decoded_range_count
                < decoded_ranges.size());
            decoded_ranges[decoded_range_count++] =
                loss.range;
            loss_payload = loss_payload.subspan(
                loss.bytes_consumed);
        }
    }
    REQUIRE_EQ(nak_datagrams, 1U);
    REQUIRE_EQ(decoded_range_count, 2U);
    REQUIRE_EQ(decoded_ranges[0].first,
        SequenceNumber{10});
    REQUIRE_EQ(decoded_ranges[0].last,
        SequenceNumber{10});
    REQUIRE_EQ(decoded_ranges[1].first,
        SequenceNumber{13});
    REQUIRE_EQ(decoded_ranges[1].last,
        SequenceNumber{13});
}

TEST(compat_runtime_file_mode_performs_partial_stream_io)
{
    const auto caller_channel =
        std::make_shared<DatagramChannel>();
    const auto listener_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 31},
        .port = 15'001,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 32},
        .port = 15'002,
    };

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(
                       TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size,
                   4),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::send_buffer_packets,
                   2),
        Error::none);
    std::uint64_t caller_now = 1'000'000;
    std::uint64_t listener_now = 1'000'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 320,
        .initial_sequence = SequenceNumber{100},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 310,
        .initial_sequence = SequenceNumber{100},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    const std::array<std::byte, 10> input{
        std::byte{'a'}, std::byte{'b'}, std::byte{'c'},
        std::byte{'d'}, std::byte{'e'}, std::byte{'f'},
        std::byte{'g'}, std::byte{'h'}, std::byte{'i'},
        std::byte{'j'}};
    const auto partial = caller.queue_stream(
        input, false, -1);
    REQUIRE_EQ(partial.status,
        MessageIoStatus::success);
    REQUIRE_EQ(partial.bytes, 8U);
    REQUIRE_EQ(caller.queue_stream(
                   std::span{input}.last(2),
                   false, -1)
                   .status,
        MessageIoStatus::would_block);

    (void)caller.poll();
    deliver(caller_output, listener, caller_endpoint);
    deliver(listener_output, caller, listener_endpoint);
    // File mode acknowledges on the 10 ms cadence rather than per packet, so
    // advance one interval and poll the listener for the cumulative ACK that
    // frees the caller's send buffer.
    caller_now += 11'000;
    listener_now += 11'000;
    (void)caller.poll();
    (void)listener.poll();
    deliver(caller_output, listener, caller_endpoint);
    deliver(listener_output, caller, listener_endpoint);

    std::array<std::byte, 3> first_read{};
    const auto first = listener.receive_stream(
        first_read, false, -1);
    REQUIRE_EQ(first.status, MessageIoStatus::success);
    REQUIRE_EQ(first.bytes, 3U);
    REQUIRE_EQ(first_read[0], std::byte{'a'});
    REQUIRE_EQ(first_read[2], std::byte{'c'});

    std::array<std::byte, 8> second_read{};
    const auto second = listener.receive_stream(
        second_read, false, -1);
    REQUIRE_EQ(second.status, MessageIoStatus::success);
    REQUIRE_EQ(second.bytes, 5U);
    REQUIRE_EQ(second_read[0], std::byte{'d'});
    REQUIRE_EQ(second_read[4], std::byte{'h'});

    REQUIRE_EQ(caller.queue_stream(
                   std::span{input}.last(2),
                   false, -1)
                   .bytes,
        2U);
}

#ifdef ENABLE_AEAD_API_PREVIEW
TEST(compat_runtime_gcm_file_mode_authenticates_partial_stream_io)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 33},
        .port = 15'003,
    };
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 34},
        .port = 15'004,
    };

    const CryptoConfiguration crypto_configuration {
        .passphrase = "authenticated file stream fixture",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 16,
        .refresh_rate_packets = 64,
        .preannouncement_packets = 8,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::crypto_mode,
                   static_cast<std::int64_t>(CryptoMode::aes_gcm)),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 4), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);

    std::uint64_t sender_now = 1'000'000;
    std::uint64_t receiver_now = 1'000'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 340,
        .initial_sequence = SequenceNumber {SequenceNumber::mask - 1U},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 330,
        .initial_sequence = SequenceNumber {SequenceNumber::mask - 1U},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    const std::array<std::byte, 10> input {std::byte {'a'}, std::byte {'b'},
        std::byte {'c'}, std::byte {'d'}, std::byte {'e'}, std::byte {'f'},
        std::byte {'g'}, std::byte {'h'}, std::byte {'i'}, std::byte {'j'}};
    const auto queued = sender.queue_stream(input, false, -1);
    REQUIRE_EQ(queued.status, MessageIoStatus::success);
    REQUIRE_EQ(queued.bytes, input.size());

    std::vector<std::vector<std::byte>> protected_datagrams;
    for (std::size_t attempt = 0;
        attempt < 12U && protected_datagrams.size() < 3U; ++attempt) {
        (void)sender.poll();
        for (auto& datagram : take_datagrams(sender_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                REQUIRE(decoded.packet.payload.size()
                    > srt_gcm_authentication_tag_size);
                protected_datagrams.push_back(std::move(datagram));
            } else {
                receiver.process_packet(decoded.packet, sender_endpoint);
            }
        }
        sender_now += 10'000;
    }
    REQUIRE_EQ(protected_datagrams.size(), 3U);
    std::array<std::uint32_t, 3> protected_sequences {};
    for (std::size_t index = 0; index < protected_datagrams.size(); ++index) {
        const auto decoded = decode_packet(protected_datagrams[index]);
        REQUIRE(decoded);
        protected_sequences[index] = decoded.packet.data.sequence.value();
    }
    REQUIRE_EQ(protected_sequences[0], SequenceNumber::mask - 1U);
    REQUIRE_EQ(protected_sequences[1], SequenceNumber::mask);
    REQUIRE_EQ(protected_sequences[2], 0U);

    auto forged = protected_datagrams.front();
    forged.back() ^= std::byte {0x01};
    const auto forged_packet = decode_packet(forged);
    REQUIRE(forged_packet);
    receiver.process_packet(forged_packet.packet, sender_endpoint);
    REQUIRE(!receiver.broken());

    for (const auto& datagram : protected_datagrams) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        receiver.process_packet(decoded.packet, sender_endpoint);
    }

    std::array<std::byte, 3> first {};
    const auto first_read = receiver.receive_stream(first, false, -1);
    REQUIRE_EQ(first_read.status, MessageIoStatus::success);
    REQUIRE_EQ(first_read.bytes, first.size());
    REQUIRE(std::equal(first.begin(), first.end(), input.begin()));

    std::array<std::byte, 8> remainder {};
    const auto second_read = receiver.receive_stream(remainder, false, -1);
    REQUIRE_EQ(second_read.status, MessageIoStatus::success);
    REQUIRE_EQ(second_read.bytes, 7U);
    REQUIRE(std::equal(
        remainder.begin(), remainder.begin() + 7, input.begin() + 3));

    const auto sender_statistics = sender.statistics(false, true);
    const auto receiver_statistics = receiver.statistics(false, true);
    REQUIRE_EQ(sender_statistics.total.sent.payload_bytes, input.size());
    REQUIRE_EQ(receiver_statistics.total.received.payload_bytes, input.size());
    REQUIRE_EQ(receiver_statistics.total.receiver_undecryptable.packets, 1U);
}
#endif

TEST(compat_runtime_uses_the_directly_selected_file_controller)
{
    const auto channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    SocketOptions options;
    REQUIRE_EQ(options.set_congestion_controller("file"),
        Error::none);
    REQUIRE_EQ(options.transmission_type(),
        TransmissionType::live);
    REQUIRE(options.message_api());

    std::uint64_t now = 100'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = {
            .address = {192, 0, 2, 41},
            .port = 16'001,
        },
        .peer_socket_id = 410,
        .initial_sequence = SequenceNumber{100},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const auto snapshot =
        runtime.statistics(false, true);
    REQUIRE_EQ(snapshot.instantaneous
            .congestion_window_packets,
        16U);
    REQUIRE(snapshot.instantaneous
            .packet_send_period_microseconds > 0.0);
}

TEST(compat_runtime_file_mode_retransmits_after_injected_sender_rto)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 42},
        .port = 16'002,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(
                       TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 4),
        Error::none);
    // Stay below the independent one-second keepalive deadline so this test
    // observes only sender-RTO traffic.
    std::uint64_t now = 100'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 420,
        .initial_sequence =
            SequenceNumber{SequenceNumber::mask},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 4> input{
        std::byte{'s'}, std::byte{'r'},
        std::byte{'t'}, std::byte{'!'}};
    REQUIRE_EQ(runtime.queue_stream(input, false, -1).bytes,
        input.size());
    (void)runtime.poll();
    const auto original_datagrams = take_datagrams(output);
    REQUIRE_EQ(original_datagrams.size(), 1U);
    const auto original = decode_packet(original_datagrams[0]);
    REQUIRE(original);
    REQUIRE_EQ(original.packet.data.sequence,
        SequenceNumber{SequenceNumber::mask});
    REQUIRE(!original.packet.data.retransmitted);

    now += 329'999;
    (void)runtime.poll();
    REQUIRE_EQ(take_datagrams(output).size(), 0U);
    ++now;
    (void)runtime.poll();
    const auto timeout_datagrams = take_datagrams(output);
    REQUIRE_EQ(timeout_datagrams.size(), 1U);
    const auto retransmission = decode_packet(timeout_datagrams[0]);
    REQUIRE(retransmission);
    REQUIRE_EQ(retransmission.packet.data.sequence,
        SequenceNumber{SequenceNumber::mask});
    REQUIRE(retransmission.packet.data.retransmitted);
}

TEST(compat_runtime_efficient_retransmission_waits_one_rtt)
{
    for (const auto mode : std::array {std::array {true, true, true, false},
             std::array {false, true, true, false},
             std::array {true, false, false, false},
             std::array {true, true, false, false},
             std::array {true, true, false, true},
             std::array {false, true, false, true}}) {
        for (const auto initial :
            {SequenceNumber {700}, SequenceNumber {SequenceNumber::mask}}) {
            const auto channel = std::make_shared<DatagramChannel>();
            CapturedDatagrams output;
            channel->set_send_hook_for_testing(capture_datagram, &output);
            const Ipv4Endpoint peer {{192, 0, 2, 43}, 16'003};
            std::uint64_t now = 100'000;
            SocketOptions options;
            if (mode[3]) {
                REQUIRE_EQ(
                    options.set(SocketOption::transmission_type,
                        static_cast<std::int64_t>(TransmissionType::file)),
                    Error::none);
            }
            ConnectionRuntime runtime {{
                .channel = channel,
                .peer = peer,
                .peer_socket_id = 430,
                .initial_sequence = initial,
                .options = options,
                .negotiated_options = {.periodic_nak = mode[2],
                    .peer_periodic_nak = mode[1]},
                .efficient_retransmission = mode[0],
                .origin = ConnectionRuntime::Clock::now(),
                .now_function = injected_now,
                .now_context = &now,
            }};
            const std::array payload {std::byte {'r'}};
            REQUIRE_EQ(
                runtime.queue_message(payload, 0, true, false, -1).status,
                MessageIoStatus::success);
            (void)runtime.poll();
            REQUIRE_EQ(take_datagrams(output).size(), 1U);
            std::array<std::byte, 64> storage {};
            const auto encoded = encode_reliability_action(
                {.kind = ReliabilityActionKind::loss_report,
                    .loss = {initial, initial}},
                PacketTimestamp {0}, 430, storage);
            REQUIRE(encoded);
            const auto nak =
                decode_packet(std::span {storage}.first(encoded.bytes_written));
            REQUIRE(nak);
            now += 1'000;
            runtime.process_packet(nak.packet, peer);
            (void)runtime.poll();
            REQUIRE_EQ(take_datagrams(output).size(), 1U);
            now += 99'999;
            runtime.process_packet(nak.packet, peer);
            (void)runtime.poll();
            REQUIRE_EQ(
                take_datagrams(output).size(), mode[0] && mode[1] ? 0U : 1U);
            // FileCC paces the aggressive third copy after the prior send.
            now += mode[3] && !mode[0] ? 1'000U : 1U;
            runtime.process_packet(nak.packet, peer);
            (void)runtime.poll();
            const auto repeated = take_datagrams(output);
            REQUIRE_EQ(repeated.size(), 1U);
            const auto data = decode_packet(repeated[0]);
            REQUIRE(data);
            REQUIRE(data.packet.data.retransmitted);
            REQUIRE_EQ(data.packet.data.sequence, initial);
        }
    }
}

TEST(compat_runtime_live_peer_periodic_nak_suppresses_blind_recovery)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {{192, 0, 2, 43}, 16'003};
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 4), Error::none);
    std::uint64_t now = 100'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 430,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {.periodic_nak = false,
            .retransmit_flag = true,
            .peer_periodic_nak = true},
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array input {
        std::byte {'t'}, std::byte {'a'}, std::byte {'i'}, std::byte {'l'}};
    REQUIRE_EQ(runtime.queue_message(input, 0, true, false, -1).status,
        MessageIoStatus::success);
    (void)runtime.poll();
    const auto originals = take_datagrams(output);
    REQUIRE_EQ(originals.size(), 1U);
    const auto original = decode_packet(originals[0]);
    REQUIRE(original);
    REQUIRE_EQ(original.packet.data.sequence, SequenceNumber {700});
    REQUIRE(!original.packet.data.retransmitted);

    // The peer's report policy controls sender recovery even when the local
    // receive direction has disabled periodic reports. Repeated overdue polls
    // must not emit DATA, but a real NAK must still select the packet.
    for (const auto time : {429'999ULL, 430'000ULL, 900'000ULL}) {
        now = time;
        (void)runtime.poll();
        REQUIRE_EQ(take_datagrams(output).size(), 0U);
    }
    std::array<std::byte, 64> storage {};
    const auto encoded = encode_reliability_action(
        {.kind = ReliabilityActionKind::loss_report,
            .loss = {SequenceNumber {700}, SequenceNumber {700}}},
        PacketTimestamp {0}, 430, storage);
    REQUIRE(encoded);
    const auto nak =
        decode_packet(std::span {storage}.first(encoded.bytes_written));
    REQUIRE(nak);
    runtime.process_packet(nak.packet, peer);
    (void)runtime.poll();
    const auto recovered = take_datagrams(output);
    REQUIRE_EQ(recovered.size(), 1U);
    const auto retransmission = decode_packet(recovered[0]);
    REQUIRE(retransmission);
    REQUIRE_EQ(retransmission.packet.data.sequence, SequenceNumber {700});
    REQUIRE(retransmission.packet.data.retransmitted);
}

namespace {
void check_row_fec_recovery(bool inject_oversized_source)
{
    const auto caller_channel =
        std::make_shared<DatagramChannel>();
    const auto listener_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 31},
        .port = 14'101,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 32},
        .port = 14'102,
    };

    SocketOptions options;
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:2,rows:1,arq:always"),
        Error::none);
    std::uint64_t caller_now = 100'000;
    std::uint64_t listener_now = 100'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 320,
        .initial_sequence = SequenceNumber{500},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 310,
        .initial_sequence = SequenceNumber{500},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    const std::array first{std::byte{'A'}};
    const std::array second{std::byte{'B'}};
    REQUIRE_EQ(caller.queue_message(
                   first, 0, false, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(caller.queue_message(
                   second, 0, false, false, -1).status,
        MessageIoStatus::success);

    (void)caller.poll();
    caller_now += 10U;
    (void)caller.poll();
    caller_now += 10U;
    (void)caller.poll();
    const auto outgoing =
        take_datagrams(caller_output);
    REQUIRE_EQ(outgoing.size(), 3U);

    if (inject_oversized_source) {
        std::array<std::byte, maximum_data_payload_size + 1> oversized {};
        for (const auto& datagram : outgoing) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.data.message_number != 0U
                && decoded.packet.data.sequence == SequenceNumber {500}) {
                auto invalid = decoded.packet;
                invalid.payload = oversized;
                listener.process_packet(invalid, caller_endpoint);
            }
        }
    }
    std::size_t source_packets = 0;
    std::size_t filter_packets = 0;
    // Deliver parity before the surviving source packet. This exercises the
    // receive-batch path where that source completes reconstruction and the
    // transient gap must not escape as an unnecessary NAK.
    for (const auto& datagram : outgoing) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.data.message_number == 0U) {
            ++filter_packets;
            listener.process_packet(
                decoded.packet, caller_endpoint);
        } else {
            ++source_packets;
        }
    }
    for (const auto& datagram : outgoing) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.data.message_number != 0U
            && decoded.packet.data.sequence
                != SequenceNumber{500}) {
            listener.process_packet(
                decoded.packet, caller_endpoint);
        }
    }
    REQUIRE_EQ(source_packets, 2U);
    REQUIRE_EQ(filter_packets, 1U);

    std::array<std::byte, 8> received_bytes{};
    const auto recovered = listener.receive_message(
        received_bytes, false, -1);
    REQUIRE_EQ(recovered.status,
        MessageIoStatus::success);
    REQUIRE_EQ(recovered.first_sequence,
        SequenceNumber{500});
    REQUIRE_EQ(recovered.bytes, 1U);
    REQUIRE_EQ(received_bytes[0], std::byte{'A'});
    const auto following = listener.receive_message(
        received_bytes, false, -1);
    REQUIRE_EQ(following.status,
        MessageIoStatus::success);
    REQUIRE_EQ(following.first_sequence,
        SequenceNumber{501});
    REQUIRE_EQ(following.bytes, 1U);
    REQUIRE_EQ(received_bytes[0], std::byte{'B'});

    const auto sender_statistics =
        caller.statistics(false, true);
    REQUIRE_EQ(sender_statistics.total.sent.packets,
        3U);
    REQUIRE_EQ(
        sender_statistics.total.sent_unique.packets,
        2U);
    REQUIRE_EQ(
        sender_statistics.total.sender_filter_extra,
        1U);
    const auto receiver_statistics =
        listener.statistics(false, true);
    REQUIRE_EQ(
        receiver_statistics.total.received.packets,
        2U);
    REQUIRE_EQ(
        receiver_statistics.total.received_unique.packets,
        2U);
    REQUIRE_EQ(
        receiver_statistics.total.receiver_filter_extra,
        1U);
    REQUIRE_EQ(
        receiver_statistics.total.receiver_filter_supply,
        1U);
    for (const auto& datagram :
         take_datagrams(listener_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.kind
            != PacketKind::control
            || decoded.packet.control.type
                != ControlType::
                    negative_acknowledgement);
    }
}
} // namespace

TEST(compat_runtime_row_fec_reconstructs_a_dropped_source_packet)
{
    check_row_fec_recovery(false);
}

TEST(compat_runtime_oversized_source_cannot_poison_fec_recovery)
{
    check_row_fec_recovery(true);
}

TEST(compat_runtime_rejected_fec_recovery_is_reported_for_on_request_arq)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint {
        .address = {192, 0, 2, 35},
        .port = 14'105,
    };
    const Ipv4Endpoint listener_endpoint {
        .address = {192, 0, 2, 36},
        .port = 14'106,
    };
    SocketOptions options;
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:2,arq:onreq"), Error::none);
    // The runtime rejects the recovery of 500, as for one under a key that
    // is not installed yet; the filter believes it repaired.
    struct Rejection {
        static bool keep(
            void*, SequenceNumber sequence, bool reconstructed) noexcept
        {
            return !reconstructed || sequence != SequenceNumber {500};
        }
    };
    std::uint64_t caller_now = 100'000;
    std::uint64_t listener_now = 100'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller {{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 324,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener {{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 314,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &listener_now,
        .fec_packet_hook_for_testing = Rejection::keep,
    }};
    for (char value : {'A', 'B', 'C', 'D'}) {
        const std::array payload {static_cast<std::byte>(value)};
        REQUIRE_EQ(caller.queue_message(payload, 0, false, false, -1).status,
            MessageIoStatus::success);
    }
    for (int step = 0; step < 12; ++step) {
        (void)caller.poll();
        caller_now += 10U;
    }

    // 500 and 502 are lost. The column parity that completes last rebuilds
    // both in one batch; 500 is rejected, 502 must still be delivered.
    std::vector<PacketView> parity;
    std::vector<std::vector<std::byte>> datagrams =
        take_datagrams(caller_output);
    for (const auto& datagram : datagrams) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        const auto& packet = decoded.packet;
        if (packet.kind != PacketKind::data)
            continue;
        if (packet.data.message_number == 0U) {
            parity.push_back(packet);
            continue;
        }
        if (packet.data.sequence != SequenceNumber {500}
            && packet.data.sequence != SequenceNumber {502})
            listener.process_packet(packet, caller_endpoint);
    }
    REQUIRE(!parity.empty());
    for (const auto& packet : parity)
        listener.process_packet(packet, caller_endpoint);
    REQUIRE(!listener.broken());
    // 502 is supplied; the rejected 500 is not.
    REQUIRE_EQ(
        listener.statistics(false, true).total.receiver_filter_supply, 1U);
    listener_now += 20'000U;
    (void)listener.poll();

    // On-request ARQ asks for 500 again.
    bool nak_for_500 = false;
    for (const auto& datagram : take_datagrams(listener_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type
                != ControlType::negative_acknowledgement)
            continue;
        const auto loss = decode_loss_range(decoded.packet.payload);
        REQUIRE(loss);
        nak_for_500 |= loss.range.first == SequenceNumber {500}
            || loss.range.last == SequenceNumber {500};
    }
    REQUIRE(nak_for_500);
}

namespace {
struct FecSourceRejectionFixture {
    const Ipv4Endpoint peer {.address = {192, 0, 2, 36}, .port = 14'106};
    std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    std::uint64_t now = 100'000;
    SequenceNumber rejected;
    bool reject_source = true;
    std::unique_ptr<ConnectionRuntime> runtime;

    FecSourceRejectionFixture(std::string_view filter, SequenceNumber first,
        SequenceNumber rejected_sequence)
        : rejected(rejected_sequence)
    {
        channel->set_send_hook_for_testing(capture_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(options.set_packet_filter(filter), Error::none);
        runtime = std::make_unique<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = peer,
                .peer_socket_id = 360,
                .initial_sequence = first,
                .flow_window_packets = 256,
                .options = options,
                .negotiated_options = {.retransmit_flag = true},
                .origin = ConnectionRuntime::Clock::now(),
                .now_function = injected_now,
                .now_context = &now,
                .fec_packet_hook_for_testing =
                    [](void* context, SequenceNumber sequence,
                        bool reconstructed) noexcept {
                        const auto& fixture =
                            *static_cast<FecSourceRejectionFixture*>(context);
                        return reconstructed || !fixture.reject_source
                            || sequence != fixture.rejected;
                    },
                .fec_packet_context_for_testing = this,
            });
    }

    static PacketView source(
        SequenceNumber sequence, std::span<const std::byte> payload)
    {
        return {.kind = PacketKind::data,
            .data = {.sequence = sequence,
                .message_number = sequence.value() + 1U,
                .boundary = MessageBoundary::solo},
            .payload = payload};
    }

    std::vector<SequenceRange> take_loss_reports()
    {
        std::vector<SequenceRange> ranges;
        for (const auto& datagram : take_datagrams(output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind != PacketKind::control
                || decoded.packet.control.type
                    != ControlType::negative_acknowledgement)
                continue;
            auto payload = decoded.packet.payload;
            while (!payload.empty()) {
                const auto loss = decode_loss_range(payload);
                REQUIRE(loss);
                ranges.push_back(loss.range);
                payload = payload.subspan(loss.bytes_consumed);
            }
        }
        return ranges;
    }
};
} // namespace

TEST(compat_runtime_rejected_fec_source_preserves_reconstruction_and_arq_policy)
{
    const auto first = SequenceNumber {500};
    const auto second = first.next();
    const std::array first_payload {std::byte {'A'}};
    const std::array second_payload {std::byte {'B'}};
    for (const bool on_request : {true, false}) {
        const auto filter = on_request ? "fec,cols:2,rows:1,arq:onreq"
                                       : "fec,cols:2,rows:1,arq:never";
        FecSourceRejectionFixture fixture {filter, first, second};
        const auto original = fixture.source(first, first_payload);
        auto source = fixture.source(second, second_payload);
        RowFecEncoder encoder {
            parse_packet_filter_configuration(filter).configuration, first, 4};
        REQUIRE_EQ(encoder.feed_source(original), Error::none);
        REQUIRE_EQ(encoder.feed_source(source), Error::none);
        const auto parity = encoder.control_packet();
        REQUIRE(parity.has_value());
        fixture.runtime->process_packet({.kind = PacketKind::data,
                                            .data = parity->header,
                                            .payload = parity->payload},
            fixture.peer);
        fixture.runtime->process_packet(source, fixture.peer);

        REQUIRE(!fixture.runtime->broken());
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.receiver_filter_supply,
            1U);
        const auto losses = fixture.take_loss_reports();
        REQUIRE_EQ(losses.size(), on_request ? 1U : 0U);
        if (on_request) {
            REQUIRE_EQ(losses.front().first, second);
            REQUIRE_EQ(losses.front().last, second);
        }

        std::array<std::byte, 8> bytes {};
        const auto recovered =
            fixture.runtime->receive_message(bytes, false, -1);
        REQUIRE_EQ(recovered.status, MessageIoStatus::success);
        REQUIRE_EQ(recovered.first_sequence, first);
        REQUIRE_EQ(bytes[0], first_payload[0]);
        REQUIRE_EQ(fixture.runtime->receive_message(bytes, false, -1).status,
            MessageIoStatus::would_block);
        if (on_request) {
            fixture.reject_source = false;
            source.data.retransmitted = true;
            fixture.runtime->process_packet(source, fixture.peer);
            const auto retried =
                fixture.runtime->receive_message(bytes, false, -1);
            REQUIRE_EQ(retried.status, MessageIoStatus::success);
            REQUIRE_EQ(retried.first_sequence, second);
            REQUIRE_EQ(bytes[0], second_payload[0]);
        }
    }
}

TEST(compat_runtime_rejected_fec_source_reports_expiry_without_reconstruction)
{
    FecSourceRejectionFixture fixture {"fec,cols:4,rows:1,arq:onreq",
        SequenceNumber {100}, SequenceNumber {106}};
    const std::array payload {std::byte {'x'}};
    for (const std::uint32_t sequence : {102U, 103U, 104U, 105U}) {
        fixture.runtime->process_packet(
            fixture.source(SequenceNumber {sequence}, payload), fixture.peer);
        ++fixture.now;
    }
    REQUIRE(fixture.take_loss_reports().empty());
    fixture.runtime->process_packet(
        fixture.source(SequenceNumber {106}, payload), fixture.peer);

    REQUIRE(!fixture.runtime->broken());
    const auto stats = fixture.runtime->statistics(false, true);
    REQUIRE_EQ(stats.total.receiver_filter_supply, 0U);
    REQUIRE_EQ(stats.total.receiver_filter_loss, 3U);
    auto losses = fixture.take_loss_reports();
    REQUIRE_EQ(losses.size(), 2U);
    std::sort(losses.begin(), losses.end(),
        [](const SequenceRange& left, const SequenceRange& right) {
            return left.first.value() < right.first.value();
        });
    REQUIRE_EQ(losses[0].first, SequenceNumber {100});
    REQUIRE_EQ(losses[0].last, SequenceNumber {101});
    REQUIRE_EQ(losses[1].first, SequenceNumber {106});
    REQUIRE_EQ(losses[1].last, SequenceNumber {106});
}

TEST(compat_runtime_fec_parity_with_retransmit_flag_is_not_counted_as_retrans)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint {
        .address = {192, 0, 2, 33},
        .port = 14'103,
    };
    const Ipv4Endpoint listener_endpoint {
        .address = {192, 0, 2, 34},
        .port = 14'104,
    };

    SocketOptions options;
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:1,arq:never"), Error::none);
    std::uint64_t caller_now = 100'000;
    std::uint64_t listener_now = 100'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller {{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 322,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener {{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 312,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    const std::array first {std::byte {'A'}};
    const std::array second {std::byte {'B'}};
    REQUIRE_EQ(caller.queue_message(first, 0, false, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(caller.queue_message(second, 0, false, false, -1).status,
        MessageIoStatus::success);

    for (int step = 0; step < 3; ++step) {
        (void)caller.poll();
        caller_now += 10U;
    }
    const auto outgoing = take_datagrams(caller_output);
    REQUIRE_EQ(outgoing.size(), 3U);

    std::vector<std::byte> surviving_datagram;
    bool delivered_parity = false;
    for (const auto& datagram : outgoing) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.data.message_number == 0U) {
            auto parity = decoded.packet;
            parity.data.retransmitted = true;
            listener.process_packet(parity, caller_endpoint);
            delivered_parity = true;
        } else if (decoded.packet.data.sequence != SequenceNumber {500}) {
            listener.process_packet(decoded.packet, caller_endpoint);
            surviving_datagram = datagram;
        }
    }
    REQUIRE(delivered_parity);
    REQUIRE(!surviving_datagram.empty());

    std::array<std::byte, 8> received_bytes {};
    const auto recovered = listener.receive_message(received_bytes, false, -1);
    REQUIRE_EQ(recovered.status, MessageIoStatus::success);
    REQUIRE_EQ(recovered.first_sequence, SequenceNumber {500});
    REQUIRE_EQ(received_bytes[0], std::byte {'A'});
    const auto following = listener.receive_message(received_bytes, false, -1);
    REQUIRE_EQ(following.status, MessageIoStatus::success);
    REQUIRE_EQ(following.first_sequence, SequenceNumber {501});
    REQUIRE_EQ(received_bytes[0], std::byte {'B'});

    const auto after_fec = listener.statistics(false, true);
    REQUIRE_EQ(after_fec.total.receiver_filter_extra, 1U);
    REQUIRE_EQ(after_fec.total.receiver_filter_supply, 1U);
    REQUIRE_EQ(after_fec.total.received_retransmitted.packets, 0U);

    // Genuine retransmitted media packets still increment pktRcvRetrans.
    const auto retrans_decoded = decode_packet(surviving_datagram);
    REQUIRE(retrans_decoded);
    auto retrans_packet = retrans_decoded.packet;
    retrans_packet.data.retransmitted = true;
    listener.process_packet(retrans_packet, caller_endpoint);
    const auto after_retrans = listener.statistics(false, true);
    REQUIRE_EQ(after_retrans.total.receiver_filter_extra, 1U);
    REQUIRE_EQ(after_retrans.total.received_retransmitted.packets, 1U);
}

TEST(compat_runtime_fec_parity_without_decoder_is_not_counted_as_retrans)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 35}, .port = 14'105};
    SocketOptions options;
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:1,arq:never"), Error::none);
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 350,
        .initial_sequence = SequenceNumber {800},
        // One receive slot cannot hold a two-packet FEC row. The session
        // consumes filter control packets without a runtime decoder.
        .flow_window_packets = 1,
        .options = options,
        .negotiated_options = {.retransmit_flag = true},
        .origin = ConnectionRuntime::Clock::now(),
    }};

    std::array<std::byte, 8> recovery_payload {};
    REQUIRE_EQ(encode_fec_control_header({}, recovery_payload), Error::none);
    const PacketView parity {
        .kind = PacketKind::data,
        .data = {.sequence = SequenceNumber {801},
            .message_number = 0,
            .boundary = MessageBoundary::solo,
            .retransmitted = true},
        .payload = recovery_payload,
    };
    runtime.process_packet(parity, peer);

    const auto snapshot = runtime.statistics(false, true);
    REQUIRE_EQ(snapshot.total.received.packets, 1U);
    REQUIRE_EQ(snapshot.total.received_unique.packets, 0U);
    REQUIRE_EQ(snapshot.total.receiver_filter_extra, 1U);
    REQUIRE_EQ(snapshot.total.receiver_filter_supply, 0U);
    REQUIRE_EQ(snapshot.total.received_retransmitted.packets, 0U);
    SRT_TRACEBSTATS stats {};
    populate_trace_statistics(snapshot, stats);
    REQUIRE_EQ(stats.pktRcvFilterExtra, 1);
    REQUIRE_EQ(stats.pktRcvRetrans, 0);

    const std::array media_payload {std::byte {'A'}};
    const PacketView retransmission {
        .kind = PacketKind::data,
        .data = {.sequence = SequenceNumber {800},
            .message_number = 1,
            .boundary = MessageBoundary::solo,
            .retransmitted = true},
        .payload = media_payload,
    };
    runtime.process_packet(retransmission, peer);
    populate_trace_statistics(runtime.statistics(false, true), stats);
    REQUIRE_EQ(stats.pktRcvFilterExtra, 1);
    REQUIRE_EQ(stats.pktRcvRetrans, 1);
}

TEST(compat_runtime_onreq_fec_reports_only_expired_row_losses)
{
    const auto channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 36},
        .port = 14'106,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:4,rows:1,arq:onreq"),
        Error::none);
    std::uint64_t now = 300'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 360,
        .initial_sequence = SequenceNumber{100},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {
            .periodic_nak = true,
            .retransmit_flag = true,
        },
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array payload{std::byte{'x'}};
    const auto source = [&](std::uint32_t sequence) {
        return PacketView{
            .kind = PacketKind::data,
            .data = {
                .sequence = SequenceNumber{sequence},
                .message_number = sequence + 1U,
                .boundary = MessageBoundary::solo,
                .destination_socket_id = 360,
            },
            .payload = payload,
        };
    };

    for (const std::uint32_t sequence :
         {102U, 103U, 104U, 105U}) {
        runtime.process_packet(source(sequence), peer);
        ++now;
    }
    for (const auto& datagram :
         take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.kind
                != PacketKind::control
            || decoded.packet.control.type
                != ControlType::
                    negative_acknowledgement);
    }

    runtime.process_packet(source(106U), peer);
    std::size_t negative_acknowledgements = 0;
    for (const auto& datagram :
         take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type
                != ControlType::
                    negative_acknowledgement) {
            continue;
        }
        ++negative_acknowledgements;
        const auto loss =
            decode_loss_range(decoded.packet.payload);
        REQUIRE(loss);
        REQUIRE_EQ(
            loss.range.first, SequenceNumber{100});
        REQUIRE_EQ(
            loss.range.last, SequenceNumber{101});
        REQUIRE_EQ(
            loss.bytes_consumed,
            decoded.packet.payload.size());
    }
    REQUIRE_EQ(negative_acknowledgements, 1U);

    const auto statistics =
        runtime.statistics(false, true);
    REQUIRE_EQ(
        statistics.total.receiver_filter_loss, 2U);
}

TEST(compat_runtime_column_fec_reconstructs_a_dropped_source_packet)
{
    const auto caller_channel =
        std::make_shared<DatagramChannel>();
    const auto listener_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 37},
        .port = 14'107,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 38},
        .port = 14'108,
    };

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size,
                   4),
        Error::none);
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:2,rows:-2,"
                   "layout:even,arq:onreq"),
        Error::none);
    std::uint64_t caller_now = 400'000;
    std::uint64_t listener_now = 400'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 380,
        .initial_sequence = SequenceNumber{500},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {
            .periodic_nak = true,
            .retransmit_flag = true,
        },
        .origin = origin,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 370,
        .initial_sequence = SequenceNumber{500},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {
            .periodic_nak = true,
            .retransmit_flag = true,
        },
        .origin = origin,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    for (const std::byte value :
         {std::byte{'A'}, std::byte{'B'},
             std::byte{'C'}, std::byte{'D'}}) {
        const std::array payload{value};
        REQUIRE_EQ(caller.queue_message(
                       payload, 0, false, false, -1)
                       .status,
            MessageIoStatus::success);
    }
    for (std::size_t attempt = 0;
         attempt < 20U; ++attempt) {
        (void)caller.poll();
        caller_now += 10U;
    }
    const auto outgoing =
        take_datagrams(caller_output);
    REQUIRE_EQ(outgoing.size(), 6U);

    std::size_t source_packets = 0;
    std::size_t filter_packets = 0;
    for (const auto& datagram : outgoing) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.data.message_number == 0U) {
            ++filter_packets;
        } else {
            ++source_packets;
            if (decoded.packet.data.sequence
                == SequenceNumber{500}) {
                continue;
            }
        }
        listener.process_packet(
            decoded.packet, caller_endpoint);
        ++listener_now;
    }
    REQUIRE_EQ(source_packets, 4U);
    REQUIRE_EQ(filter_packets, 2U);

    std::array<std::byte, 4> received_bytes{};
    for (std::uint32_t index = 0;
         index < 4U; ++index) {
        const auto received =
            listener.receive_message(
                received_bytes, false, -1);
        REQUIRE_EQ(received.status,
            MessageIoStatus::success);
        REQUIRE_EQ(received.first_sequence,
            SequenceNumber{500U + index});
        REQUIRE_EQ(received.bytes, 1U);
        REQUIRE_EQ(
            received_bytes[0],
            static_cast<std::byte>(
                static_cast<unsigned char>('A')
                + index));
    }

    const auto sender_statistics =
        caller.statistics(false, true);
    REQUIRE_EQ(
        sender_statistics.total.sent.packets, 6U);
    REQUIRE_EQ(
        sender_statistics.total.sent_unique.packets,
        4U);
    REQUIRE_EQ(
        sender_statistics.total.sender_filter_extra,
        2U);
    const auto receiver_statistics =
        listener.statistics(false, true);
    REQUIRE_EQ(
        receiver_statistics
            .total.receiver_filter_extra,
        2U);
    REQUIRE_EQ(
        receiver_statistics
            .total.receiver_filter_supply,
        1U);
    REQUIRE_EQ(
        receiver_statistics
            .total.receiver_filter_loss,
        0U);
    for (const auto& datagram :
         take_datagrams(listener_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.kind
                != PacketKind::control
            || decoded.packet.control.type
                != ControlType::
                    negative_acknowledgement);
    }
}

TEST(compat_runtime_column_fec_onreq_reports_expired_groups)
{
    const auto channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 39},
        .port = 14'109,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:3,rows:-2,"
                   "layout:even,arq:onreq"),
        Error::none);
    std::uint64_t now = 500'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 390,
        .initial_sequence = SequenceNumber{600},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {
            .periodic_nak = true,
            .retransmit_flag = true,
        },
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array payload{std::byte{'x'}};
    const auto source = [&](std::uint32_t sequence) {
        return PacketView{
            .kind = PacketKind::data,
            .data = {
                .sequence = SequenceNumber{sequence},
                .message_number = sequence + 1U,
                .boundary = MessageBoundary::solo,
                .destination_socket_id = 390,
            },
            .payload = payload,
        };
    };

    for (const std::uint32_t sequence :
         {601U, 603U, 604U}) {
        runtime.process_packet(source(sequence), peer);
        ++now;
    }
    for (const auto& datagram :
         take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.kind
                != PacketKind::control
            || decoded.packet.control.type
                != ControlType::
                    negative_acknowledgement);
    }

    runtime.process_packet(source(606U), peer);
    std::vector<SequenceNumber> losses;
    std::size_t negative_acknowledgements = 0;
    for (const auto& datagram :
         take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type
                != ControlType::
                    negative_acknowledgement) {
            continue;
        }
        ++negative_acknowledgements;
        auto remaining = decoded.packet.payload;
        while (!remaining.empty()) {
            const auto loss =
                decode_loss_range(remaining);
            REQUIRE(loss);
            REQUIRE_EQ(
                loss.range.first, loss.range.last);
            losses.push_back(loss.range.first);
            remaining = remaining.subspan(
                loss.bytes_consumed);
        }
    }
    REQUIRE_EQ(negative_acknowledgements, 1U);
    const std::vector<SequenceNumber> expected{
        SequenceNumber{600},
        SequenceNumber{602},
        SequenceNumber{605},
    };
    REQUIRE_EQ(losses, expected);
    const auto statistics =
        runtime.statistics(false, true);
    REQUIRE_EQ(
        statistics.total.receiver_filter_loss, 3U);
}

TEST(compat_runtime_matrix_fec_recovers_a_recursive_loss_chain)
{
    const auto caller_channel =
        std::make_shared<DatagramChannel>();
    const auto listener_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 40},
        .port = 14'110,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 41},
        .port = 14'111,
    };

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size,
                   4),
        Error::none);
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:3,rows:3,"
                   "layout:even,arq:onreq"),
        Error::none);
    std::uint64_t caller_now = 600'000;
    std::uint64_t listener_now = 600'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 410,
        .initial_sequence = SequenceNumber{700},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {
            .periodic_nak = true,
            .retransmit_flag = true,
        },
        .origin = origin,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 400,
        .initial_sequence = SequenceNumber{700},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options = {
            .periodic_nak = true,
            .retransmit_flag = true,
        },
        .origin = origin,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    for (std::uint32_t index = 0;
         index < 9U; ++index) {
        const std::array payload{
            static_cast<std::byte>(
                static_cast<unsigned char>('A')
                + index)};
        REQUIRE_EQ(caller.queue_message(
                       payload, 0, false, false, -1)
                       .status,
            MessageIoStatus::success);
    }
    for (std::size_t attempt = 0;
         attempt < 50U; ++attempt) {
        (void)caller.poll();
        caller_now += 10U;
    }
    const auto outgoing =
        take_datagrams(caller_output);
    REQUIRE_EQ(outgoing.size(), 15U);

    std::size_t source_packets = 0;
    std::size_t filter_packets = 0;
    for (const auto& datagram : outgoing) {
        const auto decoded =
            decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.data.message_number == 0U) {
            ++filter_packets;
        } else {
            ++source_packets;
            const std::uint32_t index =
                (decoded.packet.data.sequence.value()
                    - 700U)
                & SequenceNumber::mask;
            if (index == 0U || index == 1U
                || index == 3U || index == 5U
                || index == 8U) {
                continue;
            }
        }
        listener.process_packet(
            decoded.packet, caller_endpoint);
        ++listener_now;
    }
    REQUIRE_EQ(source_packets, 9U);
    REQUIRE_EQ(filter_packets, 6U);

    std::array<std::byte, 4> received_bytes{};
    for (std::uint32_t index = 0;
         index < 9U; ++index) {
        const auto received =
            listener.receive_message(
                received_bytes, false, -1);
        REQUIRE_EQ(received.status,
            MessageIoStatus::success);
        REQUIRE_EQ(received.first_sequence,
            SequenceNumber{700U + index});
        REQUIRE_EQ(received.bytes, 1U);
        REQUIRE_EQ(
            received_bytes[0],
            static_cast<std::byte>(
                static_cast<unsigned char>('A')
                + index));
    }

    const auto sender_statistics =
        caller.statistics(false, true);
    REQUIRE_EQ(
        sender_statistics.total.sent.packets, 15U);
    REQUIRE_EQ(
        sender_statistics.total.sent_unique.packets,
        9U);
    REQUIRE_EQ(
        sender_statistics.total.sender_filter_extra,
        6U);
    const auto receiver_statistics =
        listener.statistics(false, true);
    REQUIRE_EQ(
        receiver_statistics
            .total.receiver_filter_extra,
        6U);
    REQUIRE_EQ(
        receiver_statistics
            .total.receiver_filter_supply,
        5U);
    REQUIRE_EQ(
        receiver_statistics
            .total.receiver_filter_loss,
        0U);
    for (const auto& datagram :
         take_datagrams(listener_output)) {
        const auto decoded =
            decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.kind
                != PacketKind::control
            || decoded.packet.control.type
                != ControlType::
                    negative_acknowledgement);
    }
}

TEST(compat_runtime_row_fec_reconstructs_encrypted_wire_payload)
{
    const auto caller_channel =
        std::make_shared<DatagramChannel>();
    const auto listener_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 33},
        .port = 14'103,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 34},
        .port = 14'104,
    };

    const CryptoConfiguration crypto_configuration{
        .passphrase = "fec encrypted fixture",
        .key_length = 16,
        .refresh_rate_packets = 100,
        .preannouncement_packets = 10,
    };
    auto caller_crypto =
        std::make_shared<CryptoSession>(
            crypto_configuration);
    auto listener_crypto =
        std::make_shared<CryptoSession>(
            crypto_configuration);
    REQUIRE_EQ(caller_crypto->start_initiator(),
        Error::none);
    REQUIRE_EQ(listener_crypto->accept_key_material(
                   caller_crypto->pending_key_material(),
                   true),
        Error::none);
    REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                   listener_crypto->key_material_response(),
                   true),
        Error::none);
    confirm_directional_test_keys(*caller_crypto, *listener_crypto);

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 16),
        Error::none);
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:2,rows:1,arq:always"),
        Error::none);
    std::uint64_t caller_now = 200'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 340,
        .initial_sequence = SequenceNumber{700},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = caller_crypto,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 330,
        .initial_sequence = SequenceNumber{700},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = listener_crypto,
    }};

    constexpr std::string_view first = "secret-A";
    constexpr std::string_view second = "secret-B";
    REQUIRE_EQ(caller.queue_message(
                   std::as_bytes(std::span{
                       first.data(), first.size()}),
                   0, false, false, -1)
                   .status,
        MessageIoStatus::success);
    REQUIRE_EQ(caller.queue_message(
                   std::as_bytes(std::span{
                       second.data(), second.size()}),
                   0, false, false, -1)
                   .status,
        MessageIoStatus::success);
    (void)caller.poll();
    caller_now += 10U;
    (void)caller.poll();
    caller_now += 10U;
    (void)caller.poll();

    const auto outgoing =
        take_datagrams(caller_output);
    REQUIRE_EQ(outgoing.size(), 3U);
    for (const auto& datagram : outgoing) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        REQUIRE_EQ(decoded.packet.data.encryption_key, EncryptionKey::odd);
        if (decoded.packet.data.message_number == 0U
            || decoded.packet.data.sequence
                != SequenceNumber{700}) {
            listener.process_packet(
                decoded.packet, caller_endpoint);
        }
    }

    std::array<std::byte, 32> received_bytes{};
    const auto recovered = listener.receive_message(
        received_bytes, false, -1);
    REQUIRE_EQ(recovered.status,
        MessageIoStatus::success);
    REQUIRE_EQ(recovered.bytes, first.size());
    REQUIRE(std::equal(
        std::as_bytes(std::span{
            first.data(), first.size()}).begin(),
        std::as_bytes(std::span{
            first.data(), first.size()}).end(),
        received_bytes.begin()));
    const auto following = listener.receive_message(
        received_bytes, false, -1);
    REQUIRE_EQ(following.status,
        MessageIoStatus::success);
    REQUIRE_EQ(following.bytes, second.size());
    REQUIRE(std::equal(
        std::as_bytes(std::span{
            second.data(), second.size()}).begin(),
        std::as_bytes(std::span{
            second.data(), second.size()}).end(),
        received_bytes.begin()));
    REQUIRE(!listener.broken());
}

TEST(compat_runtime_gcm_row_fec_authenticates_reconstructed_wire_payload)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 73},
        .port = 14'503,
    };
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 74},
        .port = 14'504,
    };
    const CryptoConfiguration crypto_configuration {
        .passphrase = "authenticated row fec fixture",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32,
        .refresh_rate_packets = 64,
        .preannouncement_packets = 8,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:1,arq:onreq"), Error::none);
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t sender_now = 1'600'000;
    std::uint64_t receiver_now = 1'600'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 740,
        .initial_sequence = SequenceNumber {1'000},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 730,
        .initial_sequence = SequenceNumber {1'000},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .peer_idle_timeout_milliseconds = 5,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    const auto send_row = [&](std::byte first, std::byte second) {
        REQUIRE_EQ(
            sender.queue_message(std::span {&first, 1U}, 0, false, false, -1)
                .status,
            MessageIoStatus::success);
        REQUIRE_EQ(
            sender.queue_message(std::span {&second, 1U}, 0, false, false, -1)
                .status,
            MessageIoStatus::success);
        for (std::size_t attempt = 0; attempt < 12U; ++attempt) {
            (void)sender.poll();
            sender_now += 10U;
        }
        REQUIRE(!sender.broken());
        return take_datagrams(sender_output);
    };

    auto first_row = send_row(std::byte {'A'}, std::byte {'B'});
    REQUIRE(first_row.size() >= 3U);
    std::vector<std::byte> first_source;
    std::vector<std::byte> second_source;
    std::vector<std::byte> parity;
    for (const auto& datagram : first_row) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::data) {
            receiver.process_packet(decoded.packet, sender_endpoint);
            continue;
        }
        if (decoded.packet.data.message_number == 0U) {
            parity = datagram;
        } else if (decoded.packet.data.sequence == SequenceNumber {1'000}) {
            first_source = datagram;
        } else {
            second_source = datagram;
        }
    }
    REQUIRE(!first_source.empty());
    REQUIRE(!second_source.empty());
    REQUIRE(!parity.empty());
    const auto first_packet = decode_packet(first_source);
    const auto second_packet = decode_packet(second_source);
    const auto parity_packet = decode_packet(parity);
    REQUIRE(first_packet);
    REQUIRE(second_packet);
    REQUIRE(parity_packet);
    const auto parity_fields =
        decode_fec_control_payload(parity_packet.packet.payload);
    REQUIRE(parity_fields);
    REQUIRE_EQ(parity_fields.payload_recovery.size(),
        16U + srt_gcm_authentication_tag_size);
    for (std::size_t index = 0; index < second_packet.packet.payload.size();
        ++index) {
        REQUIRE_EQ(parity_fields.payload_recovery[index],
            first_packet.packet.payload[index]
                ^ second_packet.packet.payload[index]);
    }

    receiver.process_packet(first_packet.packet, sender_endpoint);
    auto corrupted_parity = parity;
    corrupted_parity[packet_header_size + fec_filter_header_size + 10U] ^=
        std::byte {0x01};
    const auto corrupted_packet = decode_packet(corrupted_parity);
    REQUIRE(corrupted_packet);
    receiver.process_packet(corrupted_packet.packet, sender_endpoint);

    std::array<std::byte, 16> received {};
    const auto first = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(first.status, MessageIoStatus::success);
    REQUIRE_EQ(first.message_number, 1U);
    REQUIRE_EQ(received[0], std::byte {'A'});
    REQUIRE_EQ(receiver.receive_message(received, false, -1).status,
        MessageIoStatus::would_block);
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_undecryptable.packets,
        1U);

    // An authentic late source remains recoverable after a reconstructed tag
    // failure; no forged plaintext or terminal connection state escapes.
    receiver.process_packet(second_packet.packet, sender_endpoint);
    const auto second = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(second.status, MessageIoStatus::success);
    REQUIRE_EQ(second.message_number, 2U);
    REQUIRE_EQ(received[0], std::byte {'B'});
    REQUIRE(!receiver.broken());

    // Recover a later message number rather than the upstream decoder's
    // constant one. Its exact header is required for GCM authentication.
    const auto second_row = send_row(std::byte {'C'}, std::byte {'D'});
    REQUIRE(second_row.size() >= 3U);
    for (const auto& datagram : second_row) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::data) {
            receiver.process_packet(decoded.packet, sender_endpoint);
            continue;
        }
        if (decoded.packet.data.message_number == 0U
            || decoded.packet.data.sequence == SequenceNumber {1'002}) {
            receiver.process_packet(decoded.packet, sender_endpoint);
        }
    }
    const auto third = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(third.status, MessageIoStatus::success);
    REQUIRE_EQ(third.message_number, 3U);
    REQUIRE_EQ(received[0], std::byte {'C'});
    const auto fourth = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(fourth.status, MessageIoStatus::success);
    REQUIRE_EQ(fourth.message_number, 4U);
    REQUIRE_EQ(received[0], std::byte {'D'});
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_filter_supply, 1U);
    // Replaying structurally valid but unauthenticated parity cannot keep the
    // connection alive, even when the group has no missing source anymore.
    receiver_now += 5'110'001;
    receiver.process_packet(corrupted_packet.packet, sender_endpoint);
    (void)receiver.poll();
    REQUIRE(receiver.broken());
}

namespace {

void check_gcm_row_fec_mss_boundary(IpEndpoint address, std::size_t ip_header)
{
    constexpr std::size_t mss = 1280;
    constexpr std::size_t udp_header = 8;
    // Independent wire-size oracle: IP + UDP + SRT + FEC + ciphertext + GCM tag.
    const auto plaintext_size = mss - ip_header - udp_header
        - packet_header_size - fec_filter_header_size
        - srt_gcm_authentication_tag_size;
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_segment_size, mss), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:1,arq:onreq"), Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, plaintext_size),
        Error::none);

    const CryptoConfiguration config {.passphrase = "fec mss boundary fixture",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true};
    auto tx = std::make_shared<CryptoSession>(config);
    auto rx = std::make_shared<CryptoSession>(config);
    REQUIRE_EQ(tx->start_initiator(), Error::none);
    REQUIRE_EQ(
        rx->accept_key_material(tx->pending_key_material(), true), Error::none);
    REQUIRE_EQ(tx->acknowledge_key_material(rx->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*tx, *rx);

    CapturedDatagrams output;
    auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(capture_datagram, &output);
    auto receive_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams feedback;
    receive_channel->set_send_hook_for_testing(capture_datagram, &feedback);
    auto sender_endpoint = address;
    sender_endpoint.port = 14501;
    auto receiver_endpoint = address;
    receiver_endpoint.port = 14502;
    std::uint64_t now = 1'000'000;
    const SequenceNumber initial {900};
    ConnectionRuntime::Configuration runtime {.channel = channel,
        .peer = receiver_endpoint,
        .local_socket_id = 71,
        .peer_socket_id = 72,
        .initial_sequence = initial,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = tx,
        .now_function = injected_now,
        .now_context = &now};
    ConnectionRuntime sender {runtime};
    runtime.channel = receive_channel;
    runtime.peer = sender_endpoint;
    runtime.local_socket_id = 72;
    runtime.peer_socket_id = 71;
    runtime.crypto = rx;
    ConnectionRuntime receiver {runtime};

    std::array<std::vector<std::byte>, 2> messages;
    for (std::size_t i = 0; i < messages.size(); ++i) {
        auto& message = messages[i];
        message.resize(plaintext_size);
        for (std::size_t j = 0; j < message.size(); ++j)
            message[j] = static_cast<std::byte>((17U * j + 113U * i) % 251U);
        REQUIRE_EQ(sender.queue_message(message, 0, false, false, -1).status,
            MessageIoStatus::success);
    }
    for (unsigned i = 0; i < 8; ++i) {
        (void)sender.poll();
        now += 1000;
    }
    std::array<unsigned, 2> sources {};
    std::vector<std::byte> parity;
    for (const auto& bytes : take_datagrams(output)) {
        const auto decoded = decode_packet(bytes);
        REQUIRE(decoded);
        const auto& packet = decoded.packet;
        if (packet.kind != PacketKind::data)
            continue;
        if (packet.data.message_number == 0) {
            REQUIRE(parity.empty());
            REQUIRE_EQ(bytes.size() + ip_header + udp_header, mss);
            parity = bytes;
            continue;
        }
        const auto index = packet.data.sequence.distance_from(initial);
        REQUIRE(index == 0 || index == 1);
        ++sources[index];
        REQUIRE(packet.data.encryption_key == EncryptionKey::even
            || packet.data.encryption_key == EncryptionKey::odd);
        REQUIRE_EQ(packet.payload.size(),
            plaintext_size + srt_gcm_authentication_tag_size);
        // Drop the second full-size source. Only parity can deliver it.
        if (index == 0)
            receiver.process_packet(packet, sender_endpoint);
    }
    REQUIRE_EQ(sources[0], 1U);
    REQUIRE_EQ(sources[1], 1U);
    REQUIRE(!parity.empty());
    std::vector<std::byte> received(plaintext_size);
    auto first = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(first.status, MessageIoStatus::success);
    REQUIRE_EQ(first.bytes, plaintext_size);
    REQUIRE_EQ(received, messages[0]);
    REQUIRE_EQ(receiver.receive_message(received, false, -1).status,
        MessageIoStatus::would_block);
    receiver.process_packet(decode_packet(parity).packet, sender_endpoint);
    auto rebuilt = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(rebuilt.status, MessageIoStatus::success);
    REQUIRE_EQ(rebuilt.first_sequence, initial.advanced(1));
    REQUIRE_EQ(rebuilt.bytes, plaintext_size);
    REQUIRE_EQ(received, messages[1]);
    const auto stats = receiver.statistics(false, true);
    REQUIRE_EQ(stats.total.receiver_filter_supply, 1U);
    REQUIRE_EQ(stats.total.receiver_undecryptable.packets, 0U);
}

} // namespace

TEST(compat_runtime_gcm_fec_mss_boundary_native_ipv6)
{
    check_gcm_row_fec_mss_boundary(IpEndpoint::ipv6_loopback(), 40U);
}

TEST(compat_runtime_gcm_fec_mss_boundary_ipv4_mapped_ipv6)
{
    auto mapped = IpEndpoint::ipv6_loopback();
    mapped.address[10] = mapped.address[11] = 0xff;
    mapped.address[12] = 127; // ::ffff:127.0.0.1
    REQUIRE(mapped.is_ipv4_mapped_ipv6());
    check_gcm_row_fec_mss_boundary(mapped, 20U);
}

TEST(compat_runtime_gcm_column_fec_reconstructs_before_authentication)
{
    constexpr std::array dropped {0U};
    exercise_gcm_fec_geometry(
        "fec,cols:2,rows:-2,layout:even,arq:onreq", 4U, dropped, 2U, 1U);
}

TEST(compat_runtime_gcm_matrix_fec_authenticates_recursive_recovery)
{
    constexpr std::array dropped {0U, 1U, 3U, 5U, 8U};
    exercise_gcm_fec_geometry(
        "fec,cols:3,rows:3,layout:even,arq:onreq", 9U, dropped, 6U, 5U);
}

TEST(compat_runtime_consumes_encrypted_fec_control_before_decryption)
{
    const auto channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 35},
        .port = 14'105,
    };
    const CryptoConfiguration crypto_configuration{
        .passphrase = "control is recovery data",
        .key_length = 16,
    };
    auto crypto = std::make_shared<CryptoSession>(
        crypto_configuration);
    REQUIRE_EQ(crypto->start_initiator(), Error::none);

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size,
                   4),
        Error::none);
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:2,rows:2,arq:always"),
        Error::none);
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 350,
        .initial_sequence = SequenceNumber{800},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = crypto,
    }};

    std::array<std::byte, 8> payload{};
    REQUIRE_EQ(encode_fec_control_header({
                   .group_index = -1,
               },
                   payload),
        Error::none);
    const PacketView control{
        .kind = PacketKind::data,
        .data = {
            .sequence = SequenceNumber{801},
            .message_number = 0,
            .boundary = MessageBoundary::solo,
            .encryption_key = EncryptionKey::even,
            .destination_socket_id = 350,
        },
        .payload = payload,
    };
    runtime.process_packet(control, peer);
    REQUIRE(!runtime.broken());
    const auto statistics =
        runtime.statistics(false, true);
    REQUIRE_EQ(statistics.total.received.packets, 1U);
    REQUIRE_EQ(
        statistics.total.receiver_filter_extra, 1U);
}

TEST(compat_runtime_keeps_original_data_when_fec_decoder_rejects_it)
{
    const auto channel = std::make_shared<DatagramChannel>();
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 39},
        .port = 14'109,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 4), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:1,arq:always"), Error::none);
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 390,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
    }};
    const std::array<std::byte, 5> payload {
        std::byte {1},
        std::byte {2},
        std::byte {3},
        std::byte {4},
        std::byte {5},
    };
    const PacketView packet {
        .kind = PacketKind::data,
        .data =
            {
                .sequence = SequenceNumber {500},
                .message_number = 1U,
                .boundary = MessageBoundary::solo,
                .destination_socket_id = 390,
            },
        .payload = payload,
    };
    runtime.process_packet(packet, peer);
    REQUIRE(!runtime.broken());
    std::array<std::byte, 8> received {};
    const auto result = runtime.receive_message(received, false, -1);
    REQUIRE_EQ(result.status, MessageIoStatus::success);
    REQUIRE(std::equal(payload.begin(), payload.end(), received.begin()));
}

TEST(compat_runtime_fec_resynchronizes_with_advanced_receive_floor)
{
    const auto channel = std::make_shared<DatagramChannel>();
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 40},
        .port = 14'110,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 4), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:3,rows:1,arq:onreq"), Error::none);
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 400,
        .initial_sequence = SequenceNumber {0},
        .flow_window_packets = 16,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
    }};
    const std::array<std::byte, 1> payload {std::byte {1}};
    const auto source = [&](std::uint32_t sequence) {
        return PacketView {
            .kind = PacketKind::data,
            .data =
                {
                    .sequence = SequenceNumber {sequence},
                    .message_number = sequence + 1U,
                    .boundary = MessageBoundary::solo,
                    .destination_socket_id = 400,
                },
            .payload = payload,
        };
    };
    runtime.process_packet(source(0U), peer);
    REQUIRE(runtime.discard_received_before(SequenceNumber {18}));
    RowFecEncoder encoder {
        parse_packet_filter_configuration("fec,cols:3,rows:1,arq:onreq")
            .configuration,
        SequenceNumber {18}, 4U};
    for (std::uint32_t sequence = 18U; sequence < 21U; ++sequence) {
        const auto packet = source(sequence);
        REQUIRE_EQ(encoder.feed_source(packet), Error::none);
        if (sequence != 19U) {
            runtime.process_packet(packet, peer);
        }
    }
    const auto parity = encoder.control_packet();
    REQUIRE(parity.has_value());
    runtime.process_packet(
        {
            .kind = PacketKind::data,
            .data = parity->header,
            .payload = parity->payload,
        },
        peer);
    std::array<std::byte, 4> received {};
    for (std::uint32_t sequence = 18U; sequence < 21U; ++sequence) {
        const auto result = runtime.receive_message(received, false, -1);
        REQUIRE_EQ(result.status, MessageIoStatus::success);
        REQUIRE_EQ(received[0], payload[0]);
    }
}

TEST(compat_runtime_encrypts_payloads_and_exchanges_rotation_keys)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 21},
        .port = 14'001,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 22},
        .port = 14'002,
    };

    const CryptoConfiguration crypto_configuration{
        .passphrase = "correct horse battery",
        .key_length = 16,
        .refresh_rate_packets = 3,
        .preannouncement_packets = 1,
    };
    auto caller_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    auto listener_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
    const std::vector<std::byte> initial_key_material(
        caller_crypto->pending_key_material().begin(),
        caller_crypto->pending_key_material().end());
    REQUIRE_EQ(listener_crypto->accept_key_material(
                   initial_key_material, true),
        Error::none);
    REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                   listener_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*caller_crypto, *listener_crypto);

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::send_buffer_packets, 1),
        Error::none);
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t caller_now = 1'000'000;
    std::uint64_t listener_now = 1'000'000;
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 220,
        .initial_sequence =
            SequenceNumber{SequenceNumber::mask - 2U},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = caller_crypto,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 110,
        .initial_sequence =
            SequenceNumber{SequenceNumber::mask - 2U},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = listener_crypto,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    std::vector<std::byte> forged_request = initial_key_material;
    forged_request.back() ^= std::byte{0x01};
    PacketView forged_request_packet;
    forged_request_packet.kind = PacketKind::control;
    forged_request_packet.control.type = ControlType::user_defined;
    forged_request_packet.control.subtype =
        key_material_request_subtype;
    forged_request_packet.payload = forged_request;
    listener.process_packet(
        forged_request_packet, caller_endpoint);
    REQUIRE(!listener.broken());
    REQUIRE_EQ(listener_crypto->receiver_state(),
        CryptoState::secured);

    const std::array<std::byte, 4> forged_response{
        std::byte{0}, std::byte{0}, std::byte{0},
        static_cast<std::byte>(CryptoState::bad_secret),
    };
    PacketView forged_response_packet;
    forged_response_packet.kind = PacketKind::control;
    forged_response_packet.control.type = ControlType::user_defined;
    forged_response_packet.control.subtype =
        key_material_response_subtype;
    forged_response_packet.payload = forged_response;
    caller.process_packet(
        forged_response_packet, listener_endpoint);
    REQUIRE(!caller.broken());
    REQUIRE_EQ(caller_crypto->sender_state(),
        CryptoState::secured);

    bool saw_request = false;
    bool saw_response = false;
    SequenceNumber expected_sequence{
        SequenceNumber::mask - 2U};
    const auto exchange_one = [&](std::string_view message,
                                  EncryptionKey expected_key) {
        caller_now += 1'000'000;
        const auto bytes = std::as_bytes(std::span{
            message.data(), message.size()});
        REQUIRE_EQ(caller.queue_message(
                       bytes, 0, true, false, -1).status,
            MessageIoStatus::success);
        (void)caller.poll();
        auto outgoing = take_datagrams(caller_output);
        bool saw_data = false;
        for (const auto& datagram : outgoing) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                saw_data = true;
                REQUIRE_EQ(decoded.packet.data.sequence,
                    expected_sequence);
                REQUIRE_EQ(decoded.packet.data.encryption_key,
                    expected_key);
                REQUIRE(!std::equal(bytes.begin(), bytes.end(),
                    decoded.packet.payload.begin()));
            } else if (decoded.packet.control.type
                    == ControlType::user_defined
                && decoded.packet.control.subtype
                    == key_material_request_subtype) {
                saw_request = true;
                const auto key_material =
                    decode_key_material(decoded.packet.payload);
                REQUIRE(key_material);
                REQUIRE_EQ(key_material.key_material.keys,
                    EncryptionKey::reserved);
            }
            listener.process_packet(
                decoded.packet, caller_endpoint);
        }
        REQUIRE(saw_data);
        expected_sequence = expected_sequence.next();
        listener_now += 10'000;
        (void)listener.poll();
        for (const auto& datagram :
            take_datagrams(listener_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type
                    == ControlType::user_defined
                && decoded.packet.control.subtype
                    == key_material_response_subtype) {
                saw_response = true;
            }
            caller.process_packet(
                decoded.packet, listener_endpoint);
        }
        deliver(caller_output, listener, caller_endpoint);
    };

    exchange_one("encrypted one", EncryptionKey::odd);
    exchange_one("encrypted two", EncryptionKey::odd);
    REQUIRE(saw_request);
    REQUIRE(saw_response);

    exchange_one("encrypted three", EncryptionKey::odd);
    REQUIRE_EQ(caller_crypto->active_sender_key(), EncryptionKey::even);
    exchange_one("encrypted four", EncryptionKey::even);
    REQUIRE(!caller.broken());
    REQUIRE(!listener.broken());

    std::array<std::byte, 100> received{};
    for (std::size_t index = 0; index < 4U; ++index) {
        REQUIRE_EQ(listener.receive_message(
                       received, false, -1).status,
            MessageIoStatus::success);
    }

    caller_now += 1'000'000;
    constexpr std::string_view fifth_message = "encrypted five";
    REQUIRE_EQ(caller.queue_message(
                   std::as_bytes(std::span{
                       fifth_message.data(), fifth_message.size()}),
                   0, true, false, -1).status,
        MessageIoStatus::success);
    (void)caller.poll();
    auto fifth_output = take_datagrams(caller_output);
    bool dropped_initial_request = false;
    for (const auto& datagram : fifth_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type
                == ControlType::user_defined
            && decoded.packet.control.subtype
                == key_material_request_subtype) {
            dropped_initial_request = true;
            continue;
        }
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE_EQ(decoded.packet.data.sequence,
                expected_sequence);
            expected_sequence = expected_sequence.next();
        }
        listener.process_packet(decoded.packet, caller_endpoint);
    }
    REQUIRE(dropped_initial_request);
    listener_now += 10'000;
    (void)listener.poll();
    deliver(listener_output, caller, listener_endpoint);

    constexpr std::string_view sixth_message = "encrypted six";
    REQUIRE_EQ(caller.queue_message(
                   std::as_bytes(std::span{
                       sixth_message.data(), sixth_message.size()}),
                   0, true, false, -1).status,
        MessageIoStatus::success);

    caller_now -= 100'000;
    (void)caller.poll();
    auto retry_output = take_datagrams(caller_output);
    bool saw_retry = false;
    // The successor is still unconfirmed. The sixth message stays on the
    // active key within the bounded refresh overrun instead of waiting.
    bool saw_overrun_data = false;
    for (const auto& datagram : retry_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(!saw_overrun_data);
            saw_overrun_data = true;
            REQUIRE_EQ(decoded.packet.data.sequence, expected_sequence);
            REQUIRE_EQ(decoded.packet.data.encryption_key, EncryptionKey::even);
            expected_sequence = expected_sequence.next();
            listener.process_packet(decoded.packet, caller_endpoint);
            continue;
        }
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type
                == ControlType::user_defined
            && decoded.packet.control.subtype
                == key_material_request_subtype) {
            saw_retry = true;
            listener.process_packet(decoded.packet, caller_endpoint);
        }
    }
    REQUIRE(saw_retry);
    const auto dropped_responses =
        take_datagrams(listener_output);
    REQUIRE(std::any_of(
        dropped_responses.begin(), dropped_responses.end(),
        [](const auto& datagram) {
            const auto decoded = decode_packet(datagram);
            return decoded
                && decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type
                    == ControlType::user_defined
                && decoded.packet.control.subtype
                    == key_material_response_subtype;
        }));

    caller_now += 200'000;
    (void)caller.poll();
    retry_output = take_datagrams(caller_output);
    saw_retry = false;
    for (const auto& datagram : retry_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(!saw_overrun_data);
            saw_overrun_data = true;
            REQUIRE_EQ(decoded.packet.data.sequence, expected_sequence);
            REQUIRE_EQ(decoded.packet.data.encryption_key, EncryptionKey::even);
            expected_sequence = expected_sequence.next();
            listener.process_packet(decoded.packet, caller_endpoint);
            continue;
        }
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type
                == ControlType::user_defined
            && decoded.packet.control.subtype
                == key_material_request_subtype) {
            saw_retry = true;
            listener.process_packet(decoded.packet, caller_endpoint);
            listener.process_packet(decoded.packet, caller_endpoint);
        }
    }
    REQUIRE(saw_retry);
    REQUIRE(saw_overrun_data);

    auto duplicate_responses = take_datagrams(listener_output);
    std::size_t response_count = 0;
    for (const auto& datagram : duplicate_responses) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type
                == ControlType::user_defined
            && decoded.packet.control.subtype
                == key_material_response_subtype) {
            ++response_count;
            caller.process_packet(decoded.packet, listener_endpoint);
            caller.process_packet(decoded.packet, listener_endpoint);
        }
    }
    REQUIRE_EQ(response_count, 2U);
    REQUIRE(!caller.broken());
    REQUIRE(!listener.broken());

    // Acknowledge the sixth message so the one-packet send buffer can
    // accept the next message.
    listener_now += 20'000;
    (void)listener.poll();
    deliver(listener_output, caller, listener_endpoint);
    constexpr std::string_view seventh_message = "encrypted seven";
    REQUIRE_EQ(
        caller
            .queue_message(std::as_bytes(std::span {
                               seventh_message.data(), seventh_message.size()}),
                0, true, false, -1)
            .status,
        MessageIoStatus::success);
    caller_now += 1'000'000;
    (void)caller.poll();
    auto resumed_output = take_datagrams(caller_output);
    bool resumed_data = false;
    for (const auto& datagram : resumed_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            resumed_data = true;
            REQUIRE_EQ(decoded.packet.data.sequence,
                expected_sequence);
            REQUIRE_EQ(decoded.packet.data.encryption_key, EncryptionKey::even);
        }
        listener.process_packet(decoded.packet, caller_endpoint);
    }
    REQUIRE(resumed_data);
    expected_sequence = expected_sequence.next();
    REQUIRE_EQ(expected_sequence, SequenceNumber {4});
    REQUIRE_EQ(caller_crypto->active_sender_key(), EncryptionKey::odd);
    deliver(listener_output, caller, listener_endpoint);

    for (std::size_t index = 0; index < 3U; ++index) {
        REQUIRE_EQ(listener.receive_message(
                       received, false, -1).status,
            MessageIoStatus::success);
    }
}

static void exercise_gcm_message_profile(bool control)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);
    const Ipv4Endpoint caller_endpoint {
        .address = {192, 0, 2, 51},
        .port = 14'301,
    };
    const Ipv4Endpoint listener_endpoint {
        .address = {192, 0, 2, 52},
        .port = 14'302,
    };

    const CryptoConfiguration crypto_configuration {
        .passphrase = "authenticated caller listener fixture",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32,
        .refresh_rate_packets = 64,
        .preannouncement_packets = 8,
    };
    auto caller_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto listener_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(listener_crypto->accept_key_material(
                   caller_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                   listener_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*caller_crypto, *listener_crypto);
    REQUIRE(caller_crypto->authenticated_data_enabled());
    REQUIRE(listener_crypto->authenticated_data_enabled());

    SocketOptions options;
    if (control) {
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::control)),
            Error::none);
    }
#ifdef ENABLE_AEAD_API_PREVIEW
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
#endif
    const SequenceNumber initial {control ? SequenceNumber::mask - 1U : 500U};
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 64), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 8), Error::none);
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t caller_now = 1'000'000;
    std::uint64_t listener_now = 1'000'000;
    if (control) {
        ConnectionRuntime bounded {{
            .channel = caller_channel,
            .peer = listener_endpoint,
            .peer_socket_id = 520,
            .initial_sequence = initial,
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .crypto = caller_crypto,
            .now_function = injected_now,
            .now_context = &caller_now,
        }};
        const std::array<std::byte, 513> over_capacity {};
        REQUIRE_EQ(
            bounded.queue_message(over_capacity, 0, false, false, -1).status,
            MessageIoStatus::would_block);
        REQUIRE_EQ(bounded
                       .queue_message(std::span {over_capacity}.first(512), 0,
                           false, false, -1)
                       .status,
            MessageIoStatus::success);
        REQUIRE_EQ(bounded
                       .queue_message(std::span {over_capacity}.first(1), 0,
                           false, false, -1)
                       .status,
            MessageIoStatus::would_block);
    }
    ConnectionRuntime caller {{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 520,
        .initial_sequence = initial,
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = caller_crypto,
        .now_function = injected_now,
        .now_context = &caller_now,
    }};
    ConnectionRuntime listener {{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 510,
        .initial_sequence = initial,
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = listener_crypto,
        .now_function = injected_now,
        .now_context = &listener_now,
    }};

    constexpr std::string_view first_message = "authenticated one";
    const auto first_bytes =
        std::as_bytes(std::span {first_message.data(), first_message.size()});
    REQUIRE_EQ(caller.queue_message(first_bytes, 0, true, false, -1).status,
        MessageIoStatus::success);
    (void)caller.poll();
    auto first_output = take_datagrams(caller_output);
    std::vector<std::byte> first_datagram;
    for (const auto& datagram : first_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(first_datagram.empty());
            first_datagram = datagram;
        } else {
            listener.process_packet(decoded.packet, caller_endpoint);
        }
    }
    REQUIRE(!first_datagram.empty());
    const auto first_packet = decode_packet(first_datagram);
    REQUIRE(first_packet);
    REQUIRE_EQ(first_packet.packet.kind, PacketKind::data);
    REQUIRE_EQ(first_packet.packet.payload.size(),
        first_bytes.size() + srt_gcm_authentication_tag_size);
    REQUIRE(!std::equal(first_bytes.begin(), first_bytes.end(),
        first_packet.packet.payload.begin()));

    auto truncated = first_datagram;
    truncated.resize(packet_header_size + srt_gcm_authentication_tag_size - 1U);
    const auto truncated_packet = decode_packet(truncated);
    REQUIRE(truncated_packet);
    listener.process_packet(truncated_packet.packet, caller_endpoint);
    REQUIRE(!listener.broken());

    auto forged = first_datagram;
    forged.back() ^= std::byte {0x01};
    const auto forged_packet = decode_packet(forged);
    REQUIRE(forged_packet);
    listener.process_packet(forged_packet.packet, caller_endpoint);
    REQUIRE(!listener.broken());

    PacketView plaintext = first_packet.packet;
    plaintext.data.encryption_key = EncryptionKey::none;
    plaintext.payload = first_bytes;
    listener.process_packet(plaintext, caller_endpoint);
    REQUIRE(!listener.broken());

    auto altered_header = first_datagram;
    altered_header[11] ^= std::byte {1}; // Authenticated timestamp.
    auto altered_ciphertext = first_datagram;
    altered_ciphertext[packet_header_size] ^= std::byte {1};
    for (const auto* corrupted : {&altered_header, &altered_ciphertext}) {
        const auto packet = decode_packet(*corrupted);
        REQUIRE(packet);
        listener.process_packet(packet.packet, caller_endpoint);
    }
    std::array<std::byte, 128> received {};
    REQUIRE_EQ(listener.receive_message(received, false, -1).status,
        MessageIoStatus::would_block);
    const auto failed_statistics = listener.statistics(false, true);
    REQUIRE_EQ(failed_statistics.total.receiver_undecryptable.packets, 5U);
    REQUIRE_EQ(failed_statistics.total.receiver_dropped.packets, 5U);

    listener.process_packet(first_packet.packet, caller_endpoint);
    listener.process_packet(first_packet.packet, caller_endpoint);
    const auto received_first = listener.receive_message(received, false, -1);
    REQUIRE_EQ(received_first.status, MessageIoStatus::success);
    REQUIRE_EQ(received_first.bytes, first_bytes.size());
    REQUIRE(
        std::equal(first_bytes.begin(), first_bytes.end(), received.begin()));
    REQUIRE_EQ(listener.receive_message(received, false, -1).status,
        MessageIoStatus::would_block);

    listener_now += 10'000;
    (void)listener.poll();
    deliver(listener_output, caller, listener_endpoint);
    caller_now += 10'000;
    (void)caller.poll();
    deliver(caller_output, listener, caller_endpoint);

    constexpr std::string_view lost_message = "temporarily lost";
    constexpr std::string_view reordered_message = "arrived second";
    const auto lost_bytes =
        std::as_bytes(std::span {lost_message.data(), lost_message.size()});
    const auto reordered_bytes = std::as_bytes(
        std::span {reordered_message.data(), reordered_message.size()});
    REQUIRE_EQ(caller.queue_message(lost_bytes, 0, true, false, -1).status,
        MessageIoStatus::success);
    caller_now += 1'000'000;
    (void)caller.poll();
    auto lost_output = take_datagrams(caller_output);
    std::vector<std::byte> lost_datagram;
    for (const auto& datagram : lost_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(lost_datagram.empty());
            lost_datagram = datagram;
        } else {
            listener.process_packet(decoded.packet, caller_endpoint);
        }
    }
    REQUIRE(!lost_datagram.empty());
    REQUIRE_EQ(caller.queue_message(reordered_bytes, 0, true, false, -1).status,
        MessageIoStatus::success);
    caller_now += 10'000;
    (void)caller.poll();
    auto reordered_output = take_datagrams(caller_output);
    std::vector<std::byte> reordered_datagram;
    for (const auto& datagram : reordered_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(reordered_datagram.empty());
            reordered_datagram = datagram;
        } else {
            listener.process_packet(decoded.packet, caller_endpoint);
        }
    }
    REQUIRE(!reordered_datagram.empty());
    const auto lost_packet = decode_packet(lost_datagram);
    const auto reordered_packet = decode_packet(reordered_datagram);
    REQUIRE(lost_packet);
    REQUIRE(reordered_packet);
    REQUIRE_EQ(lost_packet.packet.data.sequence, initial.next());
    REQUIRE_EQ(reordered_packet.packet.data.sequence, initial.advanced(2));

    listener.process_packet(reordered_packet.packet, caller_endpoint);
    REQUIRE_EQ(listener.receive_message(received, false, -1).status,
        MessageIoStatus::would_block);
    if (control) {
        caller_now += 330'000;
        (void)caller.poll();
        const auto recovery = take_datagrams(caller_output);
        bool recovered = false;
        for (const auto& datagram : recovery) {
            const auto retry = decode_packet(datagram);
            REQUIRE(retry);
            if (retry.packet.kind == PacketKind::data
                && retry.packet.data.sequence
                    == lost_packet.packet.data.sequence) {
                REQUIRE(retry.packet.data.retransmitted);
                REQUIRE(retry.packet.data.in_order);
                REQUIRE_EQ(retry.packet.data.timestamp,
                    lost_packet.packet.data.timestamp);
                REQUIRE(std::equal(retry.packet.payload.begin(),
                    retry.packet.payload.end(),
                    lost_packet.packet.payload.begin(),
                    lost_packet.packet.payload.end()));
                listener.process_packet(retry.packet, caller_endpoint);
                recovered = true;
            }
        }
        REQUIRE(recovered);
    } else {
        listener.process_packet(lost_packet.packet, caller_endpoint);
    }
    listener.process_packet(reordered_packet.packet, caller_endpoint);
    listener_now = caller_now + 1'000'000;
    const auto received_lost = listener.receive_message(received, false, -1);
    REQUIRE_EQ(received_lost.status, MessageIoStatus::success);
    REQUIRE_EQ(received_lost.bytes, lost_bytes.size());
    REQUIRE(std::equal(lost_bytes.begin(), lost_bytes.end(), received.begin()));
    const auto received_reordered =
        listener.receive_message(received, false, -1);
    REQUIRE_EQ(received_reordered.status, MessageIoStatus::success);
    REQUIRE_EQ(received_reordered.bytes, reordered_bytes.size());
    REQUIRE(std::equal(
        reordered_bytes.begin(), reordered_bytes.end(), received.begin()));

    constexpr std::string_view reply = "listener authenticated reply";
    const auto reply_bytes =
        std::as_bytes(std::span {reply.data(), reply.size()});
    REQUIRE_EQ(listener.queue_message(reply_bytes, 0, true, false, -1).status,
        MessageIoStatus::success);
    listener_now += 1'000'000;
    (void)listener.poll();
    auto reply_output = take_datagrams(listener_output);
    std::vector<std::byte> reply_datagram;
    for (const auto& datagram : reply_output) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(reply_datagram.empty());
            reply_datagram = datagram;
        } else {
            caller.process_packet(decoded.packet, listener_endpoint);
        }
    }
    REQUIRE(!reply_datagram.empty());
    const auto reply_packet = decode_packet(reply_datagram);
    REQUIRE(reply_packet);
    REQUIRE_EQ(reply_packet.packet.payload.size(),
        reply_bytes.size() + srt_gcm_authentication_tag_size);
    caller.process_packet(reply_packet.packet, listener_endpoint);
    const auto received_reply = caller.receive_message(received, false, -1);
    REQUIRE_EQ(received_reply.status, MessageIoStatus::success);
    REQUIRE_EQ(received_reply.bytes, reply_bytes.size());
    REQUIRE(
        std::equal(reply_bytes.begin(), reply_bytes.end(), received.begin()));
    REQUIRE(!caller.broken());
    REQUIRE(!listener.broken());
}

TEST(compat_runtime_gcm_caller_listener_authenticates_live_data_and_faults)
{
    exercise_gcm_message_profile(false);
}

TEST(compat_runtime_sparse_gcm_live_auto_bandwidth_keeps_up_and_drains)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);

    const auto caller_endpoint = IpEndpoint::loopback(14'321);
    const auto listener_endpoint = IpEndpoint::loopback(14'322);
    const CryptoConfiguration crypto_configuration {
        .passphrase = "synthetic sparse Live pacing fixture",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32,
    };
    auto caller_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto listener_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(listener_crypto->accept_key_material(
                   caller_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                   listener_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*caller_crypto, *listener_crypto);
    REQUIRE(caller_crypto->authenticated_data_enabled());

    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second, 0),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 64), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 64), Error::none);
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t now = 1'000'000;
    ConnectionRuntime caller {{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 320,
        .initial_sequence = SequenceNumber {1'000},
        .flow_window_packets = 64,
        .options = options,
        .origin = origin,
        .crypto = caller_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};
    ConnectionRuntime listener {{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 310,
        .initial_sequence = SequenceNumber {1'000},
        .flow_window_packets = 64,
        .options = options,
        .origin = origin,
        .crypto = listener_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};

    constexpr auto messages = 200U;
    constexpr auto cadence_ticks = 10U;
    constexpr auto idle_ticks = 40U;
    std::array<std::byte, 64> payload {};
    std::array<std::byte, 1'500> received {};
    std::size_t delivered = 0;
    std::size_t peak_pending = 0;
    for (std::size_t tick = 0; tick < messages * cadence_ticks + idle_ticks;
        ++tick, now += 5'000U) {
        if (tick < messages * cadence_ticks && tick % cadence_ticks == 0U) {
            payload.front() = static_cast<std::byte>(tick / cadence_ticks);
            REQUIRE_EQ(caller.queue_message(payload, 0, true, false, -1).status,
                MessageIoStatus::success);
        }
        (void)caller.poll();
        deliver(caller_output, listener, caller_endpoint);
        (void)listener.poll();
        deliver(listener_output, caller, listener_endpoint);
        const auto result = listener.receive_message(received, false, -1);
        if (result.status == MessageIoStatus::success) {
            REQUIRE_EQ(result.bytes, payload.size());
            REQUIRE_EQ(received.front(), static_cast<std::byte>(delivered));
            ++delivered;
        } else {
            REQUIRE_EQ(result.status, MessageIoStatus::would_block);
        }
        peak_pending = std::max(
            peak_pending, caller.buffer_packet_counts().unacknowledged_send);
    }

    REQUIRE(peak_pending <= 2U);
    REQUIRE_EQ(delivered, messages);
    REQUIRE_EQ(caller.buffer_packet_counts().unacknowledged_send, 0U);
    const auto stats = caller.statistics(false, true);
    REQUIRE_EQ(stats.total.sent_unique.packets, messages);
    REQUIRE_EQ(stats.total.sent_retransmitted.packets, 0U);
    REQUIRE_EQ(stats.total.sender_message_ttl_dropped.packets, 0U);
    REQUIRE_EQ(stats.total.sender_tlpktdrop_dropped.packets, 0U);
    REQUIRE(stats.total.received_acknowledgements > 0U);
}

TEST(compat_runtime_sparse_gcm_group_member_auto_bandwidth_keeps_up_and_drains)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);

    const auto caller_endpoint = IpEndpoint::loopback(14'331);
    const auto listener_endpoint = IpEndpoint::loopback(14'332);
    const CryptoConfiguration crypto_configuration {
        .passphrase = "synthetic sparse group Live pacing fixture",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32,
    };
    auto caller_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto listener_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(listener_crypto->accept_key_material(
                   caller_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                   listener_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*caller_crypto, *listener_crypto);
    REQUIRE(caller_crypto->authenticated_data_enabled());

    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second, 0),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 64), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 64), Error::none);
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t now = 1'000'000;
    ConnectionRuntime caller {{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 320,
        .initial_sequence = SequenceNumber {1'000},
        .flow_window_packets = 64,
        .options = options,
        .origin = origin,
        .crypto = caller_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};
    ConnectionRuntime listener {{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 310,
        .initial_sequence = SequenceNumber {1'000},
        .flow_window_packets = 64,
        .options = options,
        .origin = origin,
        .crypto = listener_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};

    constexpr auto messages = 200U;
    constexpr auto cadence_ticks = 10U;
    constexpr auto idle_ticks = 40U;
    std::array<std::byte, 64> payload {};
    std::array<std::byte, 1'500> received {};
    std::size_t delivered = 0;
    std::size_t peak_pending = 0;
    SequenceNumber group_sequence {1'000};
    std::uint32_t group_message = 1;
    for (std::size_t tick = 0; tick < messages * cadence_ticks + idle_ticks;
        ++tick, now += 5'000U) {
        if (tick < messages * cadence_ticks && tick % cadence_ticks == 0U) {
            payload.front() = static_cast<std::byte>(tick / cadence_ticks);
            // The group path names the sequence and message identity.
            const auto queued = caller.queue_group_message(
                payload, group_sequence, group_message, 0, true, -1);
            REQUIRE_EQ(queued.status, MessageIoStatus::success);
            group_sequence = queued.next_sequence;
            ++group_message;
        }
        (void)caller.poll();
        deliver(caller_output, listener, caller_endpoint);
        (void)listener.poll();
        deliver(listener_output, caller, listener_endpoint);
        const auto result = listener.receive_message(received, false, -1);
        if (result.status == MessageIoStatus::success) {
            REQUIRE_EQ(result.bytes, payload.size());
            REQUIRE_EQ(received.front(), static_cast<std::byte>(delivered));
            ++delivered;
        } else {
            REQUIRE_EQ(result.status, MessageIoStatus::would_block);
        }
        peak_pending = std::max(
            peak_pending, caller.buffer_packet_counts().unacknowledged_send);
    }

    REQUIRE(peak_pending <= 2U);
    REQUIRE_EQ(delivered, messages);
    REQUIRE_EQ(caller.buffer_packet_counts().unacknowledged_send, 0U);
    const auto stats = caller.statistics(false, true);
    REQUIRE_EQ(stats.total.sent_unique.packets, messages);
    REQUIRE_EQ(stats.total.sent_retransmitted.packets, 0U);
    REQUIRE_EQ(stats.total.sender_message_ttl_dropped.packets, 0U);
    REQUIRE_EQ(stats.total.sender_tlpktdrop_dropped.packets, 0U);
    REQUIRE(stats.total.received_acknowledgements > 0U);
}

#ifdef ENABLE_AEAD_API_PREVIEW
TEST(compat_runtime_gcm_control_authenticates_ordered_recovery_at_sequence_wrap)
{
    exercise_gcm_message_profile(true);
}
#endif

TEST(compat_runtime_gcm_ipv6_reserves_the_tag_at_the_mss_boundary)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    const auto sender_endpoint = IpEndpoint::ipv6_loopback(14'311);
    const auto receiver_endpoint = IpEndpoint::ipv6_loopback(14'312);
    const CryptoConfiguration crypto_configuration {
        .passphrase = "authenticated ipv6 boundary fixture",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 16,
        .refresh_rate_packets = 64,
        .preannouncement_packets = 8,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_segment_size, 1'280), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 1'216), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 8), Error::none);
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t sender_now = 1'000'000;
    std::uint64_t receiver_now = 1'000'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 532,
        .initial_sequence = SequenceNumber {530},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 531,
        .initial_sequence = SequenceNumber {530},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    std::array<std::byte, 1'200> plaintext {};
    for (std::size_t index = 0; index < plaintext.size(); ++index) {
        plaintext[index] = static_cast<std::byte>(index % 251U);
    }
    REQUIRE_EQ(sender.queue_message(plaintext, 0, true, false, -1).status,
        MessageIoStatus::success);
    std::vector<std::byte> protected_datagram;
    for (std::size_t attempt = 0; attempt < 4U && protected_datagram.empty();
        ++attempt) {
        (void)sender.poll();
        for (const auto& datagram : take_datagrams(sender_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                REQUIRE(protected_datagram.empty());
                protected_datagram = datagram;
            }
        }
        sender_now += 10'000;
    }
    REQUIRE(!protected_datagram.empty());
    REQUIRE_EQ(protected_datagram.size(),
        packet_header_size + plaintext.size()
            + srt_gcm_authentication_tag_size);
    const auto packet = decode_packet(protected_datagram);
    REQUIRE(packet);
    REQUIRE_EQ(packet.packet.payload.size(),
        plaintext.size() + srt_gcm_authentication_tag_size);
    receiver.process_packet(packet.packet, sender_endpoint);

    std::array<std::byte, 1'200> received {};
    const auto result = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(result.status, MessageIoStatus::success);
    REQUIRE_EQ(result.bytes, plaintext.size());
    REQUIRE_EQ(received, plaintext);
    const auto sender_statistics = sender.statistics(false, true);
    const auto receiver_statistics = receiver.statistics(false, true);
    REQUIRE_EQ(sender_statistics.total.sent.payload_bytes, plaintext.size());
    REQUIRE_EQ(
        receiver_statistics.total.received.payload_bytes, plaintext.size());
}

namespace {

enum class RotationProfile {
    steady,
    fast_startup,
    rate_burst,
    rtt_increase,
    control_blackout
};

void check_rotation_loss_horizon(CryptoMode mode, std::uint64_t steady_step,
    std::uint32_t preannouncement, unsigned losses, bool lose_response,
    RotationProfile profile = RotationProfile::steady)
{
    const std::uint32_t refresh =
        (profile == RotationProfile::fast_startup
            || profile == RotationProfile::control_blackout)
        ? 33U
        : 1'025U;
    const std::size_t payload_size =
        profile == RotationProfile::steady ? 1U : 8U;
    const auto step_for = [profile, steady_step](
                              unsigned sent) -> std::uint64_t {
        if (profile == RotationProfile::fast_startup) {
            return 10U;
        }
        if (profile == RotationProfile::rate_burst) {
            return sent < 950U ? 1'000U : sent < 1'400U ? 10U : 2'000U;
        }
        return steady_step;
    };
    const auto rtt_for = [profile](unsigned sent,
                             std::uint64_t exchange_elapsed) -> std::uint32_t {
        if (profile == RotationProfile::control_blackout) {
            return exchange_elapsed >= 250'000U && exchange_elapsed < 1'000'000U
                ? 50'000U
                : 4'000U;
        }
        return profile == RotationProfile::rtt_increase && sent >= 500U
            ? 50'000U
            : 4'000U;
    };
    const CryptoConfiguration configuration {
        .passphrase = "rotation loss horizon fixture",
        .mode = mode,
        .enable_aes_gcm = mode == CryptoMode::aes_gcm,
        .key_length = 16,
        .refresh_rate_packets = refresh,
        .preannouncement_packets = preannouncement,
    };
    auto crypto = std::make_shared<CryptoSession>(configuration);
    CryptoSession receiver {configuration};
    REQUIRE_EQ(crypto->start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(crypto->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(crypto->acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {{192, 0, 2, 24}, 14'004};
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);
    std::uint64_t now = 1'000'000;
    const SequenceNumber initial {SequenceNumber::mask - refresh - 5U};
    ConnectionRuntime sender {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 240,
        .initial_sequence = initial,
        .flow_window_packets = 64,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};
    std::array<std::byte, 64> ack_storage {};
    const auto ack = encode_acknowledgement_payload(
        {.kind = AcknowledgementKind::small,
            .next_sequence = initial,
            .round_trip_time_microseconds = 4'000,
            .round_trip_time_variance_microseconds = 1,
            .available_receive_buffer_packets = 64},
        ack_storage);
    REQUIRE(ack);
    sender.process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::acknowledgement},
            .payload = std::span {ack_storage}.first(ack.bytes_written)},
        peer);
    unsigned sent = 0;
    unsigned queued = 0;
    unsigned requests = 0;
    unsigned rotations = 0;
    unsigned stalled = 0;
    unsigned budget_pauses = 0;
    unsigned blackout_dropped = 0;
    unsigned rtt_changes = 0;
    std::uint32_t observed_rtt = 4'000U;
    std::optional<std::uint64_t> blackout_start;
    std::optional<std::uint64_t> last_request;
    std::optional<std::uint64_t> response_due;
    std::vector<std::byte> pending_request;
    std::vector<std::byte> pending_response;
    const unsigned messages = 2U * refresh + 2U;
    const unsigned iteration_limit =
        profile == RotationProfile::steady ? 10'000U : 100'000U;
    // A slow confirmation may keep the first key for up to one further
    // refresh period, so also run until both rotations have completed.
    for (unsigned iteration = 0;
        iteration < iteration_limit && (sent < messages || rotations < 2U);
        ++iteration) {
        const auto step = step_for(sent);
        const auto rtt = rtt_for(
            sent, blackout_start.has_value() ? now - *blackout_start : 0U);
        if (response_due.has_value() && now >= *response_due) {
            sender.process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::user_defined,
                        .subtype = key_material_response_subtype},
                    .payload = pending_response},
                peer);
            REQUIRE(crypto->pending_key_material().empty());
            response_due.reset();
            blackout_start.reset();
            pending_request.clear();
            requests = 0;
            last_request.reset();
            ++rotations;
        }
        if (rtt != observed_rtt) {
            // A valid duplicate ACK can update the peer RTT while DATA waits
            // for key confirmation. Exercise both an increase and a decrease.
            const auto estimate = encode_acknowledgement_payload(
                {.kind = AcknowledgementKind::small,
                    .next_sequence = initial.advanced(sent),
                    .round_trip_time_microseconds = rtt,
                    .round_trip_time_variance_microseconds =
                        rtt == 4'000U ? 1U : 2'000U,
                    .available_receive_buffer_packets = 64},
                ack_storage);
            REQUIRE(estimate);
            sender.process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::acknowledgement},
                    .payload =
                        std::span {ack_storage}.first(estimate.bytes_written)},
                peer);
            observed_rtt = rtt;
            ++rtt_changes;
        }
        if (queued == sent) {
            std::array<std::byte, 8> payload {};
            for (std::size_t i = 0; i < payload_size; ++i) {
                payload[i] = static_cast<std::byte>(
                    (static_cast<std::uint64_t>(queued) >> (8U * i)) & 0xffU);
            }
            REQUIRE_EQ(
                sender
                    .queue_message(std::span {payload}.first(payload_size), 0,
                        true, false, -1)
                    .status,
                MessageIoStatus::success);
            ++queued;
        }
        (void)sender.poll();
        bool data_sent = false;
        for (const auto& bytes : take_datagrams(output)) {
            const auto packet = decode_packet(bytes);
            REQUIRE(packet);
            if (packet.packet.kind == PacketKind::data) {
                REQUIRE(!packet.packet.data.retransmitted);
                REQUIRE_EQ(packet.packet.data.sequence, initial.advanced(sent));
                std::array<std::byte, 8> clear {};
                const auto plaintext = std::span {clear}.first(payload_size);
                if (mode == CryptoMode::aes_gcm) {
                    REQUIRE_EQ(receiver.open(packet.packet.data,
                                   packet.packet.payload.first(payload_size),
                                   packet.packet.payload.subspan(payload_size),
                                   plaintext),
                        Error::none);
                } else {
                    REQUIRE_EQ(
                        receiver.decrypt(packet.packet.data.encryption_key,
                            packet.packet.data.sequence, packet.packet.payload,
                            plaintext),
                        Error::none);
                }
                for (std::size_t i = 0; i < payload_size; ++i) {
                    REQUIRE_EQ(clear[i],
                        static_cast<std::byte>(
                            (static_cast<std::uint64_t>(sent) >> (8U * i))
                            & 0xffU));
                }
                receiver.note_accepted_receive_sequence(
                    packet.packet.data.sequence);
                const auto acknowledged = encode_acknowledgement_payload(
                    {.kind = AcknowledgementKind::small,
                        .next_sequence = packet.packet.data.sequence.next(),
                        .round_trip_time_microseconds = rtt,
                        .round_trip_time_variance_microseconds =
                            rtt == 4'000U ? 1U : 2'000U,
                        .available_receive_buffer_packets = 64},
                    ack_storage);
                REQUIRE(acknowledged);
                sender.process_packet(
                    {.kind = PacketKind::control,
                        .control = {.type = ControlType::acknowledgement},
                        .payload = std::span {ack_storage}.first(
                            acknowledged.bytes_written)},
                    peer);
                ++sent;
                data_sent = true;
            } else if (packet.packet.control.type == ControlType::user_defined
                && packet.packet.control.subtype
                    == key_material_request_subtype) {
                if (profile == RotationProfile::control_blackout
                    && !blackout_start.has_value()) {
                    blackout_start = now;
                }
                if (pending_request.empty()) {
                    pending_request.assign(packet.packet.payload.begin(),
                        packet.packet.payload.end());
                } else {
                    REQUIRE(std::equal(pending_request.begin(),
                        pending_request.end(), packet.packet.payload.begin(),
                        packet.packet.payload.end()));
                }
                if (last_request.has_value()) {
                    if (profile == RotationProfile::steady) {
                        REQUIRE_EQ(now - *last_request, 10'000U);
                    } else {
                        REQUIRE(now - *last_request >= std::max<std::uint64_t>(
                                    10'000U, 3ULL * rtt / 2ULL));
                    }
                }
                last_request = now;
                ++requests;
                const bool drop = profile == RotationProfile::control_blackout
                    ? now - *blackout_start < 2'000'000U
                    : requests <= losses;
                if (drop) {
                    ++blackout_dropped;
                    if (lose_response) {
                        REQUIRE_EQ(receiver.accept_key_material(
                                       packet.packet.payload, false),
                            Error::none);
                    }
                    continue;
                }
                if (profile == RotationProfile::steady) {
                    REQUIRE(!response_due.has_value());
                }
                if (response_due.has_value()) {
                    // A repeated request must not postpone a valid response
                    // that is already travelling back to the sender.
                    continue;
                }
                REQUIRE_EQ(
                    receiver.accept_key_material(packet.packet.payload, false),
                    Error::none);
                const auto response = receiver.key_material_response();
                pending_response.assign(response.begin(), response.end());
                response_due = now + rtt;
            }
        }
        if (!data_sent) {
            ++stalled;
            if (!crypto->pending_key_material().empty()
                && !crypto->ready_to_send_data()) {
                // New DATA pauses only after the bounded overrun: one
                // further refresh period on the active key.
                REQUIRE_EQ(crypto->packets_on_active_key(), 2U * refresh - 1U);
                ++budget_pauses;
            }
        }
        REQUIRE(!sender.broken());
        REQUIRE(crypto->packets_on_active_key() < 2U * refresh);
        now += step;
    }
    REQUIRE(sent >= messages);
    REQUIRE_EQ(rotations, 2U);
    REQUIRE_EQ(queued, sent);
    if (profile == RotationProfile::control_blackout) {
        REQUIRE(blackout_dropped > 4U);
        REQUIRE_EQ(rtt_changes, 4U);
    }
    if (profile != RotationProfile::steady) {
        if (profile == RotationProfile::control_blackout) {
            REQUIRE(budget_pauses > 0U);
        }
        return;
    }
    // The adaptive floor covers this loss horizon once a steady rate is
    // observed; the bounded overrun adds one refresh period. Beyond both,
    // DATA still pauses safely.
    const auto step = steady_step;
    const auto adaptive_positions =
        std::min<std::uint64_t>((34'004U + step - 1U) / step, 512U);
    const auto available_positions =
        std::max<std::uint64_t>(preannouncement, adaptive_positions) + refresh;
    REQUIRE_EQ(
        stalled == 0U, available_positions * step >= 4'000U + losses * 10'000U);
}

// The loss-horizon matrix is the largest rotation case. Each cipher runs in
// its own CTest partition so instrumented builds keep the 30-second budget.
void check_rotation_loss_horizons(CryptoMode mode)
{
    for (const std::uint64_t step : {10U, 25U, 100U, 1'000U}) {
        for (const std::uint32_t preannouncement : {1U, 256U}) {
            for (const unsigned losses : {0U, 1U, 2U}) {
                for (const bool lose_response : {false, true}) {
                    check_rotation_loss_horizon(
                        mode, step, preannouncement, losses, lose_response);
                }
            }
        }
    }
}

} // namespace

TEST(
    compat_runtime_rotation_loss_ctr_preserves_payload_and_configured_key_budget)
{
    check_rotation_loss_horizons(CryptoMode::aes_ctr);
}

TEST(
    compat_runtime_rotation_loss_gcm_preserves_payload_and_configured_key_budget)
{
    check_rotation_loss_horizons(CryptoMode::aes_gcm);
}

TEST(compat_runtime_rotation_transitions_preserve_payload_and_key_budget)
{
    // An unobserved startup rate, a burst before the next rate sample, and
    // a longer RTT can exhaust even the bounded adaptive announcement window.
    // Exercise safe DATA pauses and recovery across two rotations and wrap.
    for (const auto profile : {RotationProfile::fast_startup,
             RotationProfile::rate_burst, RotationProfile::rtt_increase}) {
        for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
            for (const unsigned losses : {0U, 2U}) {
                for (const bool lose_response : {false, true}) {
                    check_rotation_loss_horizon(
                        mode, 100U, 1U, losses, lose_response, profile);
                }
            }
        }
    }
}

TEST(compat_runtime_rotation_control_blackout_preserves_budget_and_recovers)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        for (const bool lose_response : {false, true}) {
            check_rotation_loss_horizon(mode, 100U, 1U, 0U, lose_response,
                RotationProfile::control_blackout);
        }
    }
}

TEST(compat_runtime_adaptive_rotation_counts_group_sequence_skips)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        const CryptoConfiguration configuration {
            .passphrase = "adaptive sequence skip fixture",
            .mode = mode,
            .enable_aes_gcm = true,
            .refresh_rate_packets = 1'025,
            .preannouncement_packets = 1,
        };
        auto crypto = std::make_shared<CryptoSession>(configuration);
        CryptoSession receiver {configuration};
        REQUIRE_EQ(crypto->start_initiator(), Error::none);
        REQUIRE_EQ(
            receiver.accept_key_material(crypto->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(crypto->acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const auto peer = IpEndpoint::loopback(14'005);
        const SequenceNumber initial {SequenceNumber::mask - 300U};
        std::uint64_t now = 1'000'000U;
        ConnectionRuntime sender {{.channel = channel,
            .peer = peer,
            .peer_socket_id = 241,
            .initial_sequence = initial,
            .flow_window_packets = 64,
            .origin = ConnectionRuntime::Clock::now(),
            .crypto = crypto,
            .now_function = injected_now,
            .now_context = &now}};
        const std::array payload {std::byte {'s'}};
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
        (void)sender.poll();
        REQUIRE(crypto->pending_key_material().empty());
        (void)take_datagrams(output);
        std::array<std::byte, 64> ack_storage {};
        const auto ack = encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::small,
                .next_sequence = initial.next(),
                .round_trip_time_microseconds = 4'000,
                .round_trip_time_variance_microseconds = 1,
                .available_receive_buffer_packets = 64},
            ack_storage);
        REQUIRE(ack);
        sender.process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload = std::span {ack_storage}.first(ack.bytes_written)},
            peer);
        now += 1'000U;
        REQUIRE_EQ(sender.skip_group_sequences(initial.advanced(600U)).status,
            MessageIoStatus::success);
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
        (void)sender.poll();
        bool saw_request = false;
        bool saw_data = false;
        for (const auto& bytes : take_datagrams(output)) {
            const auto packet = decode_packet(bytes);
            REQUIRE(packet);
            if (packet.packet.kind == PacketKind::data) {
                REQUIRE(saw_request);
                REQUIRE_EQ(packet.packet.data.sequence, initial.advanced(600U));
                REQUIRE_EQ(
                    packet.packet.data.encryption_key, EncryptionKey::even);
                saw_data = true;
            } else if (packet.packet.control.type == ControlType::user_defined
                && packet.packet.control.subtype
                    == key_material_request_subtype) {
                saw_request = true;
            }
        }
        REQUIRE(saw_request);
        REQUIRE(saw_data);
        REQUIRE(!sender.broken());
        REQUIRE_EQ(crypto->packets_on_active_key(), 601U);
        REQUIRE_EQ(crypto->active_sender_key(), EncryptionKey::even);
    }
}

TEST(compat_runtime_sends_each_new_rotation_request_without_retry_delay)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 23},
        .port = 14'003,
    };
    const CryptoConfiguration crypto_configuration {
        .passphrase = "independent rotation retry windows",
        .key_length = 16,
        .refresh_rate_packets = 3,
        .preannouncement_packets = 1,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), false),
        Error::none);

    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);
    std::uint64_t now = 1'000'000;
    ConnectionRuntime sender {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 230,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};

    std::size_t request_count = 0;
    const auto send_one = [&](unsigned char value) {
        now += 10'000;
        const std::array payload {std::byte {value}};
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
        (void)sender.poll();
        bool saw_data = false;
        for (const auto& datagram : take_datagrams(output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                saw_data = true;
                continue;
            }
            if (decoded.packet.control.type != ControlType::user_defined
                || decoded.packet.control.subtype
                    != key_material_request_subtype) {
                continue;
            }
            ++request_count;
            REQUIRE_EQ(receiver_crypto->accept_key_material(
                           decoded.packet.payload, false),
                Error::none);
            const PacketView response {
                .kind = PacketKind::control,
                .control =
                    {
                        .type = ControlType::user_defined,
                        .subtype = key_material_response_subtype,
                        .destination_socket_id = 230,
                    },
                .payload = receiver_crypto->key_material_response(),
            };
            sender.process_packet(response, peer);
        }
        REQUIRE(saw_data);
    };

    send_one(1U);
    send_one(2U);
    REQUIRE_EQ(request_count, 1U);
    send_one(3U);
    REQUIRE_EQ(sender_crypto->active_sender_key(), EncryptionKey::odd);
    send_one(4U);
    send_one(5U);
    // Only 30 ms separate the two independent KMREQ messages. The 100 ms
    // interval applies to retransmitting one unacknowledged request, not to
    // the first request of the next rotation.
    REQUIRE_EQ(request_count, 2U);
    REQUIRE(!sender.broken());
}

TEST(compat_runtime_establishes_directional_crypto_with_runtime_key_exchange)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(
        capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint{
        .address = {192, 0, 2, 41},
        .port = 14'201,
    };
    const Ipv4Endpoint receiver_endpoint{
        .address = {192, 0, 2, 42},
        .port = 14'202,
    };

    constexpr std::string_view passphrase = "directional crypto fixture";
    const CryptoConfiguration sender_crypto_configuration{
        .passphrase = passphrase,
        .key_length = 24,
        .refresh_rate_packets = 100,
        .preannouncement_packets = 10,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(
        sender_crypto_configuration);
    auto receiver_crypto = std::make_shared<CryptoSession>(
        CryptoConfiguration{
            .passphrase = passphrase,
            .key_length = 16,
            .refresh_rate_packets = 100,
            .preannouncement_packets = 10,
        });
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->sender_state(),
        CryptoState::unsecured);

    SocketOptions sender_options;
    REQUIRE_EQ(sender_options.set_passphrase(passphrase), Error::none);
    REQUIRE_EQ(sender_options.set(
                   SocketOption::encryption_key_length, 24),
        Error::none);
    SocketOptions receiver_options;
    REQUIRE_EQ(receiver_options.set_passphrase(passphrase), Error::none);
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t sender_now = 1'000'000;
    std::uint64_t receiver_now = 1'000'000;
    ConnectionRuntime sender{{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 420,
        .initial_sequence = SequenceNumber{800},
        .flow_window_packets = 256,
        .options = sender_options,
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver{{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 410,
        .initial_sequence = SequenceNumber{800},
        .flow_window_packets = 256,
        .options = receiver_options,
        .origin = origin,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    constexpr std::string_view message = "encrypted after runtime kmrsp";
    REQUIRE_EQ(sender.queue_message(
                   std::as_bytes(std::span{
                       message.data(), message.size()}),
                   0, true, false, -1).status,
        MessageIoStatus::success);
    (void)sender.poll();
    auto requests = take_datagrams(sender_output);
    REQUIRE_EQ(requests.size(), 1U);
    const auto request = decode_packet(requests.front());
    REQUIRE(request);
    REQUIRE_EQ(request.packet.kind, PacketKind::control);
    REQUIRE_EQ(request.packet.control.type,
        ControlType::user_defined);
    REQUIRE_EQ(request.packet.control.subtype,
        key_material_request_subtype);
    REQUIRE_EQ(request.packet.control.destination_socket_id, 420U);
    REQUIRE_EQ(decode_key_material(request.packet.payload)
                   .key_material.key_length,
        24U);
    receiver.process_packet(request.packet, sender_endpoint);
    REQUIRE_EQ(receiver_crypto->receiver_state(),
        CryptoState::secured);
    REQUIRE_EQ(receiver.crypto_key_length(), 24U);
    REQUIRE_EQ(receiver_crypto->sender_state(),
        CryptoState::unsecured);
    (void)receiver.poll();
    REQUIRE(!receiver.broken());

    auto responses = take_datagrams(receiver_output);
    REQUIRE_EQ(responses.size(), 1U);
    const auto response = decode_packet(responses.front());
    REQUIRE(response);
    REQUIRE_EQ(response.packet.control.subtype,
        key_material_response_subtype);
    REQUIRE(std::equal(
        response.packet.payload.begin(),
        response.packet.payload.end(),
        request.packet.payload.begin()));
    sender.process_packet(response.packet, receiver_endpoint);
    REQUIRE_EQ(sender_crypto->sender_state(), CryptoState::secured);

    sender_now += 1'000;
    (void)sender.poll();
    auto encrypted = take_datagrams(sender_output);
    REQUIRE_EQ(encrypted.size(), 1U);
    const auto data = decode_packet(encrypted.front());
    REQUIRE(data);
    REQUIRE_EQ(data.packet.kind, PacketKind::data);
    REQUIRE_EQ(data.packet.data.encryption_key, EncryptionKey::even);
    REQUIRE(!std::equal(
        data.packet.payload.begin(), data.packet.payload.end(),
        std::as_bytes(std::span{message.data(), message.size()}).begin()));
    receiver.process_packet(data.packet, sender_endpoint);

    std::array<std::byte, 64> clear{};
    const auto received = receiver.receive_message(
        clear, false, -1);
    REQUIRE_EQ(received.status, MessageIoStatus::success);
    REQUIRE_EQ(received.bytes, message.size());
    REQUIRE(std::equal(
        clear.begin(), clear.begin() + received.bytes,
        std::as_bytes(std::span{message.data(), message.size()}).begin()));
    REQUIRE(!sender.broken());
    REQUIRE(!receiver.broken());
}

TEST(compat_runtime_confirms_independent_bidirectional_keys_before_data)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        auto first_channel = std::make_shared<DatagramChannel>();
        auto second_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams first_output, second_output;
        first_channel->set_send_hook_for_testing(
            capture_datagram, &first_output);
        second_channel->set_send_hook_for_testing(
            capture_datagram, &second_output);
        const Ipv4Endpoint first_endpoint {{192, 0, 2, 80}, 14800};
        const Ipv4Endpoint second_endpoint {{192, 0, 2, 81}, 14801};
        const CryptoConfiguration configuration {
            .passphrase = "directional runtime fixture",
            .mode = mode,
            .enable_aes_gcm = true,
            .key_length = 32,
        };
        auto first_crypto = std::make_shared<CryptoSession>(configuration);
        auto receiver_configuration = configuration;
        receiver_configuration.key_length = 16;
        auto second_crypto =
            std::make_shared<CryptoSession>(receiver_configuration);
        REQUIRE_EQ(first_crypto->start_initiator(), Error::none);
        REQUIRE_EQ(second_crypto->accept_key_material(
                       first_crypto->pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(first_crypto->acknowledge_key_material(
                       second_crypto->key_material_response(), true),
            Error::none);
        // The responder's new sender key follows the negotiated length,
        // not its local default. No test helper confirms these runtime keys.
        REQUIRE_EQ(second_crypto->key_length(), 32U);
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::maximum_payload_size, 64), Error::none);
        std::uint64_t now = 1'000'000;
        const auto origin = ConnectionRuntime::Clock::now();
        ConnectionRuntime first {{
            .channel = first_channel,
            .peer = second_endpoint,
            .peer_socket_id = 81,
            .initial_sequence = SequenceNumber {700},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .crypto = first_crypto,
            .now_function = injected_now,
            .now_context = &now,
        }};
        ConnectionRuntime second {{
            .channel = second_channel,
            .peer = first_endpoint,
            .peer_socket_id = 80,
            .initial_sequence = SequenceNumber {700},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .crypto = second_crypto,
            .now_function = injected_now,
            .now_context = &now,
        }};
        const std::array<std::byte, 16> clear {std::byte {0x42}};
        REQUIRE_EQ(first.queue_message(clear, 0, false, false, -1).status,
            MessageIoStatus::success);
        REQUIRE_EQ(second.queue_message(clear, 0, false, false, -1).status,
            MessageIoStatus::success);
        (void)first.poll();
        (void)second.poll();
        for (auto* captured : {&first_output, &second_output}) {
            const auto requests = take_datagrams(*captured);
            REQUIRE_EQ(requests.size(), 1U);
            const auto packet = decode_packet(requests.front());
            REQUIRE(packet);
            REQUIRE_EQ(packet.packet.kind, PacketKind::control);
            REQUIRE_EQ(
                packet.packet.control.subtype, key_material_request_subtype);
            // Drop the first request: queued DATA must remain blocked.
        }
        REQUIRE(!first_crypto->ready_to_send_data());
        REQUIRE(!second_crypto->ready_to_send_data());
        now += 100'001;
        (void)first.poll();
        (void)second.poll();
        deliver(first_output, second, first_endpoint);
        deliver(second_output, first, second_endpoint);
        deliver(first_output, second, first_endpoint);
        REQUIRE(first_crypto->ready_to_send_data());
        REQUIRE(second_crypto->ready_to_send_data());
        now += 1'000;
        (void)first.poll();
        (void)second.poll();
        std::vector<std::byte> first_ciphertext, second_ciphertext;
        const auto forward =
            [&](CapturedDatagrams& captured, ConnectionRuntime& destination,
                Ipv4Endpoint source, std::vector<std::byte>& ciphertext) {
                for (const auto& datagram : take_datagrams(captured)) {
                    const auto packet = decode_packet(datagram);
                    REQUIRE(packet);
                    if (packet.packet.kind == PacketKind::data) {
                        REQUIRE(ciphertext.empty());
                        REQUIRE_EQ(
                            packet.packet.data.sequence, SequenceNumber {700});
                        REQUIRE(packet.packet.payload.size() >= clear.size());
                        ciphertext.assign(packet.packet.payload.begin(),
                            packet.packet.payload.begin() + clear.size());
                    }
                    destination.process_packet(packet.packet, source);
                }
            };
        forward(first_output, second, first_endpoint, first_ciphertext);
        forward(second_output, first, second_endpoint, second_ciphertext);
        REQUIRE_EQ(first_ciphertext.size(), clear.size());
        REQUIRE_EQ(second_ciphertext.size(), clear.size());
        REQUIRE(first_ciphertext != second_ciphertext);
        for (auto* runtime : {&first, &second}) {
            std::array<std::byte, 64> received {};
            const auto result = runtime->receive_message(received, false, -1);
            REQUIRE_EQ(result.status, MessageIoStatus::success);
            REQUIRE_EQ(result.bytes, clear.size());
            REQUIRE(std::equal(clear.begin(), clear.end(), received.begin()));
            REQUIRE(!runtime->broken());
        }
    }
}

TEST(compat_runtime_defers_directional_kmreq_until_first_outbound_data)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        auto caller_channel = std::make_shared<DatagramChannel>();
        auto listener_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams caller_output;
        CapturedDatagrams listener_output;
        caller_channel->set_send_hook_for_testing(
            capture_datagram, &caller_output);
        listener_channel->set_send_hook_for_testing(
            capture_datagram, &listener_output);
        const Ipv4Endpoint caller_endpoint {{192, 0, 2, 82}, 14802};
        const Ipv4Endpoint listener_endpoint {{192, 0, 2, 83}, 14803};
        const CryptoConfiguration configuration {
            .passphrase = "deferred directional listener key",
            .mode = mode,
            .enable_aes_gcm = true,
            .key_length = 16,
        };
        auto caller_crypto = std::make_shared<CryptoSession>(configuration);
        auto listener_crypto = std::make_shared<CryptoSession>(configuration);
        REQUIRE_EQ(caller_crypto->start_initiator(), Error::none);
        REQUIRE_EQ(listener_crypto->accept_key_material(
                       caller_crypto->pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(caller_crypto->acknowledge_key_material(
                       listener_crypto->key_material_response(), true),
            Error::none);

        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::maximum_payload_size, 64), Error::none);
        std::uint64_t now = 1'000'000;
        const auto origin = ConnectionRuntime::Clock::now();
        ConnectionRuntime caller {{
            .channel = caller_channel,
            .peer = listener_endpoint,
            .peer_socket_id = 83,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .crypto = caller_crypto,
            .now_function = injected_now,
            .now_context = &now,
        }};
        ConnectionRuntime listener {{
            .channel = listener_channel,
            .peer = caller_endpoint,
            .peer_socket_id = 82,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .crypto = listener_crypto,
            .now_function = injected_now,
            .now_context = &now,
        }};

        // Polling a receive-only listener without outbound DATA must not emit
        // an unsolicited directional KMREQ.
        (void)listener.poll();
        now += 200'000;
        (void)listener.poll();
        for (const auto& datagram : take_datagrams(listener_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            REQUIRE(decoded.packet.kind != PacketKind::control
                || decoded.packet.control.type != ControlType::user_defined
                || decoded.packet.control.subtype
                    != key_material_request_subtype);
        }

        // Caller sends encrypted DATA; listener answers caller's KMREQ and
        // decrypts caller DATA without emitting its own directional KMREQ.
        const std::array<std::byte, 16> inbound {std::byte {0x2a}};
        REQUIRE_EQ(caller.queue_message(inbound, 0, false, false, -1).status,
            MessageIoStatus::success);
        (void)caller.poll();
        deliver(caller_output, listener, caller_endpoint);
        (void)listener.poll();
        bool saw_listener_kmreq = false;
        for (const auto& datagram : take_datagrams(listener_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type == ControlType::user_defined
                && decoded.packet.control.subtype
                    == key_material_request_subtype) {
                saw_listener_kmreq = true;
            }
            caller.process_packet(decoded.packet, listener_endpoint);
        }
        REQUIRE(!saw_listener_kmreq);
        now += 1'000;
        (void)caller.poll();
        deliver(caller_output, listener, caller_endpoint);
        std::array<std::byte, 64> received {};
        const auto got_inbound = listener.receive_message(received, false, -1);
        REQUIRE_EQ(got_inbound.status, MessageIoStatus::success);
        REQUIRE_EQ(got_inbound.bytes, inbound.size());
        REQUIRE(std::equal(inbound.begin(), inbound.end(), received.begin()));

        // Once the listener actually queues outbound DATA, it announces and
        // confirms its independent directional transmit key before releasing
        // DATA.
        const std::array<std::byte, 16> outbound {std::byte {0x7b}};
        REQUIRE_EQ(listener.queue_message(outbound, 0, false, false, -1).status,
            MessageIoStatus::success);
        (void)listener.poll();
        const auto listener_requests = take_datagrams(listener_output);
        bool sent_kmreq = false;
        for (const auto& datagram : listener_requests) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            REQUIRE(decoded.packet.kind != PacketKind::data);
            if (decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type == ControlType::user_defined
                && decoded.packet.control.subtype
                    == key_material_request_subtype) {
                sent_kmreq = true;
            }
            caller.process_packet(decoded.packet, listener_endpoint);
        }
        REQUIRE(sent_kmreq);
        (void)caller.poll();
        deliver(caller_output, listener, caller_endpoint);
        REQUIRE(listener_crypto->ready_to_send_data());
        now += 1'000;
        (void)listener.poll();
        deliver(listener_output, caller, listener_endpoint);
        const auto got_outbound = caller.receive_message(received, false, -1);
        REQUIRE_EQ(got_outbound.status, MessageIoStatus::success);
        REQUIRE_EQ(got_outbound.bytes, outbound.size());
        REQUIRE(std::equal(outbound.begin(), outbound.end(), received.begin()));

        // Explicit SRTO_SENDER=1 still initiates directional KMREQ eagerly.
        auto eager_crypto = std::make_shared<CryptoSession>(configuration);
        auto peer_init = std::make_shared<CryptoSession>(configuration);
        REQUIRE_EQ(peer_init->start_initiator(), Error::none);
        REQUIRE_EQ(eager_crypto->accept_key_material(
                       peer_init->pending_key_material(), true),
            Error::none);
        auto eager_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams eager_output;
        eager_channel->set_send_hook_for_testing(
            capture_datagram, &eager_output);
        ConnectionRuntime eager_sender {{
            .channel = eager_channel,
            .peer = caller_endpoint,
            .peer_socket_id = 84,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .crypto = eager_crypto,
            .data_sender = true,
            .now_function = injected_now,
            .now_context = &now,
        }};
        (void)eager_sender.poll();
        const auto eager_packets = take_datagrams(eager_output);
        REQUIRE_EQ(eager_packets.size(), 1U);
        const auto eager_decoded = decode_packet(eager_packets.front());
        REQUIRE(eager_decoded);
        REQUIRE_EQ(eager_decoded.packet.kind, PacketKind::control);
        REQUIRE_EQ(
            eager_decoded.packet.control.subtype, key_material_request_subtype);
    }
}

TEST(compat_runtime_preserves_optional_key_request_failure_state)
{
    for (const auto setup_state :
        {CryptoState::unsecured, CryptoState::no_secret,
            CryptoState::bad_secret, CryptoState::bad_crypto_mode}) {
        const auto expected = setup_state == CryptoState::unsecured
            ? CryptoState::no_secret
            : setup_state;
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const Ipv4Endpoint peer {
            .address = {192, 0, 2, 43},
            .port = 14'203,
        };
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::enforced_encryption, 0), Error::none);
        if (setup_state == CryptoState::bad_secret
            || setup_state == CryptoState::bad_crypto_mode) {
            REQUIRE_EQ(options.set_passphrase("configured but unusable secret"),
                Error::none);
        }
        std::uint64_t now = 1'000'000;
        ConnectionRuntime receiver {{
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 430,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 256,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .receiver_key_state = setup_state,
            .now_function = injected_now,
            .now_context = &now,
        }};

        CryptoSession sender {{
            .passphrase = "optional crypto sender",
            .key_length = 16,
        }};
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        const PacketView request {
            .kind = PacketKind::control,
            .control =
                {
                    .type = ControlType::user_defined,
                    .subtype = key_material_request_subtype,
                    .destination_socket_id = 430,
                },
            .payload = sender.pending_key_material(),
        };
        for (int retry = 0; retry < 3; ++retry) {
            now += 100'000;
            receiver.process_packet(request, peer);
            REQUIRE(!receiver.broken());

            auto responses = take_datagrams(output);
            REQUIRE_EQ(responses.size(), 1U);
            const auto response = decode_packet(responses.front());
            REQUIRE(response);
            REQUIRE_EQ(
                response.packet.control.subtype, key_material_response_subtype);
            REQUIRE_EQ(response.packet.payload.size(), 4U);
            // Reference byte layout: the state is carried in the first byte.
            REQUIRE_EQ(
                response.packet.payload[0], static_cast<std::byte>(expected));
            REQUIRE_EQ(response.packet.payload[3], std::byte {0});
            REQUIRE_EQ(receiver.receiver_crypto_state(), expected);
            REQUIRE_EQ(receiver.sender_crypto_state(), CryptoState::unsecured);
            REQUIRE_EQ(
                sender.acknowledge_key_material(response.packet.payload, false),
                Error::cryptographic_failure);
            REQUIRE_EQ(sender.sender_state(), expected);
        }
    }
}

TEST(compat_runtime_bounds_key_errors_without_crypto_or_peer_liveness)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 46}, .port = 14'206};
    const Ipv4Endpoint foreign {.address = {192, 0, 2, 47}, .port = 14'206};
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::enforced_encryption, 1), Error::none);
    std::uint64_t now = 0;
    ConnectionRuntime receiver {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 460,
        .initial_sequence = SequenceNumber {900},
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5,
        .now_function = injected_now,
        .now_context = &now,
    }};
    CryptoSession sender {{.passphrase = "policy key request fixture"}};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    PacketView request {
        .kind = PacketKind::control,
        .control = {.type = ControlType::user_defined,
            .subtype = key_material_request_subtype,
            .destination_socket_id = 460},
        .payload = sender.pending_key_material(),
    };
    now = 4'000;
    receiver.process_packet(request, foreign);
    REQUIRE(!receiver.broken());
    REQUIRE(take_datagrams(output).empty());

    for (int retry = 0; retry < 5; ++retry) {
        receiver.process_packet(request, peer);
        REQUIRE(!receiver.broken());
    }
    const auto responses = take_datagrams(output);
    REQUIRE_EQ(responses.size(), 1U);
    const auto decoded = decode_packet(responses.front());
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.packet.control.subtype, key_material_response_subtype);
    REQUIRE_EQ(decode_key_material_state(decoded.packet.payload),
        CryptoState::no_secret);

    PacketView response = request;
    response.control.subtype = key_material_response_subtype;
    const auto response_state =
        encode_key_material_state(CryptoState::no_secret);
    response.payload = response_state;
    receiver.process_packet(response, peer);
    REQUIRE(!receiver.broken());
    REQUIRE(take_datagrams(output).empty());

    now = 5'110'001;
    (void)receiver.poll();
    REQUIRE(receiver.broken());
}

TEST(compat_runtime_drops_undecryptable_data_on_a_secured_enforced_session)
{
    // A secured CTR session receives a DATA packet on the odd selector before
    // any odd key exists (the peer switches by packet count and bounds its
    // KMREQ retries), or a stray packet. Count and drop it without ending
    // the connection or acknowledging its sequence: a valid retransmission
    // of that sequence must still be deliverable.
    // The fixture uses the shared handshake key so that only the even
    // selector holds a key: a directional exchange occupies both selectors.
    const CryptoConfiguration crypto_configuration {
        .passphrase = "secured enforced drop fixture",
        .key_length = 16,
        .shared_handshake_key = true,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    REQUIRE_EQ(receiver_crypto->receiver_state(), CryptoState::secured);

    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 45},
        .port = 14'205,
    };
    const Ipv4Endpoint foreign {
        .address = {192, 0, 2, 48},
        .port = 14'205,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::enforced_encryption, 1), Error::none);
    std::uint64_t now = 1'000'000;
    ConnectionRuntime receiver {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 450,
        .initial_sequence = SequenceNumber {900},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array payload {std::byte {0x5a}, std::byte {0xa5}};
    PacketView stray {
        .kind = PacketKind::data,
        .payload = payload,
    };
    stray.data.sequence = SequenceNumber {900};
    stray.data.message_number = 1;
    stray.data.boundary = MessageBoundary::solo;
    stray.data.in_order = true;
    stray.data.encryption_key = EncryptionKey::odd;
    stray.data.destination_socket_id = 450;
    receiver.process_packet(stray, foreign);
    REQUIRE(!receiver.broken());
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_undecryptable.packets,
        0U);
    receiver.process_packet(stray, peer);
    REQUIRE(!receiver.broken());
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_undecryptable.packets,
        1U);
    std::array<std::byte, 16> received {};
    REQUIRE_EQ(receiver.receive_message(received, false, -1).status,
        MessageIoStatus::would_block);

    EncryptionKey key = EncryptionKey::none;
    const auto ciphertext =
        encrypt_fixture(*sender_crypto, SequenceNumber {900}, payload, key);
    PacketView genuine {
        .kind = PacketKind::data,
        .payload = ciphertext,
    };
    genuine.data.sequence = SequenceNumber {900};
    genuine.data.message_number = 1;
    genuine.data.boundary = MessageBoundary::solo;
    genuine.data.in_order = true;
    genuine.data.retransmitted = true;
    genuine.data.encryption_key = key;
    genuine.data.destination_socket_id = 450;
    receiver.process_packet(genuine, peer);
    REQUIRE(!receiver.broken());
    const auto result = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(result.status, MessageIoStatus::success);
    REQUIRE_EQ(result.first_sequence, SequenceNumber {900});
    REQUIRE_EQ(result.bytes, payload.size());
    REQUIRE(std::equal(payload.begin(), payload.end(), received.begin()));

    // New traffic on the active selector also remains readable.
    EncryptionKey next_key = EncryptionKey::none;
    const auto next_ciphertext = encrypt_fixture(
        *sender_crypto, SequenceNumber {901}, payload, next_key);
    PacketView next = genuine;
    next.payload = next_ciphertext;
    next.data.sequence = SequenceNumber {901};
    next.data.message_number = 2;
    next.data.encryption_key = next_key;
    next.data.retransmitted = false;
    receiver.process_packet(next, peer);
    REQUIRE(!receiver.broken());
    const auto next_result = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(next_result.status, MessageIoStatus::success);
    REQUIRE_EQ(next_result.first_sequence, SequenceNumber {901});
    REQUIRE_EQ(next_result.bytes, payload.size());
    REQUIRE(std::equal(payload.begin(), payload.end(), received.begin()));

    // A stray plaintext packet must not terminate the encrypted session or
    // consume the sequence needed by a valid retransmission.
    PacketView plaintext {
        .kind = PacketKind::data,
        .payload = payload,
    };
    plaintext.data.sequence = SequenceNumber {902};
    plaintext.data.message_number = 3;
    plaintext.data.boundary = MessageBoundary::solo;
    plaintext.data.in_order = true;
    plaintext.data.destination_socket_id = 450;
    receiver.process_packet(plaintext, peer);
    REQUIRE(!receiver.broken());
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_undecryptable.packets,
        2U);
    EncryptionKey recovery_key = EncryptionKey::none;
    const auto recovery_ciphertext = encrypt_fixture(
        *sender_crypto, SequenceNumber {902}, payload, recovery_key);
    PacketView recovery = genuine;
    recovery.payload = recovery_ciphertext;
    recovery.data.sequence = SequenceNumber {902};
    recovery.data.message_number = 3;
    recovery.data.encryption_key = recovery_key;
    receiver.process_packet(recovery, peer);
    REQUIRE(!receiver.broken());
    const auto recovered = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(recovered.status, MessageIoStatus::success);
    REQUIRE_EQ(recovered.first_sequence, SequenceNumber {902});
    REQUIRE_EQ(recovered.bytes, payload.size());
    REQUIRE(std::equal(payload.begin(), payload.end(), received.begin()));

    // Invalid DATA must not extend peer liveness even when it comes from the
    // expected endpoint. The last valid packet was observed at now=1,000,000.
    now += 4'000;
    plaintext.data.sequence = SequenceNumber {903};
    plaintext.data.message_number = 4;
    receiver.process_packet(plaintext, peer);
    REQUIRE(!receiver.broken());
    now += 5'106'001;
    (void)receiver.poll();
    REQUIRE(receiver.broken());
}

TEST(compat_runtime_acknowledges_undecryptable_data_under_optional_encryption)
{
    // With SRTO_ENFORCEDENCRYPTION=false a peer that has a passphrase keeps
    // encrypting even though this side has none (NOSECRET). The reference
    // implementation acknowledges such DATA and discards it; breaking the
    // connection, or leaving the sequences unacknowledged so the sender
    // retransmits them forever, would both diverge from it.
    struct Case {
        bool enforced;
        bool local_secret;
    };
    // NOSECRET (no local session), BADSECRET (a local session that never
    // obtained the peer's key), and both enforced-encryption variants.
    const std::array scenarios {
        Case {false, false},
        Case {false, true},
        Case {true, false},
        Case {true, true},
    };
    for (const Case scenario : scenarios) {
        const bool enforced = scenario.enforced;
        std::shared_ptr<CryptoSession> crypto;
        if (scenario.local_secret) {
            crypto = std::make_shared<CryptoSession>(CryptoConfiguration {
                .passphrase = "a different local secret",
                .key_length = 16,
            });
        }
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const Ipv4Endpoint peer {
            .address = {192, 0, 2, 44},
            .port = 14'204,
        };
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::file)),
            Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::enforced_encryption, enforced ? 1 : 0),
            Error::none);
        std::uint64_t now = 1'000'000;
        ConnectionRuntime receiver {{
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 440,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 256,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .crypto = crypto,
            .now_function = injected_now,
            .now_context = &now,
        }};

        const std::array payload {std::byte {0x5a}, std::byte {0xa5}};
        for (std::uint32_t index = 0; index < 2U; ++index) {
            PacketView data {
                .kind = PacketKind::data,
                .payload = payload,
            };
            data.data.sequence = SequenceNumber {900}.advanced(index);
            data.data.message_number = index + 1U;
            data.data.boundary = MessageBoundary::solo;
            data.data.in_order = true;
            data.data.encryption_key = EncryptionKey::even;
            data.data.destination_socket_id = 440;
            receiver.process_packet(data, peer);
        }
        if (enforced) {
            // Unknown encrypted DATA cannot change the established policy or
            // acknowledge a sequence in an unencrypted local session.
            REQUIRE(!receiver.broken());
            REQUIRE_EQ(receiver.statistics(false, true)
                           .total.receiver_undecryptable.packets,
                2U);
            std::array<std::byte, 16> received {};
            REQUIRE_EQ(receiver.receive_message(received, false, -1).status,
                MessageIoStatus::would_block);
            now += 20'000;
            (void)receiver.poll();
            for (const auto& datagram : take_datagrams(output)) {
                const auto decoded = decode_packet(datagram);
                REQUIRE(decoded);
                if (decoded.packet.kind == PacketKind::control
                    && decoded.packet.control.type
                        == ControlType::acknowledgement) {
                    const auto acknowledgement =
                        decode_acknowledgement(decoded.packet);
                    REQUIRE(acknowledgement);
                    REQUIRE(acknowledgement.acknowledgement.next_sequence
                        != SequenceNumber {902});
                }
            }
            // With no configured crypto, cleartext remains valid. With a
            // configured but unready session, enforced encryption rejects it.
            PacketView plaintext {.kind = PacketKind::data, .payload = payload};
            plaintext.data.sequence = SequenceNumber {900};
            plaintext.data.message_number = 1;
            plaintext.data.boundary = MessageBoundary::solo;
            plaintext.data.in_order = true;
            plaintext.data.destination_socket_id = 440;
            receiver.process_packet(plaintext, peer);
            REQUIRE(!receiver.broken());
            if (scenario.local_secret) {
                REQUIRE_EQ(receiver.statistics(false, true)
                               .total.receiver_undecryptable.packets,
                    3U);
                REQUIRE_EQ(receiver.receive_message(received, false, -1).status,
                    MessageIoStatus::would_block);
            } else {
                const auto result =
                    receiver.receive_message(received, false, -1);
                REQUIRE_EQ(result.status, MessageIoStatus::success);
                REQUIRE_EQ(result.bytes, payload.size());
                REQUIRE(std::equal(
                    payload.begin(), payload.end(), received.begin()));
            }
            continue;
        }
        REQUIRE(!receiver.broken());
        const auto statistics = receiver.statistics(false, true);
        REQUIRE_EQ(statistics.total.receiver_undecryptable.packets, 2U);
        std::array<std::byte, 16> received {};
        REQUIRE_EQ(receiver.receive_message(received, false, -1).status,
            MessageIoStatus::would_block);

        now += 20'000;
        (void)receiver.poll();
        bool acknowledged_both = false;
        for (const auto& datagram : take_datagrams(output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind != PacketKind::control) {
                continue;
            }
            REQUIRE(decoded.packet.control.type
                != ControlType::negative_acknowledgement);
            if (decoded.packet.control.type == ControlType::acknowledgement) {
                const auto acknowledgement =
                    decode_acknowledgement(decoded.packet);
                REQUIRE(acknowledgement);
                acknowledged_both = acknowledged_both
                    || acknowledgement.acknowledgement.next_sequence
                        == SequenceNumber {902};
            }
        }
        REQUIRE(acknowledged_both);
    }
}

TEST(compat_runtime_optional_sender_keeps_encrypting_after_no_secret)
{
    // Reference behaviour under optional encryption: after the peer reports
    // NOSECRET the sender keeps encrypting with its own key (the peer cannot
    // read it) instead of releasing plaintext, reports SRTO_SNDKMSTATE
    // NOSECRET, and stops re-sending the key material.
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 44},
        .port = 14'204,
    };
    constexpr std::string_view passphrase = "optional crypto secret";
    SocketOptions options;
    REQUIRE_EQ(options.set_passphrase(passphrase), Error::none);
    REQUIRE_EQ(options.set(SocketOption::enforced_encryption, 0),
        Error::none);
    auto crypto = std::make_shared<CryptoSession>(
        CryptoConfiguration{.passphrase = passphrase});
    REQUIRE_EQ(crypto->start_initiator(), Error::none);
    std::uint64_t now = 1'000'000;
    ConnectionRuntime sender{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 440,
        .initial_sequence = SequenceNumber{950},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};

    constexpr std::array<std::byte, 5> clear{
        std::byte{'c'}, std::byte{'l'}, std::byte{'e'},
        std::byte{'a'}, std::byte{'r'},
    };
    REQUIRE_EQ(sender.queue_message(
                   clear, 0, true, false, -1).status,
        MessageIoStatus::success);
    (void)sender.poll();
    auto request = take_datagrams(output);
    REQUIRE_EQ(request.size(), 1U);
    const auto decoded_request = decode_packet(request.front());
    REQUIRE(decoded_request);
    REQUIRE_EQ(decoded_request.packet.control.subtype,
        key_material_request_subtype);

    const auto no_secret = encode_key_material_state(CryptoState::no_secret);
    const PacketView response{
        .kind = PacketKind::control,
        .control = {
            .type = ControlType::user_defined,
            .subtype = key_material_response_subtype,
            .destination_socket_id = 440,
        },
        .payload = no_secret,
    };
    sender.process_packet(response, peer);
    REQUIRE(!sender.broken());
    REQUIRE_EQ(crypto->sender_state(), CryptoState::no_secret);
    REQUIRE(crypto->sending_without_peer_key());
    REQUIRE_EQ(sender.sender_crypto_state(), CryptoState::no_secret);

    now += 1'000;
    (void)sender.poll();
    auto data = take_datagrams(output);
    REQUIRE_EQ(data.size(), 1U);
    const auto decoded_data = decode_packet(data.front());
    REQUIRE(decoded_data);
    REQUIRE_EQ(decoded_data.packet.kind, PacketKind::data);
    REQUIRE(decoded_data.packet.data.encryption_key != EncryptionKey::none);
    REQUIRE_EQ(decoded_data.packet.payload.size(), clear.size());
    REQUIRE(!std::equal(decoded_data.packet.payload.begin(),
        decoded_data.packet.payload.end(), clear.begin()));

    // Delayed duplicate failures and even a late echo of the original KMREQ
    // must not break or reconfigure the already selected local-only sender.
    for (int retry = 0; retry < 3; ++retry) {
        sender.process_packet(response, peer);
        REQUIRE(!sender.broken());
        REQUIRE_EQ(sender.sender_crypto_state(), CryptoState::no_secret);
    }
    auto late_confirmation = response;
    late_confirmation.payload = decoded_request.packet.payload;
    sender.process_packet(late_confirmation, peer);
    REQUIRE(!sender.broken());
    REQUIRE(crypto->sending_without_peer_key());
    REQUIRE_EQ(sender.sender_crypto_state(), CryptoState::no_secret);
    REQUIRE(crypto->pending_key_material().empty());

    // DATA remains encrypted after those duplicates, with no new KMREQ.
    REQUIRE_EQ(sender.queue_message(clear, 0, true, false, -1).status,
        MessageIoStatus::success);
    bool encrypted_after_duplicates = false;
    now += 500'000;
    (void)sender.poll();
    for (const auto& datagram : take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(decoded.packet.data.encryption_key != EncryptionKey::none);
            REQUIRE_EQ(decoded.packet.payload.size(), clear.size());
            REQUIRE(!std::equal(decoded.packet.payload.begin(),
                decoded.packet.payload.end(), clear.begin()));
            encrypted_after_duplicates = true;
        }
        REQUIRE(decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type != ControlType::user_defined
            || decoded.packet.control.subtype != key_material_request_subtype);
    }
    REQUIRE(encrypted_after_duplicates);
}

TEST(compat_runtime_retransmits_original_ciphertext_across_key_rotation)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 37},
        .port = 14'107,
    };

    const CryptoConfiguration crypto_configuration{
        .passphrase = "preserve retransmit wire payload",
        .key_length = 32,
        .refresh_rate_packets = 3,
        .preannouncement_packets = 1,
    };
    auto sender_crypto =
        std::make_shared<CryptoSession>(
            crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(
            crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(),
        Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(),
                   true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(),
                   true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 16),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::send_buffer_packets, 8),
        Error::none);
    std::uint64_t now = 1'000'000;
    ConnectionRuntime sender{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 370,
        .initial_sequence = SequenceNumber{100},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};

    std::array<std::vector<std::byte>, 4> originals;
    std::array<EncryptionKey, 4> original_keys{};
    for (std::size_t index = 0; index < originals.size(); ++index) {
        if (index == 2U) {
            REQUIRE_EQ(sender_crypto->prepare_rotation(),
                Error::none);
            REQUIRE_EQ(receiver_crypto->accept_key_material(
                           sender_crypto->pending_key_material(),
                           false),
                Error::none);
            REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                           receiver_crypto->key_material_response(),
                           false),
                Error::none);
        }

        const std::array<std::byte, 4> clear{
            std::byte{static_cast<unsigned char>(index + 1U)},
            std::byte{0x22},
            std::byte{0x33},
            std::byte{0x44},
        };
        REQUIRE_EQ(sender.queue_message(
                       clear, 0, true, false, -1).status,
            MessageIoStatus::success);
        now += 10U;
        (void)sender.poll();

        bool saw_data = false;
        for (const auto& datagram : take_datagrams(output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind != PacketKind::data) {
                continue;
            }
            REQUIRE(!decoded.packet.data.retransmitted);
            REQUIRE_EQ(decoded.packet.data.sequence,
                SequenceNumber{
                    static_cast<std::uint32_t>(100U + index)});
            originals[index] = datagram;
            original_keys[index] =
                decoded.packet.data.encryption_key;
            saw_data = true;
        }
        REQUIRE(saw_data);
    }
    REQUIRE_EQ(original_keys[0], EncryptionKey::odd);
    REQUIRE_EQ(original_keys[1], EncryptionKey::odd);
    REQUIRE_EQ(original_keys[2], EncryptionKey::odd);
    REQUIRE_EQ(original_keys[3], EncryptionKey::even);
    REQUIRE_EQ(sender_crypto->active_sender_key(), EncryptionKey::even);
    REQUIRE_EQ(sender_crypto->packets_on_active_key(), 1U);

    std::array<std::byte, 8> loss_payload{};
    const std::array<SequenceRange, 1> losses{{
        {
            .first = SequenceNumber{101},
            .last = SequenceNumber{103},
        },
    }};
    const auto encoded_loss =
        encode_loss_ranges(losses, loss_payload);
    REQUIRE(encoded_loss);
    const PacketView nak{
        .kind = PacketKind::control,
        .control = {
            .type = ControlType::negative_acknowledgement,
            .destination_socket_id = 370,
        },
        .payload = std::span{loss_payload}.first(
            encoded_loss.bytes_written),
    };
    sender.process_packet(nak, peer);

    std::array<std::vector<std::byte>, 3> retransmissions;
    for (std::size_t attempt = 0; attempt < 4U; ++attempt) {
        now += 10U;
        (void)sender.poll();
        for (const auto& datagram : take_datagrams(output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind != PacketKind::data) {
                continue;
            }
            REQUIRE(decoded.packet.data.retransmitted);
            const auto distance =
                decoded.packet.data.sequence.distance_from(
                    SequenceNumber{101});
            REQUIRE(distance >= 0);
            REQUIRE(static_cast<std::size_t>(distance)
                < retransmissions.size());
            retransmissions[
                static_cast<std::size_t>(distance)] = datagram;
        }
    }

    for (std::size_t index = 0; index < retransmissions.size(); ++index) {
        REQUIRE(!retransmissions[index].empty());
        const auto original =
            decode_packet(originals[index + 1U]);
        const auto retransmission =
            decode_packet(retransmissions[index]);
        REQUIRE(original);
        REQUIRE(retransmission);
        REQUIRE_EQ(
            retransmission.packet.data.encryption_key,
            original.packet.data.encryption_key);
        REQUIRE_EQ(retransmission.packet.payload.size(),
            original.packet.payload.size());
        REQUIRE(std::equal(
            retransmission.packet.payload.begin(),
            retransmission.packet.payload.end(),
            original.packet.payload.begin()));
    }
    REQUIRE_EQ(sender_crypto->active_sender_key(), EncryptionKey::even);
    REQUIRE_EQ(sender_crypto->packets_on_active_key(), 1U);
    const auto statistics = sender.statistics(false, true);
    REQUIRE_EQ(
        statistics.total.sent_retransmitted.packets, 3U);
}

static void exercise_gcm_immutable_rotation(bool control, bool npd = false,
    CryptoMode mode = CryptoMode::aes_gcm, std::size_t key_length = 32,
    unsigned payload_kind = 0)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 61},
        .port = 14'401,
    };
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 62},
        .port = 14'402,
    };

    const CryptoConfiguration crypto_configuration {
        .passphrase = "authenticated immutable retransmission",
        .mode = mode,
        .enable_aes_gcm = true,
        .key_length = key_length,
        .refresh_rate_packets = 3,
        .preannouncement_packets = 1,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(crypto_configuration);
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    SocketOptions options;
    if (control) {
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::control)),
            Error::none);
    }
#ifdef ENABLE_AEAD_API_PREVIEW
    REQUIRE_EQ(options.set(SocketOption::crypto_mode,
                   mode == CryptoMode::aes_gcm ? 2 : 1),
        Error::none);
#endif
    if (npd)
        REQUIRE_EQ(options.reserve_npd_prefix(true), Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, npd ? 1316 : 32),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8), Error::none);
    std::uint64_t sender_now = 1'000'000;
    std::uint64_t receiver_now = 1'000'000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 620,
        .initial_sequence = SequenceNumber {100},
        .flow_window_packets = 256,
        .npd_enabled = npd,
        .options = options,
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 610,
        .initial_sequence = SequenceNumber {100},
        .flow_window_packets = 256,
        .npd_enabled = npd,
        .options = options,
        .origin = origin,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    std::vector<std::byte> lost_clear {
        std::byte {0x11},
        std::byte {0x22},
        std::byte {0x33},
        std::byte {0x44},
    };
    if (npd) {
        lost_clear.assign(1316, std::byte {0xff});
        for (std::size_t offset = 0; offset < lost_clear.size();
            offset += 188) {
            lost_clear[offset] = std::byte {0x47};
            lost_clear[offset + 1] = std::byte {0x1f};
            lost_clear[offset + 3] = std::byte {0x10};
        }
        if (payload_kind == 1)
            lost_clear[1] = std::byte {0};
        if (payload_kind == 2)
            lost_clear[0] = std::byte {0};
    }
    const auto deleted = !npd || payload_kind == 2 ? 0U
        : payload_kind == 1                        ? 6U
                                                   : 7U;
    const auto wire_payload_size = lost_clear.size() + (npd ? 1U : 0U)
        - deleted * 188U
        + (mode == CryptoMode::aes_gcm ? srt_gcm_authentication_tag_size : 0U);
    std::vector<std::vector<std::byte>> delayed;
    REQUIRE_EQ(sender.queue_message(lost_clear, 0, true, false, -1).status,
        MessageIoStatus::success);
    (void)sender.poll();
    std::vector<std::byte> original;
    for (const auto& datagram : take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            REQUIRE(original.empty());
            original = datagram;
        }
    }
    REQUIRE(!original.empty());
    const auto original_packet = decode_packet(original);
    REQUIRE(original_packet);
    REQUIRE_EQ(original_packet.packet.data.sequence, SequenceNumber {100});
    REQUIRE_EQ(original_packet.packet.data.encryption_key, EncryptionKey::odd);
    REQUIRE_EQ(original_packet.packet.payload.size(), wire_payload_size);

    const std::array<std::byte, 1> preannouncement_clear {std::byte {0x45}};
    REQUIRE_EQ(
        sender.queue_message(preannouncement_clear, 0, true, false, -1).status,
        MessageIoStatus::success);
    sender_now += 10'000;
    (void)sender.poll();
    bool saw_preannouncement_data = false;
    for (const auto& datagram : take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            delayed.push_back(datagram);
            saw_preannouncement_data = true;
            REQUIRE_EQ(decoded.packet.data.sequence, SequenceNumber {101});
            REQUIRE_EQ(decoded.packet.data.encryption_key, EncryptionKey::odd);
        }
    }
    REQUIRE(saw_preannouncement_data);

    REQUIRE_EQ(sender_crypto->prepare_rotation(), Error::none);
    REQUIRE(!sender_crypto->pending_key_material().empty());
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), false),
        Error::none);

    const std::array<std::byte, 1> boundary_clear {std::byte {0x55}};
    REQUIRE_EQ(sender.queue_message(boundary_clear, 0, true, false, -1).status,
        MessageIoStatus::success);
    sender_now += 10'000;
    (void)sender.poll();
    for (const auto& datagram : take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            delayed.push_back(datagram);
            REQUIRE_EQ(decoded.packet.data.sequence, SequenceNumber {102});
            REQUIRE_EQ(decoded.packet.data.encryption_key, EncryptionKey::odd);
        }
    }
    REQUIRE_EQ(sender_crypto->active_sender_key(), EncryptionKey::even);

    const std::array<std::byte, 1> rotated_clear {std::byte {0x66}};
    REQUIRE_EQ(sender.queue_message(rotated_clear, 0, true, false, -1).status,
        MessageIoStatus::success);
    sender_now += 10'000;
    (void)sender.poll();
    bool saw_rotated_data = false;
    for (const auto& datagram : take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::data) {
            delayed.push_back(datagram);
            saw_rotated_data = true;
            REQUIRE_EQ(decoded.packet.data.sequence, SequenceNumber {103});
            REQUIRE_EQ(decoded.packet.data.encryption_key, EncryptionKey::even);
        }
    }
    REQUIRE(saw_rotated_data);
    if (npd) {
        REQUIRE_EQ(delayed.size(), 3U);
        for (auto it = delayed.rbegin(); it != delayed.rend(); ++it) {
            const auto decoded = decode_packet(*it);
            REQUIRE(decoded);
            receiver.process_packet(decoded.packet, sender_endpoint);
        }
    }

    std::array<std::byte, 4> loss_payload {};
    const std::array<SequenceRange, 1> losses {{
        {
            .first = SequenceNumber {100},
            .last = SequenceNumber {100},
        },
    }};
    const auto encoded_loss = encode_loss_ranges(losses, loss_payload);
    REQUIRE(encoded_loss);
    const PacketView nak {
        .kind = PacketKind::control,
        .control =
            {
                .type = ControlType::negative_acknowledgement,
                .destination_socket_id = 610,
            },
        .payload = std::span {loss_payload}.first(encoded_loss.bytes_written),
    };
    sender.process_packet(nak, receiver_endpoint);

    std::vector<std::byte> retransmission;
    for (std::size_t attempt = 0; attempt < 4U && retransmission.empty();
        ++attempt) {
        sender_now += 10'000;
        (void)sender.poll();
        for (const auto& datagram : take_datagrams(sender_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                REQUIRE(retransmission.empty());
                retransmission = datagram;
            }
        }
    }
    REQUIRE(!retransmission.empty());
    const auto retransmitted_packet = decode_packet(retransmission);
    REQUIRE(retransmitted_packet);
    REQUIRE(retransmitted_packet.packet.data.retransmitted);
    REQUIRE_EQ(retransmitted_packet.packet.data.sequence, SequenceNumber {100});
    REQUIRE_EQ(retransmitted_packet.packet.data.encryption_key,
        original_packet.packet.data.encryption_key);
    REQUIRE_EQ(retransmitted_packet.packet.payload.size(),
        original_packet.packet.payload.size());
    REQUIRE(std::equal(retransmitted_packet.packet.payload.begin(),
        retransmitted_packet.packet.payload.end(),
        original_packet.packet.payload.begin()));

    receiver.process_packet(retransmitted_packet.packet, sender_endpoint);
    receiver_now += 1'000'000;
    std::array<std::byte, 1500> received {};
    const auto received_message = receiver.receive_message(received, false, -1);
    REQUIRE_EQ(received_message.status, MessageIoStatus::success);
    REQUIRE_EQ(received_message.bytes, lost_clear.size());
    REQUIRE(std::equal(lost_clear.begin(), lost_clear.end(), received.begin()));
    const auto statistics = sender.statistics(false, true);
    REQUIRE_EQ(statistics.total.sent_retransmitted.packets, 1U);
    REQUIRE_EQ(statistics.total.sent_retransmitted.payload_bytes,
        npd ? wire_payload_size : lost_clear.size());
    if (npd) {
        for (const auto expected :
            {std::byte {0x45}, std::byte {0x55}, std::byte {0x66}}) {
            const auto next = receiver.receive_message(received, false, -1);
            REQUIRE_EQ(next.status, MessageIoStatus::success);
            REQUIRE_EQ(next.bytes, 1U);
            REQUIRE_EQ(received[0], expected);
        }
        // A late original and duplicate repair must neither redeliver nor
        // inflate restored-unit counters after ordered recovery.
        receiver.process_packet(original_packet.packet, sender_endpoint);
        receiver.process_packet(retransmitted_packet.packet, sender_endpoint);
        REQUIRE_EQ(receiver.receive_message(received, false, -1).status,
            MessageIoStatus::would_block);
        REQUIRE_EQ(sender.npd_statistics().deleted_units, deleted);
        REQUIRE_EQ(receiver.npd_statistics().restored_units, deleted);
        REQUIRE_EQ(receiver.npd_statistics().malformed_payloads, 0U);
        REQUIRE_EQ(receiver.statistics(false, true)
                       .total.receiver_undecryptable.packets,
            0U);
    }
    REQUIRE(!sender.broken());
    REQUIRE(!receiver.broken());
}

TEST(npd_reordered_repair_preserves_ciphertext_across_key_change)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
#ifndef ENABLE_AEAD_API_PREVIEW
        if (mode == CryptoMode::aes_gcm)
            continue;
#endif
        for (const auto key_size : {16U, 24U, 32U})
            for (unsigned payload_kind = 0; payload_kind < 3; ++payload_kind)
                exercise_gcm_immutable_rotation(
                    false, true, mode, key_size, payload_kind);
    }
}

TEST(compat_runtime_gcm_retransmits_immutable_tag_across_key_rotation)
{
    exercise_gcm_immutable_rotation(false);
}

#ifdef ENABLE_AEAD_API_PREVIEW
TEST(compat_runtime_gcm_control_retransmits_immutable_tag_across_key_rotation)
{
    exercise_gcm_immutable_rotation(true);
}
#endif

TEST(compat_runtime_sends_one_shutdown_and_reports_peer_close)
{
    const auto caller_channel = std::make_shared<DatagramChannel>();
    const auto listener_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams caller_output;
    CapturedDatagrams listener_output;
    caller_channel->set_send_hook_for_testing(
        capture_datagram, &caller_output);
    listener_channel->set_send_hook_for_testing(
        capture_datagram, &listener_output);

    const Ipv4Endpoint caller_endpoint{
        .address = {192, 0, 2, 11},
        .port = 11'001,
    };
    const Ipv4Endpoint listener_endpoint{
        .address = {192, 0, 2, 12},
        .port = 11'002,
    };
    SocketOptions options;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime caller{{
        .channel = caller_channel,
        .peer = listener_endpoint,
        .peer_socket_id = 200,
        .initial_sequence = SequenceNumber{2'000},
        .options = options,
        .origin = origin,
    }};
    ConnectionRuntime listener{{
        .channel = listener_channel,
        .peer = caller_endpoint,
        .peer_socket_id = 100,
        .initial_sequence = SequenceNumber{2'000},
        .options = options,
        .origin = origin,
    }};

    caller.close();
    const auto shutdown_datagrams = take_datagrams(caller_output);
    REQUIRE_EQ(shutdown_datagrams.size(), 1U);
    const auto shutdown = decode_packet(shutdown_datagrams[0]);
    REQUIRE(shutdown);
    REQUIRE_EQ(shutdown.packet.kind, PacketKind::control);
    REQUIRE_EQ(shutdown.packet.control.type, ControlType::shutdown);
    REQUIRE_EQ(shutdown.packet.control.destination_socket_id, 200U);

    listener.process_packet(shutdown.packet, caller_endpoint);
    REQUIRE(listener.peer_closed());
    REQUIRE(listener.broken());
    std::array<std::byte, 1'500> destination{};
    REQUIRE_EQ(listener.receive_message(
                   destination, false, -1).status,
        MessageIoStatus::peer_closed);
    REQUIRE_EQ(listener.queue_message(
                   std::span<const std::byte>{destination}.first(1),
                   0, true, false, -1).status,
        MessageIoStatus::peer_closed);

    caller.close();
    REQUIRE(take_datagrams(caller_output).empty());
}

TEST(compat_runtime_idle_expiry_notifies_peer_before_terminal_close)
{
    for (const bool deliver_shutdown : {true, false}) {
        auto caller_channel = std::make_shared<DatagramChannel>();
        auto listener_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams caller_output;
        CapturedDatagrams listener_output;
        caller_channel->set_send_hook_for_testing(
            capture_datagram, &caller_output);
        listener_channel->set_send_hook_for_testing(
            capture_datagram, &listener_output);
        const Ipv4Endpoint caller_endpoint {
            .address = {192, 0, 2, 11}, .port = 11'001};
        const Ipv4Endpoint listener_endpoint {
            .address = {192, 0, 2, 12}, .port = 11'002};
        std::uint64_t caller_now = 0;
        std::uint64_t listener_now = 0;
        ConnectionRuntime caller {{.channel = caller_channel,
            .peer = listener_endpoint,
            .peer_socket_id = 200,
            .initial_sequence = SequenceNumber {2'000},
            .origin = ConnectionRuntime::Clock::now(),
            .peer_idle_timeout_milliseconds = 5'000,
            .now_function = injected_now,
            .now_context = &caller_now}};
        ConnectionRuntime listener {{.channel = listener_channel,
            .peer = caller_endpoint,
            .peer_socket_id = 100,
            .initial_sequence = SequenceNumber {2'000},
            .origin = ConnectionRuntime::Clock::now(),
            .peer_idle_timeout_milliseconds = 5'000,
            .now_function = injected_now,
            .now_context = &listener_now}};
        const std::array payload {std::byte {'x'}};
        // Reverse traffic is blackholed. Forward DATA keeps the remote member
        // alive, including when the path returns at the local idle deadline.
        caller_now = listener_now = 5'110'000;
        REQUIRE_EQ(caller.queue_message(payload, 0, false, false, -1).status,
            MessageIoStatus::success);
        (void)caller.poll();
        REQUIRE(!caller.broken());
        deliver(caller_output, listener, caller_endpoint);
        REQUIRE(!listener.broken());
        (void)take_datagrams(listener_output);
        caller_now = listener_now = 5'110'001;
        (void)caller.poll();
        REQUIRE(caller.broken());
        REQUIRE(!caller.writable());
        listener_now += 1'000'000;
        (void)listener.poll();
        REQUIRE(!listener.broken());
        REQUIRE(!take_datagrams(listener_output).empty());
        const auto terminal = take_datagrams(caller_output);
        REQUIRE_EQ(terminal.size(), 1U);
        const auto shutdown = decode_packet(terminal.front());
        REQUIRE(shutdown);
        REQUIRE_EQ(shutdown.packet.control.type, ControlType::shutdown);
        REQUIRE_EQ(shutdown.packet.control.destination_socket_id, 200U);
        if (deliver_shutdown) {
            listener.process_packet(shutdown.packet, caller_endpoint);
            REQUIRE(listener.peer_closed());
            listener_now += 1'000'000;
            (void)listener.poll();
            REQUIRE(take_datagrams(listener_output).empty());
        } else {
            // UDP does not guarantee delivery. A lost notice leaves the peer
            // waiting for its own receive deadline; it cannot revive the caller.
            REQUIRE(!listener.peer_closed());
            listener_now += 5'110'001;
            (void)listener.poll();
            REQUIRE(listener.broken());
            const auto remote_terminal = take_datagrams(listener_output);
            REQUIRE_EQ(remote_terminal.size(), 1U);
            const auto remote_shutdown = decode_packet(remote_terminal.front());
            REQUIRE(remote_shutdown);
            REQUIRE_EQ(
                remote_shutdown.packet.control.type, ControlType::shutdown);
            REQUIRE(caller.broken());
        }
        caller.close();
        caller.close();
        (void)caller.poll();
        REQUIRE(take_datagrams(caller_output).empty());
    }
}

TEST(compat_runtime_drains_tsbpd_message_after_peer_shutdown)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 13},
        .port = 11'003,
    };
    std::uint64_t now = 2'000;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 300,
        .initial_sequence = SequenceNumber{3'000},
        .negotiated_options = {
            .receive_tsbpd = true,
            .receive_delay_milliseconds = 120,
        },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .peer_handshake_timestamp = PacketTimestamp{0},
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 3> payload{
        std::byte{'s'}, std::byte{'r'}, std::byte{'t'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber{3'000};
    data.data.message_number = 1;
    data.data.boundary = MessageBoundary::solo;
    data.data.timestamp = PacketTimestamp{50};
    data.payload = payload;
    runtime.process_packet(data, peer);

    PacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id = 300;
    const std::array<std::byte, 4> shutdown_padding {};
    shutdown.payload = shutdown_padding;
    runtime.process_packet(shutdown, peer);

    REQUIRE(runtime.peer_closed());
    REQUIRE(runtime.broken());
    REQUIRE(!runtime.readable());
    std::array<std::byte, 3> received{};
    REQUIRE_EQ(runtime.receive_message(
                   received, false, -1).status,
        MessageIoStatus::would_block);

    now = 121'049;
    REQUIRE(!runtime.readable());
    REQUIRE_EQ(runtime.receive_message(
                   received, false, -1).status,
        MessageIoStatus::would_block);

    now = 121'050;
    REQUIRE(runtime.readable());
    const auto delivered =
        runtime.receive_message(received, false, -1);
    REQUIRE_EQ(delivered.status, MessageIoStatus::success);
    REQUIRE_EQ(delivered.bytes, payload.size());
    REQUIRE(std::equal(
        payload.begin(), payload.end(), received.begin()));

    REQUIRE(runtime.readable());
    REQUIRE_EQ(runtime.receive_message(
                   received, false, -1).status,
        MessageIoStatus::peer_closed);
}

TEST(compat_runtime_stream_receive_honours_tsbpd_and_drops_per_packet)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 15},
        .port = 11'005,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::message_api, 0), Error::none);
    std::uint64_t now = 2'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 302,
        .initial_sequence = SequenceNumber {3'200},
        .options = options,
        .negotiated_options =
            {
                .receive_tsbpd = true,
                .too_late_packet_drop = true,
                .sender_too_late_packet_drop = true,
                .receive_delay_milliseconds = 120,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .peer_handshake_timestamp = PacketTimestamp {0},
        .now_function = injected_now,
        .now_context = &now,
    }};

    // A three-packet chunk whose first packet is lost.
    const std::array<std::byte, 1> second {std::byte {'b'}};
    const std::array<std::byte, 1> third {std::byte {'c'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.message_number = 1;
    data.data.timestamp = PacketTimestamp {50};
    data.data.sequence = SequenceNumber {3'201};
    data.data.boundary = MessageBoundary::subsequent;
    data.payload = second;
    runtime.process_packet(data, peer);
    data.data.sequence = SequenceNumber {3'202};
    data.data.boundary = MessageBoundary::last;
    data.payload = third;
    runtime.process_packet(data, peer);

    std::array<std::byte, 4> received {};
    // Not readable: the gap is not yet too late and nothing is due.
    REQUIRE(!runtime.readable());
    REQUIRE_EQ(runtime.receive_stream(received, false, -1).status,
        MessageIoStatus::would_block);
    now = 121'049;
    REQUIRE(!runtime.readable());
    REQUIRE_EQ(runtime.receive_stream(received, false, -1).status,
        MessageIoStatus::would_block);

    // At the delivery time of packet 3'201 the lost packet is dropped and
    // the chunk's remaining bytes are delivered.
    now = 121'050;
    const auto read = runtime.receive_stream(received, false, -1);
    REQUIRE_EQ(read.status, MessageIoStatus::success);
    REQUIRE_EQ(read.bytes, 2U);
    REQUIRE_EQ(received[0], std::byte {'b'});
    REQUIRE_EQ(received[1], std::byte {'c'});
    REQUIRE(!runtime.readable());
}

TEST(compat_runtime_drains_tsbpd_stream_after_peer_shutdown)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 16},
        .port = 11'006,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::message_api, 0), Error::none);
    std::uint64_t now = 2'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 303,
        .initial_sequence = SequenceNumber {3'300},
        .options = options,
        .negotiated_options =
            {
                .receive_tsbpd = true,
                .receive_delay_milliseconds = 120,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .peer_handshake_timestamp = PacketTimestamp {0},
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> first {std::byte {'a'}};
    const std::array<std::byte, 1> second {std::byte {'b'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber {3'300};
    data.data.message_number = 1;
    data.data.boundary = MessageBoundary::solo;
    data.data.timestamp = PacketTimestamp {50};
    data.payload = first;
    runtime.process_packet(data, peer);
    data.data.sequence = SequenceNumber {3'301};
    data.data.message_number = 2;
    data.data.timestamp = PacketTimestamp {5'050};
    data.payload = second;
    runtime.process_packet(data, peer);

    PacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id = 303;
    const std::array<std::byte, 4> shutdown_padding {};
    shutdown.payload = shutdown_padding;
    runtime.process_packet(shutdown, peer);

    std::array<std::byte, 2> received {};
    REQUIRE(runtime.peer_closed());
    REQUIRE(!runtime.readable());
    REQUIRE(runtime.next_readable_deadline().has_value());
    REQUIRE_EQ(runtime.receive_stream(received, false, -1).status,
        MessageIoStatus::would_block);

    now = 121'050;
    REQUIRE(runtime.readable());
    const auto first_read = runtime.receive_stream(received, false, -1);
    REQUIRE_EQ(first_read.status, MessageIoStatus::success);
    REQUIRE_EQ(first_read.bytes, 1U);
    REQUIRE_EQ(received[0], first[0]);

    REQUIRE(!runtime.readable());
    REQUIRE_EQ(runtime.receive_stream(received, false, -1).status,
        MessageIoStatus::would_block);
    now = 126'050;
    REQUIRE(runtime.readable());
    const auto second_read = runtime.receive_stream(received, false, -1);
    REQUIRE_EQ(second_read.status, MessageIoStatus::success);
    REQUIRE_EQ(second_read.bytes, 1U);
    REQUIRE_EQ(received[0], second[0]);

    REQUIRE(runtime.readable());
    const auto end = runtime.receive_stream(received, false, -1);
    REQUIRE_EQ(end.status, MessageIoStatus::success);
    REQUIRE_EQ(end.bytes, 0U);
}

TEST(compat_runtime_finishes_a_deferred_peer_drop_before_end_of_stream)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 13},
        .port = 11'003,
    };
    std::uint64_t now = 2'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 300,
        .initial_sequence = SequenceNumber {3'000},
        .negotiated_options =
            {
                .receive_tsbpd = true,
                .too_late_packet_drop = true,
                .sender_too_late_packet_drop = true,
                .receive_delay_milliseconds = 120,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .peer_handshake_timestamp = PacketTimestamp {0},
        .now_function = injected_now,
        .now_context = &now,
    }};

    // The packet after the abandoned one arrives first; it proves the peer
    // sent past sequence 3000, so the DROPREQ below is admitted into the
    // deferred grace queue instead of being held for later data.
    const std::array<std::byte, 1> later_payload {std::byte {'l'}};
    PacketView later;
    later.kind = PacketKind::data;
    later.data.sequence = SequenceNumber {3'001};
    later.data.message_number = 2;
    later.data.boundary = MessageBoundary::solo;
    later.data.timestamp = PacketTimestamp {1'000};
    later.data.destination_socket_id = 300;
    later.payload = later_payload;
    runtime.process_packet(later, peer);

    std::array<std::byte, 8> drop_payload {};
    REQUIRE(encode_drop_request_payload(
        {1, {SequenceNumber {3'000}, SequenceNumber {3'000}}}, drop_payload));
    PacketView drop;
    drop.kind = PacketKind::control;
    drop.control.type = ControlType::drop_request;
    drop.control.timestamp = PacketTimestamp {1'000};
    drop.control.destination_socket_id = 300;
    drop.payload = drop_payload;
    runtime.process_packet(drop, peer);

    PacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id = 300;
    const std::array<std::byte, 4> shutdown_padding {};
    shutdown.payload = shutdown_padding;
    runtime.process_packet(shutdown, peer);

    REQUIRE(runtime.peer_closed());
    REQUIRE(!runtime.readable());
    std::array<std::byte, 1> received {};
    REQUIRE_EQ(runtime.receive_message(received, false, -1).status,
        MessageIoStatus::would_block);
    now = 121'999;
    REQUIRE(!runtime.readable());
    now = 122'000;
    REQUIRE(runtime.readable());
    const auto delivered = runtime.receive_message(received, false, -1);
    REQUIRE_EQ(delivered.status, MessageIoStatus::success);
    REQUIRE_EQ(delivered.bytes, 1U);
    REQUIRE_EQ(received, later_payload);
    REQUIRE(runtime.readable());
    REQUIRE_EQ(runtime.receive_message(received, false, -1).status,
        MessageIoStatus::peer_closed);
    REQUIRE_EQ(
        runtime.statistics(false, true).total.receiver_dropped.packets, 1U);
}

TEST(compat_runtime_exposes_the_exact_next_tsbpd_deadline)
{
    const auto channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 14},
        .port = 11'004,
    };
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 301,
        .initial_sequence = SequenceNumber {3'100},
        .negotiated_options =
            {
                .receive_tsbpd = true,
                .receive_delay_milliseconds = 500,
            },
        .origin = origin,
        .handshake_arrival_microseconds = 0,
        .peer_handshake_timestamp = PacketTimestamp {0},
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'t'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber{3'100};
    data.data.message_number = 1;
    data.data.boundary = MessageBoundary::solo;
    const auto packet_time =
        std::chrono::duration_cast<std::chrono::microseconds>(
            ConnectionRuntime::Clock::now() - origin)
            .count();
    REQUIRE(packet_time >= 0);
    data.data.timestamp =
        PacketTimestamp {static_cast<std::uint32_t>(packet_time)};
    data.payload = payload;
    runtime.process_packet(data, peer);

    const auto deadline = runtime.next_readable_deadline();
    REQUIRE(deadline.has_value());
    const auto expected =
        origin + std::chrono::microseconds {packet_time + 500'000};
    REQUIRE_EQ(*deadline, expected);
    REQUIRE(!runtime.readable());
}

TEST(compat_runtime_only_signals_an_effective_receive_discard)
{
    const auto channel = std::make_shared<DatagramChannel>();
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 15},
        .port = 11'005,
    };
    constexpr SequenceNumber initial_sequence {3'200};
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 302,
        .initial_sequence = initial_sequence,
        .origin = ConnectionRuntime::Clock::now(),
    }};

    const std::uint64_t initial_generation = ReadinessSignal::generation();
    REQUIRE(runtime.discard_received_before(initial_sequence));
    REQUIRE_EQ(ReadinessSignal::generation(), initial_generation);

    REQUIRE(runtime.discard_received_before(initial_sequence.next()));
    REQUIRE(ReadinessSignal::generation() != initial_generation);
}

TEST(compat_runtime_signals_readiness_only_on_receive_edges)
{
    // With TSBPD pending, an in-order DATA packet behind an earlier pending
    // message changes neither the next delivery deadline nor readability.
    // It must not wake epoll observers or blocked receivers; the first
    // packet, a gap-filling packet and the delivery edge must.
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 16},
        .port = 11'006,
    };
    constexpr SequenceNumber initial_sequence {5'000};
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 303,
        .initial_sequence = initial_sequence,
        .peer_initial_sequence = initial_sequence,
        .has_distinct_peer_initial_sequence = true,
        .negotiated_options =
            {
                .receive_tsbpd = true,
                .receive_delay_milliseconds = 100,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array<std::byte, 1> payload {std::byte {'r'}};
    const auto inject = [&](std::uint32_t offset, std::uint32_t timestamp) {
        PacketView packet;
        packet.kind = PacketKind::data;
        packet.data.sequence = initial_sequence.advanced(offset);
        packet.data.message_number = offset + 1U;
        packet.data.boundary = MessageBoundary::solo;
        packet.data.in_order = true;
        packet.data.timestamp = PacketTimestamp {timestamp};
        packet.payload = payload;
        runtime.process_packet(packet, peer);
    };

    std::uint64_t generation = ReadinessSignal::generation();
    inject(0, 1'000);
    REQUIRE(ReadinessSignal::generation() != generation);

    // Second and third packets in order: same delivery deadline, still not
    // readable.
    generation = ReadinessSignal::generation();
    now = 2'000;
    inject(1, 2'000);
    inject(2, 3'000);
    REQUIRE_EQ(ReadinessSignal::generation(), generation);

    // The delivery deadline of the first packet makes data readable.
    now = 1'000 + 100'000 + 1'000;
    generation = ReadinessSignal::generation();
    REQUIRE(runtime.next_readable_deadline().has_value());
    (void)runtime.poll();
    REQUIRE(runtime.readable());
    REQUIRE(ReadinessSignal::generation() != generation);
}

namespace {
void exercise_elapsed_delivery_readiness(bool data_trigger)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer = Ipv4Endpoint::loopback(11'007);
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 304,
        .initial_sequence = SequenceNumber {5'000},
        .negotiated_options = {.receive_tsbpd = true,
            .receive_delay_milliseconds = 100},
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 0,
        .peer_handshake_timestamp = PacketTimestamp {0},
        .now_function = injected_now,
        .now_context = &now,
    }};
    ReadinessObserver observer;
    ReadinessWatch watch {observer, 42, false};
    REQUIRE(watch.bind(runtime.readiness_source()));
    std::vector<SRTSOCKET> changes;
    changes.reserve(1);
    REQUIRE(observer.take_changes(changes));

    const std::array payload {std::byte {'r'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber {5'000};
    data.data.message_number = 1;
    data.data.boundary = MessageBoundary::solo;
    data.data.timestamp = PacketTimestamp {1'000};
    data.payload = payload;
    runtime.process_packet(data, peer);
    REQUIRE(!runtime.readable());
    REQUIRE(!observer.take_changes(changes));
    REQUIRE_EQ(changes, std::vector<SRTSOCKET> {42});

    const std::array<std::byte, 4> keepalive_padding {};
    PacketView trigger;
    if (data_trigger) {
        trigger = data;
        trigger.data.sequence = SequenceNumber {5'001};
        trigger.data.message_number = 2;
        trigger.data.timestamp = PacketTimestamp {2'000};
    } else {
        trigger.kind = PacketKind::control;
        trigger.control.type = ControlType::keepalive;
        trigger.payload = keepalive_padding;
    }
    const auto generation = observer.generation();
    // Cross the first message's deadline without a scheduler poll. The
    // arriving packet does not change the head message or its deadline.
    now = 101'000;
    runtime.process_packet(trigger, peer);
    REQUIRE(runtime.readable());
    REQUIRE(observer.generation() != generation);
    REQUIRE(!observer.take_changes(changes));
    REQUIRE_EQ(changes, std::vector<SRTSOCKET> {42});
    const auto published = observer.generation();
    runtime.process_packet(trigger, peer);
    (void)runtime.poll();
    REQUIRE_EQ(observer.generation(), published);
    REQUIRE(!observer.take_changes(changes));
    REQUIRE(changes.empty());
}
}

TEST(compat_runtime_control_packet_publishes_elapsed_delivery_readiness_once)
{
    exercise_elapsed_delivery_readiness(false);
}

TEST(compat_runtime_data_packet_publishes_elapsed_delivery_readiness_once)
{
    exercise_elapsed_delivery_readiness(true);
}

TEST(
    compat_runtime_live_tombstone_compaction_publishes_send_capacity_before_ack)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer = Ipv4Endpoint::loopback(11011);
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 4), Error::none);
    std::uint64_t now = 1000;
    ConnectionRuntime runtime {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 301,
        .initial_sequence = SequenceNumber {100},
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now}};
    const auto assert_available_slots = [&](int slots) {
        for (const bool instantaneous : {false, true}) {
            SRT_TRACEBSTATS stats {};
            populate_trace_statistics(
                runtime.statistics(false, instantaneous), stats);
            REQUIRE_EQ(stats.byteAvailSndBuf, slots * stats.byteMSS);
        }
    };
    assert_available_slots(4);
    const std::array<std::byte, 1> payload {};
    for (int i = 0; i < 4; ++i)
        REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, -1, 1).status,
            MessageIoStatus::success);
    REQUIRE(!runtime.writable());
    assert_available_slots(0);
    ReadinessObserver observer;
    ReadinessWatch watch {observer, 42, false};
    REQUIRE(watch.bind(runtime.readiness_source()));
    const auto before = observer.arm_wait();
    now += 1000; // At the expiry time, slots are still occupied.
    (void)runtime.poll();
    REQUIRE(!runtime.writable());
    assert_available_slots(0);
    ++now;
    for (int i = 0; i < 4; ++i) {
        (void)runtime.poll();
        REQUIRE(runtime.writable());
        assert_available_slots(i + 1);
    }
    REQUIRE_EQ(runtime.buffer_packet_counts().unacknowledged_send, 0U);
    REQUIRE(observer.generation() != before);
    std::array<std::byte, 32> bytes {};
    const auto encoded = encode_acknowledgement_payload(
        {.kind = AcknowledgementKind::lite,
            .next_sequence = SequenceNumber {104}},
        bytes);
    REQUIRE(encoded);
    runtime.process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::acknowledgement,
                .destination_socket_id = 301},
            .payload = std::span {bytes}.first(encoded.bytes_written)},
        peer);
    REQUIRE(runtime.writable());
    assert_available_slots(4);
    REQUIRE_EQ(runtime.queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    assert_available_slots(3);
}

TEST(compat_runtime_draining_group_skip_publishes_readiness_once)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    ConnectionRuntime runtime {{.channel = channel,
        .peer = Ipv4Endpoint::loopback(11012),
        .peer_socket_id = 301,
        .initial_sequence = SequenceNumber {100},
        .origin = ConnectionRuntime::Clock::now()}};
    REQUIRE_EQ(runtime.skip_group_sequences(SequenceNumber {102}).status,
        MessageIoStatus::success);
    ReadinessObserver observer;
    ReadinessWatch watch {observer, 42, false};
    REQUIRE(watch.bind(runtime.readiness_source()));
    const auto before = observer.arm_wait();
    (void)runtime.poll();
    REQUIRE(observer.generation() != before);
    const auto after = observer.arm_wait();
    (void)runtime.poll();
    REQUIRE_EQ(observer.generation(), after);
}

TEST(compat_runtime_packet_refill_signals_without_an_intervening_poll)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer = Ipv4Endpoint::loopback(11'008);
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 305,
        .initial_sequence = SequenceNumber {5'000},
        .origin = ConnectionRuntime::Clock::now(),
    }};
    ReadinessObserver observer;
    ReadinessWatch watch {observer, 42, false};
    REQUIRE(watch.bind(runtime.readiness_source()));
    std::vector<SRTSOCKET> changes;
    changes.reserve(1);
    REQUIRE(observer.take_changes(changes));
    const std::array payload {std::byte {'r'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber {5'000};
    data.data.message_number = 1;
    data.data.boundary = MessageBoundary::solo;
    data.payload = payload;
    runtime.process_packet(data, peer);
    REQUIRE(!observer.take_changes(changes));
    REQUIRE_EQ(changes, std::vector<SRTSOCKET> {42});
    std::array<std::byte, 1> received {};
    REQUIRE_EQ(runtime.receive_message(received, false, -1).status,
        MessageIoStatus::success);
    REQUIRE(!runtime.readable());
    REQUIRE(!observer.take_changes(changes));
    const auto generation = observer.generation();
    data.data.sequence = SequenceNumber {5'001};
    data.data.message_number = 2;
    runtime.process_packet(data, peer);
    REQUIRE(runtime.readable());
    REQUIRE(observer.generation() != generation);
    REQUIRE(!observer.take_changes(changes));
    REQUIRE_EQ(changes, std::vector<SRTSOCKET> {42});
}

TEST(compat_runtime_receiver_tlpktdrop_sends_a_cumulative_ack)
{
    const auto channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 15},
        .port = 11'005,
    };
    std::uint64_t now = 1'010;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 302,
        .initial_sequence = SequenceNumber {3'200},
        .negotiated_options =
            {
                .receive_tsbpd = true,
                .too_late_packet_drop = true,
                .sender_too_late_packet_drop = true,
                .periodic_nak = true,
                .retransmit_flag = true,
                .receive_delay_milliseconds = 120,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .peer_handshake_timestamp = PacketTimestamp {0},
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload{
        std::byte{'p'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber{3'201};
    data.data.message_number = 2;
    data.data.boundary = MessageBoundary::solo;
    data.data.timestamp = PacketTimestamp{50};
    data.payload = payload;
    runtime.process_packet(data, peer);
    (void)take_datagrams(output);

    now = 121'049;
    REQUIRE(!runtime.readable());
    now = 121'050;
    REQUIRE(runtime.readable());

    const auto datagrams = take_datagrams(output);
    REQUIRE_EQ(datagrams.size(), 1U);
    const auto decoded = decode_packet(datagrams[0]);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.packet.kind, PacketKind::control);
    REQUIRE_EQ(decoded.packet.control.type,
        ControlType::acknowledgement);
    const auto acknowledgement =
        decode_acknowledgement(decoded.packet);
    REQUIRE(acknowledgement);
    REQUIRE_EQ(acknowledgement.acknowledgement.next_sequence,
        SequenceNumber{3'202});

    std::array<std::byte, 1> received{};
    REQUIRE_EQ(runtime.receive_message(
                   received, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(received, payload);
    const auto statistics = runtime.statistics(false, true);
    REQUIRE_EQ(statistics.total.receiver_dropped.packets, 1U);
}

TEST(compat_runtime_closed_receive_drops_a_due_gap_without_sending_controls)
{
    auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 15}, .port = 11'005};
    std::uint64_t now = 1'010;
    ConnectionRuntime runtime {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 302,
        .initial_sequence = SequenceNumber {3'200},
        .negotiated_options = {.receive_tsbpd = true,
            .too_late_packet_drop = true,
            .sender_too_late_packet_drop = true,
            .periodic_nak = true,
            .retransmit_flag = true,
            .receive_delay_milliseconds = 120},
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = 1'000,
        .peer_handshake_timestamp = PacketTimestamp {0},
        .now_function = injected_now,
        .now_context = &now}};
    const std::array payload {std::byte {'p'}};
    PacketView data {.kind = PacketKind::data,
        .data = {.sequence = SequenceNumber {3'201},
            .message_number = 2,
            .boundary = MessageBoundary::solo,
            .timestamp = PacketTimestamp {50}},
        .payload = payload};
    runtime.process_packet(data, peer);
    (void)take_datagrams(output);
    runtime.close();
    const auto close_datagrams = take_datagrams(output);
    REQUIRE(!close_datagrams.empty());
    REQUIRE_EQ(decode_packet(close_datagrams.back()).packet.control.type,
        ControlType::shutdown);
    // An internal receiver can still consume already buffered data. Its
    // expired gap must not produce another ACK after the close-owned FIFO.
    now = 121'050;
    std::array<std::byte, 1> received {};
    REQUIRE_EQ(runtime.receive_message(received, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(received, payload);
    REQUIRE_EQ(
        runtime.statistics(false, true).total.receiver_dropped.packets, 1U);
    REQUIRE(take_datagrams(output).empty());
    REQUIRE_EQ(runtime.receive_message(received, false, -1).status,
        MessageIoStatus::local_closed);
}

TEST(compat_runtime_peer_error_wakes_a_blocked_sender_once)
{
    const auto channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(
        capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {192, 0, 2, 21},
        .port = 12'001,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(
                       TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 2),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::send_buffer_packets, 1),
        Error::none);
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 210,
        .initial_sequence = SequenceNumber{100},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
    }};

    const std::array<std::byte, 2> bytes{
        std::byte{'e'}, std::byte{'r'}};
    REQUIRE_EQ(runtime.queue_stream(
                   bytes, false, -1).status,
        MessageIoStatus::success);
    auto blocked = std::async(
        std::launch::async, [&runtime, &bytes] {
            return runtime.queue_stream(
                bytes, true, -1);
        });

    const std::array<std::byte, sizeof(std::uint32_t)> padding{};
    PacketView peer_error;
    peer_error.kind = PacketKind::control;
    peer_error.control.type = ControlType::peer_error;
    peer_error.control.type_specific = SRT_EFILE;
    peer_error.payload = padding;
    runtime.process_packet(peer_error, peer);

    REQUIRE_EQ(blocked.wait_for(
                   std::chrono::milliseconds{250}),
        std::future_status::ready);
    REQUIRE_EQ(blocked.get().status,
        MessageIoStatus::peer_error);
    REQUIRE_EQ(runtime.queue_stream(
                   bytes, false, -1).status,
        MessageIoStatus::would_block);
}

TEST(compat_runtime_encrypted_sender_polls_at_zero_idle_deadline)
{
    std::uint64_t now = 1000;
    auto channel = std::make_shared<DatagramChannel>();
    auto crypto = std::make_shared<CryptoSession>(
        CryptoConfiguration {.passphrase = "zero-idle-test", .key_length = 16});
    REQUIRE_EQ(crypto->start_initiator(), Error::none);
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    ConnectionRuntime runtime {{.channel = channel,
        .peer = IpEndpoint::loopback(10000),
        .peer_socket_id = 42,
        .initial_sequence = SequenceNumber {100},
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = now,
        .peer_idle_timeout_milliseconds = 0,
        .crypto = crypto,
        .now_function = injected_now,
        .now_context = &now}};
    (void)runtime.poll();
    REQUIRE(!runtime.terminal());
    now += 5'110'001;
    (void)runtime.poll();
    REQUIRE(runtime.terminal());
}

TEST(compat_runtime_delayed_ingress_preserves_serialized_packet_time)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer = IpEndpoint::loopback(10005);
    const auto origin =
        ConnectionRuntime::Clock::now() - std::chrono::seconds {10};
    const auto exercise = [&](SocketOptions options) {
        ConnectionRuntime runtime {{.channel = channel,
            .peer = peer,
            .peer_socket_id = 42,
            .initial_sequence = SequenceNumber {100},
            .options = options,
            .origin = origin,
            .handshake_arrival_microseconds = 10'000'000}};
        const std::array payload {std::byte {'d'}};
        PacketView data;
        data.kind = PacketKind::data;
        data.data.boundary = MessageBoundary::solo;
        data.data.sequence = SequenceNumber {100};
        data.data.message_number = 1;
        data.payload = payload;
        runtime.process_packet(data, peer);
        const auto first = runtime.response_health().last_response_microseconds;
        // A second receive path captured this ACK before the DATA but
        // reached the runtime lock after it. ACKs also dispatch controller feedback.
        std::array<std::byte, 4> acknowledgement {};
        REQUIRE(encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::lite,
                .next_sequence = SequenceNumber {100}},
            acknowledgement));
        runtime.process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload = acknowledgement},
            peer, origin + std::chrono::seconds {1});
        REQUIRE(!runtime.broken());
        REQUIRE(runtime.response_health().last_response_microseconds >= first);
        (void)runtime.poll();
        REQUIRE(!runtime.terminal());
    };
    exercise(SocketOptions {});
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    CongestionController selected {};
    if (parse_congestion_controller("rwx-fixed-v1", selected)) {
        SocketOptions options;
        REQUIRE_EQ(
            options.set_congestion_controller("rwx-fixed-v1"), Error::none);
        exercise(options);
    }
#endif
}

TEST(compat_runtime_short_peer_idle_timeouts_use_response_expiration)
{
    for (const auto timeout_ms : {0U, 1U, 100U}) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const auto peer = IpEndpoint::loopback(9000);
        std::uint64_t now = 0;
        ConnectionRuntime runtime {{.channel = channel,
            .peer = peer,
            .initial_sequence = SequenceNumber {100},
            .peer_idle_timeout_milliseconds = timeout_ms,
            .now_function = injected_now,
            .now_context = &now}};

        // Keep an application-idle connection alive past the expiration floor.
        const std::array<std::byte, 4> padding {};
        for (unsigned tick = 0; tick < 6; ++tick) {
            now += 1'000'000;
            (void)runtime.poll();
            REQUIRE(!runtime.broken());
            runtime.process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::keepalive},
                    .payload = padding},
                peer);
        }

        // A small ACK supplies the peer RTT sample and refreshes the deadline.
        std::array<std::byte, 64> storage {};
        const auto ack = [&](std::uint32_t rtt) {
            const auto encoded = encode_acknowledgement_payload(
                {.kind = AcknowledgementKind::small,
                    .next_sequence = SequenceNumber {100},
                    .round_trip_time_microseconds = rtt,
                    .round_trip_time_variance_microseconds = 10'000,
                    .available_receive_buffer_packets = 32},
                storage);
            REQUIRE(encoded);
            runtime.process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::acknowledgement},
                    .payload =
                        std::span {storage}.first(encoded.bytes_written)},
                peer);
        };
        ack(1'000);
        now += 5'100'000;
        (void)runtime.poll();
        REQUIRE(!runtime.broken());

        ack(400'000);
        constexpr std::uint64_t high_rtt_expiry =
            17U * (400'000U + 4U * 10'000U) + 10'000U;
        now += high_rtt_expiry;
        (void)runtime.poll();
        REQUIRE(!runtime.broken());
        ++now;
        (void)runtime.poll();
        REQUIRE(runtime.broken());
    }
}

TEST(compat_runtime_peer_idle_timeout_uses_last_valid_packet)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {198, 51, 100, 40},
        .port = 12'000,
    };
    std::uint64_t now = 0;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 900,
        .initial_sequence = SequenceNumber{3'000},
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5,
        .now_function = injected_now,
        .now_context = &now,
    }};

    now = 4'000;
    PacketView keepalive;
    keepalive.kind = PacketKind::control;
    keepalive.control.type = ControlType::keepalive;
    keepalive.control.destination_socket_id = 1;
    const std::array<std::byte, 4> keepalive_padding {};
    keepalive.payload = keepalive_padding;
    runtime.process_packet(keepalive, peer);

    now = 5'114'000;
    (void)runtime.poll();
    REQUIRE(!runtime.broken());
    now = 5'114'001;
    (void)runtime.poll();
    REQUIRE(runtime.broken());
    REQUIRE(!runtime.writable());
}

#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
// Without the experimental hybrid control option a hybrid control packet has
// no effect on a connection. It must not count as peer activity, so it cannot
// keep an idle connection alive, exactly like a control packet whose subtype
// nobody has assigned. A keepalive is the positive control for the harness.
TEST(compat_runtime_default_build_gives_hybrid_control_subtypes_no_effect)
{
    constexpr std::uint16_t unassigned_subtype = 0x7f18;
    constexpr std::uint16_t hybrid_control_subtype = 0x7f16;
    constexpr std::uint16_t hybrid_exchange_subtype = 0x7f17;
    constexpr std::uint16_t authenticated_envelope_subtype = 0x7f05;

    // An authenticated-control envelope whose inner packet is a hybrid
    // control: 12 envelope bytes, the inner packet, 32 trailing bytes.
    const std::array<std::byte, 4> padding {};
    MutablePacketView inner;
    inner.kind = PacketKind::control;
    inner.control.type = ControlType::user_defined;
    inner.control.subtype = hybrid_control_subtype;
    inner.control.destination_socket_id = 1;
    inner.payload = padding;
    constexpr std::size_t inner_size = packet_header_size + padding.size();
    std::array<std::byte, 12 + inner_size + 32> envelope {};
    const auto encoded_inner = encode_packet(
        inner, std::span<std::byte>(envelope).subspan(12, inner_size));
    REQUIRE(encoded_inner);
    REQUIRE_EQ(encoded_inner.bytes_written, inner_size);

    // True when one control packet, received at 4 ms, keeps a runtime with a
    // short peer idle timeout alive past the original response deadline.
    const auto refreshes_peer_activity = [](ControlType type,
                                             std::uint16_t subtype,
                                             std::span<const std::byte> body) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const Ipv4Endpoint peer {
            .address = {198, 51, 100, 42},
            .port = 12'002,
        };
        std::uint64_t now = 0;
        ConnectionRuntime runtime {{
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 901,
            .initial_sequence = SequenceNumber {3'000},
            .origin = ConnectionRuntime::Clock::now(),
            .peer_idle_timeout_milliseconds = 5,
            .now_function = injected_now,
            .now_context = &now,
        }};
        now = 4'000;
        PacketView control;
        control.kind = PacketKind::control;
        control.control.type = type;
        control.control.subtype = subtype;
        control.control.destination_socket_id = 1;
        control.payload = body;
        runtime.process_packet(control, peer);
        now = 5'110'001;
        (void)runtime.poll();
        return !runtime.broken();
    };

    REQUIRE(refreshes_peer_activity(ControlType::keepalive, 0, padding));
    const auto user_defined = ControlType::user_defined;
    REQUIRE(
        !refreshes_peer_activity(user_defined, unassigned_subtype, padding));
    REQUIRE(
        !refreshes_peer_activity(user_defined, unassigned_subtype, envelope));
    REQUIRE(!refreshes_peer_activity(
        user_defined, hybrid_control_subtype, padding));
    REQUIRE(!refreshes_peer_activity(
        user_defined, hybrid_exchange_subtype, padding));
    REQUIRE(!refreshes_peer_activity(
        user_defined, authenticated_envelope_subtype, envelope));
}
#endif

TEST(compat_runtime_rejects_malformed_peer_error_without_refreshing_idle_time)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {198, 51, 100, 41},
        .port = 12'001,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 2),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 1),
        Error::none);
    std::uint64_t now = 0;
    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 901,
        .initial_sequence = SequenceNumber{3'100},
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5,
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 2> bytes{
        std::byte{'e'}, std::byte{'r'}};
    REQUIRE_EQ(runtime.queue_stream(bytes, false, -1).status,
        MessageIoStatus::success);

    now = 4'000;
    const std::array<std::byte, 1> malformed_padding{
        std::byte{0}};
    PacketView peer_error;
    peer_error.kind = PacketKind::control;
    peer_error.control.type = ControlType::peer_error;
    peer_error.control.type_specific = SRT_EFILE;
    peer_error.payload = malformed_padding;
    runtime.process_packet(peer_error, peer);

    REQUIRE_EQ(runtime.queue_stream(bytes, false, -1).status,
        MessageIoStatus::would_block);
    now = 5'110'001;
    (void)runtime.poll();
    REQUIRE(runtime.broken());
    REQUIRE(!runtime.writable());
}

namespace {

void exercise_established_peer_endpoint(bool original_peer_resumes)
{
    const Ipv4Endpoint original {{192, 0, 2, 41}, 14'401};
    const Ipv4Endpoint destination {{192, 0, 2, 42}, 14'402};
    for (const auto candidate : {Ipv4Endpoint {{192, 0, 2, 41}, 14'403},
             Ipv4Endpoint {{192, 0, 2, 43}, 14'401}}) {
        for (unsigned profile = 0; profile < 3; ++profile) {
            std::shared_ptr<CryptoSession> sender_crypto;
            std::shared_ptr<CryptoSession> receiver_crypto;
            if (profile != 0) {
                const CryptoConfiguration configuration {
                    .passphrase = "fixed peer endpoint fixture",
                    .mode = profile == 1 ? CryptoMode::aes_ctr
                                         : CryptoMode::aes_gcm,
                    .enable_aes_gcm = profile == 2,
                    .key_length = 16,
                    .refresh_rate_packets = 1'024,
                    .preannouncement_packets = 16,
                };
                sender_crypto = std::make_shared<CryptoSession>(configuration);
                receiver_crypto =
                    std::make_shared<CryptoSession>(configuration);
                REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
                REQUIRE_EQ(receiver_crypto->accept_key_material(
                               sender_crypto->pending_key_material(), true),
                    Error::none);
                REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                               receiver_crypto->key_material_response(), true),
                    Error::none);
                confirm_directional_test_keys(*sender_crypto, *receiver_crypto);
            }

            const auto sender_channel = std::make_shared<DatagramChannel>();
            const auto receiver_channel = std::make_shared<DatagramChannel>();
            CapturedDatagrams sender_output;
            sender_channel->set_send_hook_for_testing(
                capture_datagram, &sender_output);
            struct Destinations {
                std::array<IpEndpoint, 16> peers {};
                std::size_t count = 0;
            } replies;
            receiver_channel->set_send_hook_for_testing(
                [](std::span<const std::byte> bytes, IpEndpoint peer,
                    void* context) noexcept -> UdpIoResult {
                    auto& replies = *static_cast<Destinations*>(context);
                    if (replies.count == replies.peers.size())
                        return {.error = Error::io_error};
                    replies.peers[replies.count++] = peer;
                    return {.bytes_transferred = bytes.size()};
                },
                &replies);
            SocketOptions options;
            REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 16),
                Error::none);
            REQUIRE_EQ(
                options.set(SocketOption::send_buffer_packets, 8), Error::none);
            REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets, 8),
                Error::none);
            std::uint64_t now = 1'000;
            const auto origin =
                ConnectionRuntime::Clock::now() + std::chrono::seconds {1};
            ConnectionRuntime sender {{
                .channel = sender_channel,
                .peer = destination,
                .local_socket_id = 701,
                .peer_socket_id = 702,
                .initial_sequence = SequenceNumber {400},
                .options = options,
                .origin = origin,
                .crypto = sender_crypto,
                .now_function = injected_now,
                .now_context = &now,
            }};
            auto receiver = std::make_shared<ConnectionRuntime>(
                ConnectionRuntime::Configuration {
                    .channel = receiver_channel,
                    .peer = original,
                    .local_socket_id = 702,
                    .peer_socket_id = 701,
                    .initial_sequence = SequenceNumber {400},
                    .options = options,
                    .origin = origin,
                    .peer_idle_timeout_milliseconds = 50,
                    .crypto = receiver_crypto,
                    .now_function = injected_now,
                    .now_context = &now,
                });
            REQUIRE(receiver_channel->register_connection(702, receiver));
            const std::array<std::byte, 4> payload {std::byte {'p'},
                std::byte {'e'}, std::byte {'e'}, std::byte {'r'}};
            REQUIRE_EQ(sender.queue_message(payload, 0, true, false, 0).status,
                MessageIoStatus::success);
            (void)sender.poll();
            const auto packets = take_datagrams(sender_output);
            const auto data = std::find_if(
                packets.begin(), packets.end(), [](const auto& bytes) {
                    const auto decoded = decode_packet(bytes);
                    return decoded && decoded.packet.kind == PacketKind::data;
                });
            REQUIRE(data != packets.end());
            const auto decoded = decode_packet(*data);
            REQUIRE(decoded);
            REQUIRE_EQ(decoded.packet.data.destination_socket_id, 702U);

            // Exercise destination-ID routing with a valid packet from a changed
            // endpoint. The encrypted cases use real established directional keys.
            now = 10'000;
            bool delivered = false;
            auto input =
                [&](std::span<std::byte> output) noexcept -> UdpIoResult {
                if (delivered)
                    return {.error = Error::would_block};
                delivered = true;
                std::copy(data->begin(), data->end(), output.begin());
                return {.bytes_transferred = data->size(), .peer = candidate};
            };
            (void)receiver_channel->run_once_for_testing(input);
            REQUIRE(delivered);
            REQUIRE(!receiver->broken());
            REQUIRE(!receiver->peer_closed());
            REQUIRE(!receiver->has_buffered_receive_data());
            REQUIRE_EQ(
                receiver->statistics(false, true).total.received.packets, 0U);
            REQUIRE_EQ(
                receiver->response_health().last_response_microseconds, 0U);
            REQUIRE_EQ(
                receiver->receive_floor_sequence(), SequenceNumber {400});

            std::array<std::byte, 4> padding {};
            PacketView control;
            control.kind = PacketKind::control;
            control.control.destination_socket_id = 702;
            control.payload = padding;
            for (const auto type :
                {ControlType::keepalive, ControlType::shutdown}) {
                control.control.type = type;
                receiver->process_packet(control, candidate);
                REQUIRE(!receiver->broken());
                REQUIRE(!receiver->peer_closed());
                REQUIRE_EQ(
                    receiver->response_health().last_response_microseconds, 0U);
            }

            std::uint64_t last_original_activity = 0;
            if (original_peer_resumes) {
                now = 20'000;
                receiver->process_packet(decoded.packet, original);
                std::array<std::byte, 4> received {};
                REQUIRE_EQ(receiver->receive_message(received, false, 0).status,
                    MessageIoStatus::success);
                REQUIRE_EQ(received, payload);
                REQUIRE_EQ(
                    receiver->statistics(false, true).total.received.packets,
                    1U);
                last_original_activity = now;
            }
            REQUIRE_EQ(receiver->response_health().last_response_microseconds,
                last_original_activity);
            const auto deadline = last_original_activity + 5'110'000;
            now = deadline - 1;
            control.control.type = ControlType::keepalive;
            receiver->process_packet(control, candidate);
            REQUIRE_EQ(receiver->response_health().last_response_microseconds,
                last_original_activity);
            now = deadline;
            (void)receiver->poll();
            REQUIRE(!receiver->broken());
            now = deadline + 1;
            (void)receiver->poll();
            REQUIRE(receiver->broken());
            REQUIRE(replies.count != 0U);
            for (std::size_t index = 0; index < replies.count; ++index)
                REQUIRE_EQ(replies.peers[index], original);
            receiver_channel->unregister_connection(702);
        }
    }
}

} // namespace

TEST(compat_runtime_nat_rebinding_cannot_extend_peer_idle_deadline)
{
    exercise_established_peer_endpoint(false);
}

TEST(compat_runtime_nat_rebinding_keeps_original_peer_usable)
{
    exercise_established_peer_endpoint(true);
}

TEST(compat_runtime_rejects_malformed_controls_without_refreshing_liveness)
{
    const auto channel = std::make_shared<DatagramChannel>();
    const Ipv4Endpoint peer {
        .address = {198, 51, 100, 42},
        .port = 12'002,
    };
    std::uint64_t now = 0;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 902,
        .initial_sequence = SequenceNumber {3'200},
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5,
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array<std::byte, 4> malformed_padding {std::byte {1}};

    for (const ControlType type : {ControlType::acknowledgement_of_ack,
             ControlType::keepalive, ControlType::congestion_warning,
             ControlType::shutdown, ControlType::peer_error}) {
        for (const std::size_t payload_size : {0U, 1U, 2U, 3U, 4U}) {
            PacketView packet;
            packet.kind = PacketKind::control;
            packet.control.type = type;
            packet.control.type_specific =
                type == ControlType::acknowledgement_of_ack ? 1U : 0U;
            packet.payload = std::span {malformed_padding}.first(payload_size);
            now = 4'000;
            runtime.process_packet(packet, peer);
            REQUIRE_EQ(
                runtime.response_health().last_response_microseconds, 0U);
        }
    }

    std::array<std::byte, 8> drop_payload {};
    const SequenceNumber distant {
        3'200U + SequenceNumber::half_range / 2U + 1U};
    REQUIRE(encode_drop_request_payload(
        {.message_number = 0, .sequences = {distant, distant}}, drop_payload));
    PacketView drop;
    drop.kind = PacketKind::control;
    drop.control.type = ControlType::drop_request;
    drop.payload = drop_payload;
    now = 4'000;
    runtime.process_packet(drop, peer);
    REQUIRE(!runtime.broken());
    REQUIRE_EQ(runtime.response_health().last_response_microseconds, 0U);

    now = 5'110'001;
    (void)runtime.poll();
    REQUIRE(runtime.broken());
}

TEST(compat_runtime_encrypted_drop_controls_preserve_large_skips_and_validation)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        for (const auto initial : {SequenceNumber {4'000},
                 SequenceNumber {SequenceNumber::mask - 2'500U}}) {
            for (const unsigned skipped : {1U, 5'000U}) {
                const auto next = initial.advanced(skipped);
                const Ipv4Endpoint peer {{192, 0, 2, 61}, 14'401};
                const Ipv4Endpoint other_peer {{192, 0, 2, 61}, 14'402};
                const CryptoConfiguration configuration {
                    .passphrase = "encrypted drop validation fixture",
                    .mode = mode,
                    .enable_aes_gcm = mode == CryptoMode::aes_gcm,
                    .key_length = 16,
                    .refresh_rate_packets = 8'192,
                    .preannouncement_packets = 16,
                };
                auto sender_crypto =
                    std::make_shared<CryptoSession>(configuration);
                auto receiver_crypto =
                    std::make_shared<CryptoSession>(configuration);
                REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
                REQUIRE_EQ(receiver_crypto->accept_key_material(
                               sender_crypto->pending_key_material(), true),
                    Error::none);
                REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                               receiver_crypto->key_material_response(), true),
                    Error::none);
                confirm_directional_test_keys(*sender_crypto, *receiver_crypto);
                SocketOptions options;
                REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 8),
                    Error::none);
                REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets, 8),
                    Error::none);
                std::uint64_t now = 0;
                ConnectionRuntime receiver {{
                    .peer = peer,
                    .peer_socket_id = 610,
                    .initial_sequence = initial,
                    .options = options,
                    .crypto = receiver_crypto,
                    .now_function = injected_now,
                    .now_context = &now,
                }};
                std::array<std::byte, 8> drop_payload {};
                REQUIRE(encode_drop_request_payload(
                    {1U, {initial, next.advanced(SequenceNumber::mask)}},
                    drop_payload));
                PacketView drop;
                drop.kind = PacketKind::control;
                drop.control.type = ControlType::drop_request;
                drop.payload = drop_payload;
                now = 4'000;
                receiver.process_packet(drop, other_peer);
                receiver.process_packet(
                    {.kind = PacketKind::control,
                        .control = {.type = ControlType::drop_request},
                        .payload = std::span {drop_payload}.first(7U)},
                    peer);
                std::array<std::byte, 8> distant_payload {};
                const auto distant =
                    initial.advanced(SequenceNumber::half_range / 2U + 1U);
                REQUIRE(encode_drop_request_payload(
                    {1U, {distant, distant}}, distant_payload));
                receiver.process_packet(
                    {.kind = PacketKind::control,
                        .control = {.type = ControlType::drop_request},
                        .payload = distant_payload},
                    peer);
                REQUIRE_EQ(
                    receiver.receive_snapshot(initial, false).floor_sequence,
                    initial);
                REQUIRE_EQ(
                    receiver.response_health().last_response_microseconds, 0U);
                REQUIRE_EQ(receiver.statistics(false, true)
                               .total.receiver_dropped.packets,
                    0U);
                REQUIRE(!receiver.broken());

                // A valid request for sequences no DATA has reached yet is
                // accepted but held: the window moves only once the peer
                // demonstrably sent past the abandoned range.
                receiver.process_packet(drop, peer);
                REQUIRE_EQ(
                    receiver.receive_snapshot(initial, false).floor_sequence,
                    initial);
                REQUIRE_EQ(
                    receiver.response_health().last_response_microseconds, now);
                REQUIRE_EQ(receiver.statistics(false, true)
                               .total.receiver_dropped.packets,
                    0U);
                receiver.process_packet(drop, peer);
                REQUIRE_EQ(
                    receiver.receive_snapshot(initial, false).floor_sequence,
                    initial);
                REQUIRE(!receiver.broken());

                const auto channel = std::make_shared<DatagramChannel>();
                CapturedDatagrams output;
                channel->set_send_hook_for_testing(capture_datagram, &output);
                ConnectionRuntime sender {{
                    .channel = channel,
                    .peer = peer,
                    .peer_socket_id = 610,
                    .initial_sequence = next,
                    .options = options,
                    .crypto = sender_crypto,
                    .now_function = injected_now,
                    .now_context = &now,
                }};
                const std::array<std::byte, 8> payload {std::byte {1},
                    std::byte {2}, std::byte {3}, std::byte {4}, std::byte {5},
                    std::byte {6}, std::byte {7}, std::byte {8}};
                REQUIRE_EQ(
                    sender.queue_message(payload, 0, true, false, -1).status,
                    MessageIoStatus::success);
                (void)sender.poll();
                unsigned data_packets = 0;
                for (const auto& datagram : take_datagrams(output)) {
                    const auto decoded = decode_packet(datagram);
                    REQUIRE(decoded);
                    if (decoded.packet.kind == PacketKind::data) {
                        REQUIRE_EQ(decoded.packet.data.sequence, next);
                        receiver.process_packet(decoded.packet, peer);
                        ++data_packets;
                    }
                }
                REQUIRE_EQ(data_packets, 1U);
                // The first DATA past the range applied the held skip.
                REQUIRE_EQ(
                    receiver.receive_snapshot(next, false).floor_sequence,
                    next);
                REQUIRE_EQ(receiver.statistics(false, true)
                               .total.receiver_dropped.packets,
                    skipped);
                std::array<std::byte, 8> received {};
                const auto result =
                    receiver.receive_message(received, false, -1);
                REQUIRE_EQ(result.status, MessageIoStatus::success);
                REQUIRE_EQ(result.bytes, payload.size());
                REQUIRE_EQ(received, payload);
                REQUIRE(!receiver.broken());
            }
        }
    }
}

TEST(compat_runtime_ignores_a_replayed_retired_key_request)
{
    const CryptoConfiguration configuration {
        .passphrase = "runtime retired key replay",
        .key_length = 16,
        .refresh_rate_packets = 3,
        .preannouncement_packets = 1,
    };
    CryptoSession sender {configuration};
    auto receiver = std::make_shared<CryptoSession>(configuration);
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver->accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver->key_material_response(), false),
        Error::none);

    std::vector<std::byte> replayed_request;
    std::size_t rotations = 0;
    SequenceNumber sequence {100};
    const std::array<std::byte, 16> clear {std::byte {0x5a}};
    while (rotations < 7) {
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto request = sender.pending_key_material();
        if (!request.empty()) {
            if (replayed_request.empty()) {
                replayed_request.assign(request.begin(), request.end());
            }
            REQUIRE_EQ(
                receiver->accept_key_material(request, false), Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver->key_material_response(), false),
                Error::none);
            ++rotations;
        }
        std::array<std::byte, 16> encrypted {};
        std::array<std::byte, 16> opened {};
        EncryptionKey key = EncryptionKey::none;
        REQUIRE_EQ(
            sender.encrypt(sequence, clear, encrypted, key), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(
            receiver->decrypt(key, sequence, encrypted, opened), Error::none);
        receiver->note_accepted_receive_sequence(sequence);
        sequence = sequence.next();
    }
    REQUIRE(!replayed_request.empty());
    REQUIRE_EQ(receiver->receiver_state(), CryptoState::secured);

    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {198, 51, 100, 44},
        .port = 12'004,
    };
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 904,
        .initial_sequence = SequenceNumber {3'400},
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = receiver,
    }};
    PacketView replay;
    replay.kind = PacketKind::control;
    replay.control.type = ControlType::user_defined;
    replay.control.subtype = key_material_request_subtype;
    replay.payload = replayed_request;
    runtime.process_packet(replay, peer);

    REQUIRE(take_datagrams(output).empty());
    REQUIRE(!runtime.broken());
    REQUIRE_EQ(receiver->receiver_state(), CryptoState::secured);
}

TEST(compat_runtime_rejects_malformed_key_controls_without_state_or_liveness)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {198, 51, 100, 43},
        .port = 12'003,
    };
    std::uint64_t now = 0;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 903,
        .initial_sequence = SequenceNumber {3'300},
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5,
        .now_function = injected_now,
        .now_context = &now,
    }};
    const std::array<std::byte, 8> malformed_request {};
    const std::array<std::byte, 4> invalid_state {std::byte {0}, std::byte {0},
        std::byte {0}, static_cast<std::byte>(SRT_KM_S_E_SIZE)};
    const std::vector<std::byte> oversized_request(4'096, std::byte {0});

    for (const std::span<const std::byte> payload :
        {std::span<const std::byte> {}, std::span {malformed_request}.first(1U),
            std::span {malformed_request}.first(2U),
            std::span {malformed_request}.first(3U),
            std::span {malformed_request}.first(4U),
            std::span<const std::byte> {oversized_request}}) {
        PacketView request;
        request.kind = PacketKind::control;
        request.control.type = ControlType::user_defined;
        request.control.subtype = key_material_request_subtype;
        request.payload = payload;
        now = 4'000;
        runtime.process_packet(request, peer);
        REQUIRE_EQ(runtime.response_health().last_response_microseconds, 0U);
        REQUIRE(take_datagrams(output).empty());
        REQUIRE(!runtime.broken());
    }

    for (std::uint8_t state = SRT_KM_S_E_SIZE; state <= SRT_KM_S_E_SIZE + 1;
        ++state) {
        auto response_state = invalid_state;
        response_state.back() = static_cast<std::byte>(state);
        PacketView response;
        response.kind = PacketKind::control;
        response.control.type = ControlType::user_defined;
        response.control.subtype = key_material_response_subtype;
        response.payload = response_state;
        runtime.process_packet(response, peer);
        REQUIRE_EQ(runtime.response_health().last_response_microseconds, 0U);
        REQUIRE(!runtime.broken());
    }

    now = 5'110'001;
    (void)runtime.poll();
    REQUIRE(runtime.broken());
}

TEST(compat_runtime_replays_the_final_listener_handshake)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer{
        .address = {203, 0, 113, 50},
        .port = 13'000,
    };

    HandshakeAction response;
    response.kind = HandshakeActionKind::send;
    response.packet.version = handshake_version_5;
    response.packet.request = HandshakeRequest::conclusion;
    response.packet.initial_sequence = SequenceNumber {4'000};
    response.packet.socket_id = 700;
    response.packet.syn_cookie = 0x1234'5678U;
    response.packet.extension_field = 1;
    response.has_handshake_extension = true;
    response.extension_type =
        HandshakeExtensionType::handshake_response;

    ConnectionRuntime runtime{{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 600,
        .initial_sequence = SequenceNumber{4'000},
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_replay_response = response,
        .handshake_replay_enabled = true,
    }};

    HandshakeMessage duplicate;
    duplicate.packet.version = handshake_version_5;
    duplicate.packet.request = HandshakeRequest::conclusion;
    duplicate.packet.initial_sequence = SequenceNumber {4'000};
    duplicate.packet.socket_id = 600;
    duplicate.packet.syn_cookie = 0x1234'5678U;
    duplicate.has_handshake_extension = true;
    duplicate.extension_type =
        HandshakeExtensionType::handshake_request;
    REQUIRE(runtime.process_handshake(duplicate, peer));

    const auto responses = take_datagrams(output);
    REQUIRE_EQ(responses.size(), 1U);
    const auto decoded = decode_handshake_datagram(responses[0]);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.control.destination_socket_id, 600U);
    REQUIRE_EQ(decoded.message.packet.socket_id, 700U);
    REQUIRE_EQ(decoded.message.packet.request,
        HandshakeRequest::conclusion);
    REQUIRE_EQ(decoded.message.packet.syn_cookie, 0x1234'5678U);
    REQUIRE(decoded.message.has_handshake_extension);
    REQUIRE_EQ(decoded.message.extension_type,
        HandshakeExtensionType::handshake_response);

    auto mismatched_isn = duplicate;
    mismatched_isn.packet.initial_sequence = SequenceNumber {4'001};
    REQUIRE(!runtime.process_handshake(mismatched_isn, peer));
    REQUIRE(take_datagrams(output).empty());

    duplicate.packet.syn_cookie = 1;
    REQUIRE(!runtime.process_handshake(duplicate, peer));
    REQUIRE(take_datagrams(output).empty());
}

TEST(compat_runtime_replays_rendezvous_with_a_distinct_peer_isn)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer = Ipv4Endpoint::loopback(13'004);
    constexpr SequenceNumber local_isn {4'000};
    constexpr SequenceNumber peer_isn {5'000};
    HandshakeAction response {.kind = HandshakeActionKind::send,
        .packet = {.version = handshake_version_5,
            .extension_field = 1U,
            .initial_sequence = local_isn,
            .request = HandshakeRequest::conclusion,
            .socket_id = 700,
            .syn_cookie = 100U},
        .has_handshake_extension = true,
        .extension_type = HandshakeExtensionType::handshake_response};
    ConnectionRuntime runtime {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 600,
        .initial_sequence = local_isn,
        .peer_initial_sequence = peer_isn,
        .has_distinct_peer_initial_sequence = true,
        .peer_wire_initial_sequence = peer_isn,
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_replay_response = response,
        .handshake_replay_enabled = true,
        .handshake_replay_peer_cookie = 200U}};

    HandshakeMessage request {.packet = {.version = handshake_version_5,
                                  .extension_field = 1U,
                                  .initial_sequence = peer_isn,
                                  .request = HandshakeRequest::conclusion,
                                  .socket_id = 600,
                                  .syn_cookie = 200U},
        .has_handshake_extension = true,
        .extension_type = HandshakeExtensionType::handshake_request};
    REQUIRE(runtime.process_handshake(request, peer));
    const auto responses = take_datagrams(output);
    REQUIRE_EQ(responses.size(), 1U);
    const auto decoded = decode_handshake_datagram(responses[0]);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.message.packet.initial_sequence, local_isn);
    REQUIRE_EQ(decoded.message.extension_type,
        HandshakeExtensionType::handshake_response);
}

TEST(compat_runtime_intercepted_controls_preserve_tsbpd_wrap_epoch)
{
    enum class Control { conclusion, fec, key_request };
    for (const auto control :
        {Control::conclusion, Control::fec, Control::key_request}) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const auto peer = Ipv4Endpoint::loopback(13'005);
        const SequenceNumber first {4'000};
        const auto origin = ConnectionRuntime::Clock::now();
        std::uint64_t now = 1'000U;
        SocketOptions options;
        if (control == Control::fec) {
            REQUIRE_EQ(options.set_packet_filter("fec,cols:2,rows:1,arq:never"),
                Error::none);
        }
        const CryptoConfiguration crypto_options {
            .passphrase = "TSBPD wrap control fixture", .key_length = 16};
        std::shared_ptr<CryptoSession> crypto;
        CryptoSession sender {crypto_options};
        if (control == Control::key_request) {
            crypto = std::make_shared<CryptoSession>(crypto_options);
            REQUIRE_EQ(sender.start_initiator(), Error::none);
        }
        HandshakeAction response {.kind = HandshakeActionKind::send,
            .packet = {.version = handshake_version_5,
                .initial_sequence = first,
                .request = HandshakeRequest::conclusion,
                .socket_id = 700,
                .syn_cookie = 123U}};
        ConnectionRuntime runtime {{.channel = channel,
            .peer = peer,
            .peer_socket_id = 600,
            .initial_sequence = first,
            .options = options,
            .negotiated_options = {.receive_tsbpd = true,
                .receive_delay_milliseconds = 120},
            .origin = origin,
            .handshake_arrival_microseconds = now,
            .peer_handshake_timestamp = PacketTimestamp {1'000U},
            .handshake_replay_response = response,
            .handshake_replay_enabled = control == Control::conclusion,
            .crypto = crypto,
            .now_function = injected_now,
            .now_context = &now}};

        HandshakeMessage replay;
        replay.packet = response.packet;
        replay.packet.socket_id = 600;
        std::array<std::byte, fec_filter_header_size + 1U> parity {};
        REQUIRE_EQ(encode_fec_control_header({.group_index = -1}, parity),
            Error::none);
        constexpr std::uint64_t quarter_wrap = std::uint64_t {1} << 30U;
        for (int step = 0; step < 9; ++step) {
            now += quarter_wrap;
            switch (control) {
            case Control::conclusion:
                REQUIRE(runtime.process_handshake(replay, peer));
                REQUIRE_EQ(take_datagrams(output).size(), 1U);
                break;
            case Control::fec:
                runtime.process_packet(
                    {.kind = PacketKind::data,
                        .data = {.sequence = first.next(),
                            .message_number = 0,
                            .boundary = MessageBoundary::solo},
                        .payload = parity},
                    peer);
                break;
            case Control::key_request:
                runtime.process_packet(
                    {.kind = PacketKind::control,
                        .control = {.type = ControlType::user_defined,
                            .subtype = key_material_request_subtype},
                        .payload = sender.pending_key_material()},
                    peer);
                REQUIRE_EQ(take_datagrams(output).size(), 1U);
                break;
            }
        }
        if (control == Control::fec) {
            REQUIRE_EQ(
                runtime.statistics(false, true).total.receiver_filter_extra,
                9U);
        }
        const std::array payload {std::byte {'w'}};
        PacketView data {.kind = PacketKind::data,
            .data = {.sequence = first,
                .message_number = 1,
                .boundary = MessageBoundary::solo,
                .timestamp = PacketTimestamp {static_cast<std::uint32_t>(now)}},
            .payload = payload};
        std::array<std::byte, payload.size()> encrypted {};
        if (control == Control::key_request) {
            REQUIRE_EQ(sender.acknowledge_key_material(
                           crypto->key_material_response(), false),
                Error::none);
            REQUIRE_EQ(sender.encrypt(
                           first, payload, encrypted, data.data.encryption_key),
                Error::none);
            data.payload = encrypted;
        }
        runtime.process_packet(data, peer);
        const auto due = now + 120'000U;
        REQUIRE(runtime.next_readable_deadline());
        now = due - 1U;
        REQUIRE(!runtime.readable());
        now = due;
        std::array<std::byte, payload.size()> received {};
        REQUIRE_EQ(runtime.receive_message(received, false, -1).status,
            MessageIoStatus::success);
        REQUIRE_EQ(received, payload);
    }
}

TEST(compat_channel_reroutes_a_queued_duplicate_listener_conclusion)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {203, 0, 113, 52},
        .port = 13'001,
    };

    HandshakeAction response;
    response.kind = HandshakeActionKind::send;
    response.packet.version = handshake_version_5;
    response.packet.request = HandshakeRequest::conclusion;
    response.packet.initial_sequence = SequenceNumber {4'001};
    response.packet.socket_id = 701;
    response.packet.syn_cookie = 0x2345'6789U;
    response.packet.extension_field = 1;
    response.has_handshake_extension = true;
    response.extension_type = HandshakeExtensionType::handshake_response;

    const auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 601,
            .initial_sequence = SequenceNumber {4'001},
            .origin = ConnectionRuntime::Clock::now(),
            .handshake_replay_response = response,
            .handshake_replay_enabled = true,
        });
    REQUIRE(channel->register_connection(701, runtime));

    HandshakeEnvelope duplicate {
        .message =
            {
                .packet =
                    {
                        .version = handshake_version_5,
                        .extension_field = 1U,
                        .initial_sequence = SequenceNumber {4'001},
                        .request = HandshakeRequest::conclusion,
                        .socket_id = 601,
                        .syn_cookie = 0x2345'6789U,
                    },
                .has_handshake_extension = true,
                .extension_type = HandshakeExtensionType::handshake_request,
            },
        .peer = peer,
    };
    using ReplayResult = DatagramChannel::HandshakeReplayResult;
    REQUIRE_EQ(channel->replay_established_handshake(duplicate),
        ReplayResult::replayed);

    const auto responses = take_datagrams(output);
    REQUIRE_EQ(responses.size(), 1U);
    const auto decoded = decode_handshake_datagram(responses[0]);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.control.destination_socket_id, 601U);
    REQUIRE_EQ(decoded.message.packet.socket_id, 701U);
    REQUIRE_EQ(decoded.message.packet.request, HandshakeRequest::conclusion);
    REQUIRE_EQ(decoded.message.packet.syn_cookie, 0x2345'6789U);

    // While the terminal runtime still owns the route, declining a retry
    // must not be reported as a missing route.
    runtime->mark_broken(0);
    REQUIRE_EQ(channel->replay_established_handshake(duplicate),
        ReplayResult::declined);
    REQUIRE(take_datagrams(output).empty());

    const auto listener_inbox = std::make_shared<HandshakeInbox>(4);
    REQUIRE(channel->set_listener_inbox(listener_inbox));
    const auto request = HandshakeAction {.kind = HandshakeActionKind::send,
        .packet = duplicate.message.packet,
        .has_handshake_extension = duplicate.message.has_handshake_extension,
        .extension_type = duplicate.message.extension_type,
        .extension_parameters = duplicate.message.extension_parameters};
    std::array<std::byte, 1500> bytes {};
    const auto encoded =
        encode_handshake_datagram(request, PacketTimestamp {42}, 501, bytes);
    REQUIRE(encoded);
    const auto deliver = [&] {
        bool received = false;
        auto input =
            [&](std::span<std::byte> destination) noexcept -> UdpIoResult {
            if (std::exchange(received, true))
                return {.error = Error::would_block};
            std::copy_n(
                bytes.begin(), encoded.bytes_written, destination.begin());
            return {.bytes_transferred = encoded.bytes_written, .peer = peer};
        };
        (void)channel->run_once_for_testing(input);
    };

    deliver();
    HandshakeEnvelope queued;
    REQUIRE_EQ(listener_inbox->pop_for(queued, std::chrono::milliseconds {0}),
        InboxPopStatus::timeout);
    channel->unregister_connection(701);
    REQUIRE_EQ(channel->replay_established_handshake(duplicate),
        ReplayResult::no_route);
    deliver();
    REQUIRE_EQ(listener_inbox->pop_for(queued, std::chrono::milliseconds {0}),
        InboxPopStatus::received);
}

namespace {

struct BackpressureOutput {
    bool blocked = true;
    bool alternate = false;
    Error failure = Error::would_block;
    int system_error = 0;
    std::vector<std::vector<std::byte>> attempts;
    CapturedDatagrams accepted;
};

UdpIoResult backpressure_datagram(
    std::span<const std::byte> bytes, Ipv4Endpoint peer, void* context) noexcept
{
    auto& output = *static_cast<BackpressureOutput*>(context);
    try {
        output.attempts.emplace_back(bytes.begin(), bytes.end());
        const bool blocked = output.blocked;
        if (output.alternate) {
            output.blocked = !output.blocked;
        }
        if (blocked) {
            return {
                .error = output.failure, .system_error = output.system_error};
        }
        return capture_datagram(bytes, peer, &output.accepted);
    } catch (...) {
        return {.error = Error::io_error};
    }
}

struct BackpressureFixture {
    std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    BackpressureOutput output;
    std::uint64_t now = 1'000;
    Ipv4Endpoint peer {.address = {192, 0, 2, 91}, .port = 15'091};
    std::unique_ptr<ConnectionRuntime> runtime;

    explicit BackpressureFixture(bool too_late_drop = false,
        std::uint32_t peer_idle_timeout_milliseconds = 5'000,
        bool peer_periodic_nak = false, std::uint32_t capacity = 64,
        bool file_mode = false, std::uint32_t send_capacity = 64)
    {
        channel->set_send_hook_for_testing(backpressure_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::send_buffer_packets, send_capacity),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets,
                       static_cast<std::int64_t>(capacity)),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second,
                       100'000),
            Error::none);
        if (file_mode) {
            REQUIRE_EQ(
                options.set(SocketOption::transmission_type, 1), Error::none);
            REQUIRE_EQ(options.set(SocketOption::message_api, 1), Error::none);
        }
        runtime = std::make_unique<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = peer,
                .peer_socket_id = 910,
                .initial_sequence = SequenceNumber {700},
                .flow_window_packets = capacity,
                .options = options,
                .negotiated_options = {.too_late_packet_drop = too_late_drop,
                    .sender_too_late_packet_drop = too_late_drop,
                    .retransmit_flag = true,
                    .peer_periodic_nak = peer_periodic_nak},
                .origin = ConnectionRuntime::Clock::now(),
                .peer_idle_timeout_milliseconds =
                    peer_idle_timeout_milliseconds,
                .now_function = injected_now,
                .now_context = &now,
            });
    }

    void enqueue(int ttl = -1)
    {
        const std::array payload {std::byte {'x'}};
        REQUIRE_EQ(
            runtime->queue_message(payload, 0, true, false, -1, ttl).status,
            MessageIoStatus::success);
    }
};

#if defined(_WIN32)
constexpr int temporary_buffer_error = WSAENOBUFS;
constexpr int interrupted_send_error = WSAEINTR;
constexpr int temporary_route_error = WSAEHOSTUNREACH;
constexpr int permanent_send_error = WSAENOTSOCK;
constexpr int oversize_send_error = WSAEMSGSIZE;
constexpr int missing_source_address_error = WSAEADDRNOTAVAIL;
#else
constexpr int temporary_buffer_error = ENOBUFS;
constexpr int interrupted_send_error = EINTR;
constexpr int temporary_route_error = EHOSTUNREACH;
constexpr int permanent_send_error = EBADF;
constexpr int oversize_send_error = EMSGSIZE;
constexpr int missing_source_address_error = EADDRNOTAVAIL;
#endif

} // namespace

TEST(compat_runtime_idle_expiry_discards_data_and_never_retries_shutdown)
{
    for (const bool file_mode : {false, true}) {
        for (int outcome = 0; outcome < 3; ++outcome) {
            BackpressureFixture fixture {false, 5'000, false, 64, file_mode};
            fixture.enqueue();
            (void)fixture.runtime->poll();
            REQUIRE(!fixture.output.attempts.empty());
            REQUIRE(take_datagrams(fixture.output.accepted).empty());
            fixture.output.attempts.clear();
            fixture.output.blocked = outcome != 0;
            if (outcome == 2) {
                fixture.output.failure = Error::io_error;
                fixture.output.system_error = permanent_send_error;
            }
            fixture.now += 5'110'001;
            std::size_t budget = 3;
            (void)fixture.runtime->poll(budget);
            REQUIRE(fixture.runtime->broken());
            REQUIRE(!fixture.runtime->writable());
            REQUIRE_EQ(budget, 2U);
            REQUIRE_EQ(fixture.output.attempts.size(), 1U);
            const auto shutdown =
                decode_packet(fixture.output.attempts.front());
            REQUIRE(shutdown);
            REQUIRE_EQ(shutdown.packet.kind, PacketKind::control);
            REQUIRE_EQ(shutdown.packet.control.type, ControlType::shutdown);
            const auto accepted = take_datagrams(fixture.output.accepted);
            REQUIRE_EQ(accepted.size(), outcome == 0 ? 1U : 0U);
            fixture.output.blocked = false;
            fixture.now += 5'110'001;
            (void)fixture.runtime->poll();
            fixture.runtime->close();
            fixture.runtime->close();
            REQUIRE_EQ(fixture.output.attempts.size(), 1U);
            REQUIRE(take_datagrams(fixture.output.accepted).empty());
        }
    }
}

TEST(compat_runtime_idle_expiry_preserves_other_shared_channel_members)
{
    auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 21}, .port = 12'001};
    std::uint64_t now = 0;
    ConnectionRuntime expired {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 210,
        .initial_sequence = SequenceNumber {2'000},
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5'000,
        .now_function = injected_now,
        .now_context = &now}};
    ConnectionRuntime healthy {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 220,
        .initial_sequence = SequenceNumber {3'000},
        .origin = ConnectionRuntime::Clock::now(),
        .peer_idle_timeout_milliseconds = 5'000,
        .now_function = injected_now,
        .now_context = &now}};
    now = 4'000'000;
    const std::array<std::byte, 4> padding {};
    PacketView keepalive {.kind = PacketKind::control,
        .control = {.type = ControlType::keepalive},
        .payload = padding};
    healthy.process_packet(keepalive, peer);
    now = 5'110'001;
    std::size_t budget = 1;
    (void)expired.poll(budget);
    REQUIRE_EQ(budget, 0U);
    REQUIRE(expired.broken());
    const auto shutdown = take_datagrams(output);
    REQUIRE_EQ(shutdown.size(), 1U);
    REQUIRE_EQ(
        decode_packet(shutdown.front()).packet.control.destination_socket_id,
        210U);
    expired.process_packet(keepalive, peer);
    REQUIRE(expired.broken());
    expired.close();
    REQUIRE(take_datagrams(output).empty());
    REQUIRE(!healthy.broken());
    const std::array payload {std::byte {'y'}};
    REQUIRE_EQ(healthy.queue_message(payload, 0, false, false, -1).status,
        MessageIoStatus::success);
    (void)healthy.poll();
    const auto sent = take_datagrams(output);
    REQUIRE(std::any_of(sent.begin(), sent.end(), [](const auto& bytes) {
        const auto packet = decode_packet(bytes);
        return packet && packet.packet.kind == PacketKind::data
            && packet.packet.data.destination_socket_id == 220U;
    }));
}

TEST(compat_runtime_hard_failure_does_not_send_idle_shutdown)
{
    BackpressureFixture fixture;
    fixture.runtime->mark_broken(permanent_send_error);
    fixture.output.blocked = false;
    fixture.now += 5'000'001;
    (void)fixture.runtime->poll();
    fixture.runtime->close();
    REQUIRE(fixture.output.attempts.empty());
}

TEST(compat_runtime_key_material_retry_starts_after_udp_acceptance)
{
    BackpressureFixture fixture;
    auto crypto = std::make_shared<CryptoSession>(CryptoConfiguration {
        .passphrase = "pending KM retry fixture", .key_length = 16});
    REQUIRE_EQ(crypto->start_initiator(), Error::none);
    fixture.runtime = std::make_unique<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.channel = fixture.channel,
            .peer = fixture.peer,
            .peer_socket_id = 910,
            .initial_sequence = SequenceNumber {700},
            .origin = ConnectionRuntime::Clock::now(),
            .crypto = crypto,
            .now_function = injected_now,
            .now_context = &fixture.now});
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    REQUIRE(take_datagrams(fixture.output.accepted).empty());
    fixture.now = 80'000;
    fixture.output.blocked = false;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(take_datagrams(fixture.output.accepted).size(), 1U);
    fixture.now = 179'999;
    (void)fixture.runtime->poll();
    REQUIRE(take_datagrams(fixture.output.accepted).empty());
    fixture.now = 180'000;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(take_datagrams(fixture.output.accepted).size(), 1U);
    REQUIRE(!fixture.runtime->broken());
}

TEST(compat_runtime_send_error_classifier_matches_native_platform_codes)
{
#if defined(_WIN32)
    for (const int error :
        {WSAEWOULDBLOCK, WSAEINTR, WSAENOBUFS, WSAEHOSTUNREACH, WSAENETUNREACH,
            WSAENETDOWN, WSAECONNRESET, WSAENETRESET, WSAECONNREFUSED}) {
#else
    for (const int error : {EAGAIN, EINTR, ENOBUFS, EHOSTUNREACH, ENETUNREACH,
             ENETDOWN, ECONNREFUSED, EPERM, ENOMEM}) {
#endif
        REQUIRE(UdpSocket::is_transient_send_error(error));
    }
    REQUIRE(UdpSocket::is_transient_send_error(missing_source_address_error));
    // A datagram refused for its size is lost, not retried.
    REQUIRE(!UdpSocket::is_transient_send_error(oversize_send_error));
    REQUIRE(!UdpSocket::is_transient_send_error(permanent_send_error));
    REQUIRE(!UdpSocket::is_transient_send_error(0));
}

TEST(compat_runtime_datagram_refused_for_its_size_is_lost_not_fatal)
{
    BackpressureFixture fixture;
    fixture.output.failure = Error::io_error;
    fixture.output.system_error = oversize_send_error;
    for (int message = 0; message < 3; ++message) {
        fixture.enqueue();
    }
    for (int polls = 0; polls < 100 && fixture.output.attempts.size() < 3U;
        ++polls) {
        (void)fixture.runtime->poll();
        fixture.now += 1'000;
    }
    REQUIRE(!fixture.runtime->broken());
    // libsrt 1.5.7 counts each datagram as sent and does not retry it.
    REQUIRE_EQ(fixture.output.attempts.size(), 3U);
    REQUIRE(take_datagrams(fixture.output.accepted).empty());
    REQUIRE_EQ(
        fixture.runtime->statistics(false, true).total.sent_unique.packets, 3U);
    const auto pmtu = fixture.runtime->pmtu_statistics();
    REQUIRE_EQ(pmtu.abi_version, ROBOTWEAX_SRT_PMTU_STATS_VERSION);
    REQUIRE_EQ(pmtu.oversize_send_drops, 3U);
    REQUIRE_EQ(pmtu.last_refused_bytes,
        static_cast<std::uint32_t>(fixture.output.attempts.back().size()));
    REQUIRE_EQ(pmtu.last_system_error,
        static_cast<std::uint32_t>(oversize_send_error));
    (void)fixture.runtime->poll();
    REQUIRE(!fixture.runtime->broken());
    REQUIRE_EQ(fixture.output.attempts.size(), 3U);
    REQUIRE_EQ(fixture.runtime->pmtu_statistics().oversize_send_drops, 3U);
}

TEST(compat_runtime_pmtu_snapshot_keeps_concurrent_refusal_details_consistent)
{
    constexpr std::uint32_t rounds = 4'096;
    // Lite ACKs retire DATA without reopening the negotiated flow window.
    BackpressureFixture fixture {false, 5'000, false, rounds};
    fixture.output.failure = Error::io_error;
    fixture.output.system_error = oversize_send_error;
    constexpr std::array<std::byte, 17> payload {};
    std::barrier start {2};
    bool coherent = true;
    std::jthread reader([&](std::stop_token stop) {
        start.arrive_and_wait();
        do {
            const auto stats = fixture.runtime->pmtu_statistics();
            const auto count = stats.oversize_send_drops;
            const auto expected_bytes = count == 0
                ? 0U
                : packet_header_size + (count % 2 == 0 ? payload.size() : 1U);
            const auto expected_error = count == 0U
                ? 0U
                : static_cast<std::uint32_t>(oversize_send_error);
            coherent &= stats.last_refused_bytes == expected_bytes
                && stats.last_system_error == expected_error;
        } while (!stop.stop_requested());
    });
    start.arrive_and_wait();
    for (std::uint32_t index = 0; index < rounds; ++index) {
        const auto message =
            std::span {payload}.first(index % 2 == 0 ? 1U : payload.size());
        REQUIRE_EQ(
            fixture.runtime->queue_message(message, 0, true, false, -1).status,
            MessageIoStatus::success);
        fixture.now += 1'000;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.output.attempts.size(), index + 1U);
        std::array<std::byte, 4> acknowledgement {};
        const auto encoded = encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::lite,
                .next_sequence = SequenceNumber {700}.advanced(index + 1U)},
            acknowledgement);
        REQUIRE(encoded);
        fixture.runtime->process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload =
                    std::span {acknowledgement}.first(encoded.bytes_written)},
            fixture.peer);
    }
    reader.request_stop();
    reader.join();
    REQUIRE(coherent);
    const auto stats = fixture.runtime->pmtu_statistics();
    REQUIRE_EQ(stats.oversize_send_drops, rounds);
    REQUIRE_EQ(stats.last_refused_bytes, packet_header_size + payload.size());
}

#if defined(_WIN32) || defined(__linux__) || defined(__APPLE__)
namespace {

struct Ipv6DontFragmentFixture {
    SRTSOCKET socket = SRT_INVALID_SOCK;

    ~Ipv6DontFragmentFixture()
    {
        if (socket != SRT_INVALID_SOCK)
            (void)srt_close(socket);
        (void)srt_cleanup();
    }

    [[nodiscard]] std::shared_ptr<DatagramChannel> bind(std::int32_t ipv6_only)
    {
        REQUIRE_EQ(srt_startup(), 0);
        socket = srt_create_socket();
        REQUIRE(socket != SRT_INVALID_SOCK);
        const std::int32_t df = 1;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPV6ONLY, &ipv6_only,
                       static_cast<int>(sizeof(ipv6_only))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_DONTFRAG, &df,
                       static_cast<int>(sizeof(df))),
            0);
        sockaddr_in6 address {};
#if defined(__APPLE__)
        address.sin6_len = sizeof(address);
#endif
        address.sin6_family = AF_INET6;
        REQUIRE_EQ(srt_bind(socket, reinterpret_cast<const sockaddr*>(&address),
                       static_cast<int>(sizeof(address))),
            0);
        const auto record = SocketRegistry::instance().find(socket);
        REQUIRE(record);
        std::lock_guard lock(record->mutex);
        REQUIRE(record->channel);
        return record->channel;
    }

    [[nodiscard]] std::uint32_t dontfrag_active() const
    {
        ROBOTWEAX_SRT_PMTU_STATS_V1 stats {};
        int size = static_cast<int>(sizeof(stats));
        REQUIRE_EQ(
            srt_getsockflag(socket, SRTO_ROBOTWEAX_PMTU_STATS, &stats, &size),
            0);
        return stats.dontfrag_active;
    }
};

} // namespace
#endif

#if defined(_WIN32)
TEST(compat_runtime_dontfrag_enforces_native_windows_ipv6_policy)
{
    Ipv6DontFragmentFixture fixture;
    const auto channel = fixture.bind(1);
    DWORD enabled = 0;
    int size = sizeof(enabled);
    REQUIRE_EQ(
        ::getsockopt(static_cast<SOCKET>(channel->socket.native_handle()),
            IPPROTO_IPV6, IPV6_DONTFRAG, reinterpret_cast<char*>(&enabled),
            &size),
        0);
    REQUIRE_EQ(enabled, 1UL);
    REQUIRE_EQ(fixture.dontfrag_active(), 1U);
}

TEST(compat_runtime_dontfrag_enforces_both_windows_dual_stack_policies)
{
    Ipv6DontFragmentFixture fixture;
    const auto channel = fixture.bind(0);
    const auto native = static_cast<SOCKET>(channel->socket.native_handle());
    DWORD enabled = 0;
    int size = sizeof(enabled);
    REQUIRE_EQ(::getsockopt(native, IPPROTO_IPV6, IPV6_DONTFRAG,
                   reinterpret_cast<char*>(&enabled), &size),
        0);
    REQUIRE_EQ(enabled, 1UL);
    enabled = 0;
    size = sizeof(enabled);
    REQUIRE_EQ(::getsockopt(native, IPPROTO_IP, IP_DONTFRAGMENT,
                   reinterpret_cast<char*>(&enabled), &size),
        0);
    REQUIRE_EQ(enabled, 1UL);
    REQUIRE_EQ(fixture.dontfrag_active(), 1U);

    enabled = 0UL;
    REQUIRE_EQ(::setsockopt(native, IPPROTO_IP, IP_DONTFRAGMENT,
                   reinterpret_cast<const char*>(&enabled), sizeof(enabled)),
        0);
    REQUIRE_EQ(fixture.dontfrag_active(), 0U);
}
#elif defined(__linux__)
TEST(compat_runtime_dontfrag_enforces_both_linux_dual_stack_policies)
{
    Ipv6DontFragmentFixture fixture;
    const auto channel = fixture.bind(0);
    const auto native = static_cast<int>(channel->socket.native_handle());
    int value = 0;
    socklen_t size = sizeof(value);
    REQUIRE_EQ(
        ::getsockopt(native, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &value, &size),
        0);
    REQUIRE_EQ(value, IPV6_PMTUDISC_DO);
    size = sizeof(value);
    REQUIRE_EQ(
        ::getsockopt(native, IPPROTO_IP, IP_MTU_DISCOVER, &value, &size), 0);
    REQUIRE_EQ(value, IP_PMTUDISC_DO);
    REQUIRE_EQ(fixture.dontfrag_active(), 1U);

    // The readback must reflect both policies if IPv4 DF is cleared natively.
    value = IP_PMTUDISC_DONT;
    REQUIRE_EQ(::setsockopt(
                   native, IPPROTO_IP, IP_MTU_DISCOVER, &value, sizeof(value)),
        0);
    REQUIRE_EQ(fixture.dontfrag_active(), 0U);
}
#elif defined(__APPLE__)
TEST(compat_runtime_dontfrag_enforces_native_apple_ipv6_and_dual_stack_policy)
{
    for (const std::int32_t ipv6_only : {1, 0}) {
        Ipv6DontFragmentFixture fixture;
        const auto channel = fixture.bind(ipv6_only);
        const auto native = static_cast<int>(channel->socket.native_handle());
        int value = 0;
        socklen_t size = sizeof(value);
        REQUIRE_EQ(
            ::getsockopt(native, IPPROTO_IPV6, IPV6_DONTFRAG, &value, &size),
            0);
        REQUIRE(value != 0);
        bool mapped_df = true;
#if TARGET_OS_OSX
        if (__builtin_available(macOS 15.0, *)) {
            mapped_df = true;
        } else {
            mapped_df = false;
        }
#endif
        REQUIRE_EQ(
            fixture.dontfrag_active(), (ipv6_only != 0 || mapped_df) ? 1U : 0U);

        value = 0;
        REQUIRE_EQ(::setsockopt(native, IPPROTO_IPV6, IPV6_DONTFRAG, &value,
                       sizeof(value)),
            0);
        REQUIRE_EQ(fixture.dontfrag_active(), 0U);
    }
}

#if TARGET_OS_OSX
TEST(compat_runtime_dontfrag_controls_apple_mapped_sends)
{
    Ipv6DontFragmentFixture fixture;
    const auto channel = fixture.bind(0);
    UdpSocket receiver {IpAddressFamily::ipv4};
    REQUIRE_EQ(
        receiver.bind(IpEndpoint {.address = {127, 0, 0, 1}}), Error::none);
    const auto bound = receiver.local_endpoint();
    REQUIRE(bound);
    auto destination = IpEndpoint::ipv6_any(bound.endpoint.port);
    destination.address[10] = destination.address[11] = 0xff;
    destination.address[12] = 127;
    destination.address[15] = 1;

    ifreq loopback {};
    std::memcpy(loopback.ifr_name, "lo0", sizeof("lo0"));
    REQUIRE_EQ(::ioctl(static_cast<int>(receiver.native_handle()), SIOCGIFMTU,
                   &loopback),
        0);
    REQUIRE(loopback.ifr_mtu > 0);
    const std::vector<std::byte> payload(
        static_cast<std::size_t>(loopback.ifr_mtu));
    const auto sent = channel->socket.send_to(payload, destination);
    if (__builtin_available(macOS 15.0, *)) {
        REQUIRE_EQ(sent.error, Error::io_error);
        REQUIRE_EQ(sent.system_error, EMSGSIZE);
    } else {
        REQUIRE(sent);
    }
    REQUIRE_EQ(channel->socket.set_dont_fragment(false), Error::none);
    REQUIRE(channel->socket.send_to(payload, destination));
}
#endif
#endif

#if defined(__linux__) || defined(__APPLE__)
TEST(compat_runtime_dontfrag_is_unchanged_after_rejected_acquire)
{
    REQUIRE_EQ(srt_startup(), 0);
    UdpSocket raw {IpAddressFamily::ipv4};
    REQUIRE_EQ(raw.set_dont_fragment(true), Error::none);
    REQUIRE_EQ(raw.bind(IpEndpoint {.address = {127, 0, 0, 1}}), Error::none);
    const int duplicate = ::dup(static_cast<int>(raw.native_handle()));
    REQUIRE(duplicate >= 0);
    const auto owner = srt_create_socket();
    const auto rejected = srt_create_socket();
    REQUIRE_EQ(
        srt_bind_acquire(owner, static_cast<UDPSOCKET>(raw.release_native())),
        0);
    REQUIRE_EQ(srt_bind_acquire(rejected, duplicate), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBINDCONFLICT);
    REQUIRE_EQ(::close(duplicate), 0);
    REQUIRE_EQ(srt_getsockstate(rejected), SRTS_INIT);
    std::int32_t df = -1;
    int size = sizeof(df);
    REQUIRE_EQ(
        srt_getsockflag(rejected, SRTO_ROBOTWEAX_DONTFRAG, &df, &size), 0);
    REQUIRE_EQ(df, 0);
    REQUIRE_EQ(srt_close(rejected), 0);
    REQUIRE_EQ(srt_close(owner), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}
#endif

#if defined(__linux__) || defined(_WIN32)
TEST(compat_runtime_dontfrag_blocks_sharing_acquired_mixed_dual_stack_policy)
{
    REQUIRE_EQ(srt_startup(), 0);
    for (const bool native_ipv6_df : {false, true}) {
        UdpSocket raw {IpAddressFamily::ipv6};
        REQUIRE_EQ(raw.set_ipv6_only(false), Error::none);
        REQUIRE_EQ(raw.set_reuse_address(true), Error::none);
        REQUIRE_EQ(raw.set_dont_fragment(true), Error::none);
        const int level = native_ipv6_df ? IPPROTO_IP : IPPROTO_IPV6;
#if defined(_WIN32)
        const auto native = static_cast<SOCKET>(raw.native_handle());
        const int option = native_ipv6_df ? IP_DONTFRAGMENT : IPV6_DONTFRAG;
        const DWORD off = 0;
        REQUIRE_EQ(::setsockopt(native, level, option,
                       reinterpret_cast<const char*>(&off), sizeof(off)),
            0);
#else
        const auto native = static_cast<int>(raw.native_handle());
        const int option = native_ipv6_df ? IP_MTU_DISCOVER : IPV6_MTU_DISCOVER;
        const int off = native_ipv6_df ? IP_PMTUDISC_WANT : IPV6_PMTUDISC_WANT;
        REQUIRE_EQ(::setsockopt(native, level, option, &off, sizeof(off)), 0);
#endif
        REQUIRE_EQ(raw.bind(IpEndpoint::ipv6_any()), Error::none);
        const auto bound = raw.local_endpoint();
        REQUIRE(bound);
        const auto owner = srt_create_socket();
        REQUIRE_EQ(srt_bind_acquire(
                       owner, static_cast<UDPSOCKET>(raw.release_native())),
            0);
        const auto other = srt_create_socket();
        const std::int32_t dual = 0;
        REQUIRE_EQ(
            srt_setsockflag(other, SRTO_IPV6ONLY, &dual, sizeof(dual)), 0);
        sockaddr_in6 address {};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(bound.endpoint.port);
        REQUIRE_EQ(srt_bind(other, reinterpret_cast<const sockaddr*>(&address),
                       sizeof(address)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBINDCONFLICT);
        REQUIRE_EQ(srt_close(other), 0);
        REQUIRE_EQ(srt_close(owner), 0);
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}
#endif

TEST(
    compat_runtime_bind_acquire_preserves_native_dontfrag_and_independent_multicast_df)
{
    REQUIRE_EQ(srt_startup(), 0);
    UdpSocket raw {IpAddressFamily::ipv4};
    REQUIRE(raw.valid());
    REQUIRE_EQ(raw.set_reuse_address(true), Error::none);
    REQUIRE_EQ(raw.set_dont_fragment(true), Error::none);
    REQUIRE_EQ(raw.bind(IpEndpoint {.address = {127, 0, 0, 1}, .port = 0}),
        Error::none);
    const auto bound = raw.local_endpoint();
    REQUIRE(bound);

    const SRTSOCKET acquired = srt_create_socket();
    REQUIRE(acquired != SRT_INVALID_SOCK);
    const auto native_fd = static_cast<UDPSOCKET>(raw.release_native());
    REQUIRE_EQ(srt_bind_acquire(acquired, native_fd), 0);

    std::int32_t df = 0;
    int df_size = static_cast<int>(sizeof(df));
    REQUIRE_EQ(
        srt_getsockflag(acquired, SRTO_ROBOTWEAX_DONTFRAG, &df, &df_size), 0);
    REQUIRE_EQ(df, 1);

    sockaddr_in share_addr {};
#if defined(__APPLE__)
    share_addr.sin_len = sizeof(share_addr);
#endif
    share_addr.sin_family = AF_INET;
    share_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    share_addr.sin_port = htons(bound.endpoint.port);

    // Sharing with default DONTFRAG=0 must fail with SRT_EBINDCONFLICT.
    const SRTSOCKET mismatch = srt_create_socket();
    REQUIRE(mismatch != SRT_INVALID_SOCK);
    REQUIRE_EQ(
        srt_bind(mismatch, reinterpret_cast<const sockaddr*>(&share_addr),
            static_cast<int>(sizeof(share_addr))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBINDCONFLICT);
    REQUIRE_EQ(srt_close(mismatch), 0);

    // Independent multicast transmitter socket must also apply DONTFRAG=1.
    const SRTSOCKET mcast_listener = srt_create_socket();
    REQUIRE(mcast_listener != SRT_INVALID_SOCK);
    const std::int32_t one = 1;
    REQUIRE_EQ(srt_setsockflag(mcast_listener, SRTO_ROBOTWEAX_DONTFRAG, &one,
                   static_cast<int>(sizeof(one))),
        0);
    REQUIRE_EQ(srt_setsockflag(mcast_listener, SRTO_ROBOTWEAX_MCAST_INDEPENDENT,
                   &one, static_cast<int>(sizeof(one))),
        0);
    sockaddr_in group_addr {};
#if defined(__APPLE__)
    group_addr.sin_len = sizeof(group_addr);
#endif
    group_addr.sin_family = AF_INET;
    group_addr.sin_addr.s_addr = htonl(0xefff850bU); // 239.255.133.11
    group_addr.sin_port = htons(6010);
    REQUIRE_EQ(srt_setsockflag(mcast_listener, SRTO_ROBOTWEAX_MCAST_GROUP,
                   &group_addr, static_cast<int>(sizeof(group_addr))),
        0);
    sockaddr_in source_addr {};
#if defined(__APPLE__)
    source_addr.sin_len = sizeof(source_addr);
#endif
    source_addr.sin_family = AF_INET;
    source_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    source_addr.sin_port = 0;
    REQUIRE_EQ(srt_setsockflag(mcast_listener, SRTO_ROBOTWEAX_MCAST_SOURCE,
                   &source_addr, static_cast<int>(sizeof(source_addr))),
        0);
    REQUIRE_EQ(srt_bind(mcast_listener,
                   reinterpret_cast<const sockaddr*>(&source_addr),
                   static_cast<int>(sizeof(source_addr))),
        0);
    REQUIRE_EQ(srt_listen(mcast_listener, 2), 0);

    const auto record = SocketRegistry::instance().find(mcast_listener);
    REQUIRE(record);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE(record->multicast_transmit_channel);
        const auto tx_df =
            record->multicast_transmit_channel->socket.dont_fragment();
        REQUIRE(tx_df);
        REQUIRE_EQ(tx_df.value, 1);
    }

    ROBOTWEAX_SRT_PMTU_STATS_V1 stats {};
    int stats_size = static_cast<int>(sizeof(stats));
    REQUIRE_EQ(srt_getsockflag(mcast_listener, SRTO_ROBOTWEAX_PMTU_STATS,
                   &stats, &stats_size),
        0);
    REQUIRE_EQ(stats.dontfrag_active, 1U);

    REQUIRE_EQ(srt_close(mcast_listener), 0);
    REQUIRE_EQ(srt_close(acquired), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_runtime_dontfrag_and_pmtu_stats_options)
{
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET sock = srt_create_socket();
    REQUIRE(sock != SRT_INVALID_SOCK);

    std::int32_t df = -1;
    int df_size = static_cast<int>(sizeof(df));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_DONTFRAG, &df, &df_size), 0);
    REQUIRE_EQ(df, 0);

    // Reject out-of-range values.
    std::int32_t bad = 2;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_DONTFRAG, &bad,
                   static_cast<int>(sizeof(bad))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    bad = -1;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_DONTFRAG, &bad,
                   static_cast<int>(sizeof(bad))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    // Enable pre-bind and read back.
    df = 1;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_DONTFRAG, &df,
                   static_cast<int>(sizeof(df))),
        0);
    df = 0;
    df_size = static_cast<int>(sizeof(df));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_DONTFRAG, &df, &df_size), 0);
    REQUIRE_EQ(df, 1);

    // Read-only PMTU stats snapshot before bind.
    ROBOTWEAX_SRT_PMTU_STATS_V1 stats {};
    int stats_size = static_cast<int>(sizeof(stats));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_PMTU_STATS, &stats, &stats_size),
        0);
    REQUIRE_EQ(stats_size, static_cast<int>(sizeof(stats)));
    REQUIRE_EQ(stats.abi_version, ROBOTWEAX_SRT_PMTU_STATS_VERSION);
    REQUIRE_EQ(stats.dontfrag_active, 0U);
    REQUIRE_EQ(stats.oversize_send_drops, 0U);
    REQUIRE_EQ(stats.last_refused_bytes, 0U);
    REQUIRE_EQ(stats.last_system_error, 0U);

    // Setting PMTU stats must fail as unsupported (read-only).
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_PMTU_STATS, &stats,
                   static_cast<int>(sizeof(stats))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    // Bind IPv4 loopback: on Linux/macOS/Windows with DF support, active == 1;
    // setting DONTFRAG post-bind must fail.
    sockaddr_in addr {};
#if defined(__APPLE__)
    addr.sin_len = sizeof(addr);
#endif
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    const int bind_rc =
        srt_bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
#if defined(__linux__) || defined(IP_DONTFRAG) || defined(_WIN32)
    REQUIRE_EQ(bind_rc, 0);
    df = 0;
    df_size = static_cast<int>(sizeof(df));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_DONTFRAG, &df, &df_size), 0);
    REQUIRE_EQ(df, 1);
    stats = {};
    stats_size = static_cast<int>(sizeof(stats));
    REQUIRE_EQ(
        srt_getsockflag(sock, SRTO_ROBOTWEAX_PMTU_STATS, &stats, &stats_size),
        0);
    REQUIRE_EQ(stats.dontfrag_active, 1U);
    std::int32_t zero = 0;
    REQUIRE_EQ(srt_setsockflag(sock, SRTO_ROBOTWEAX_DONTFRAG, &zero,
                   static_cast<int>(sizeof(zero))),
        SRT_ERROR);
#else
    (void)bind_rc;
#endif

    // Rejected on group handles.
    const SRTSOCKET grp = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(grp != SRT_INVALID_SOCK);
    df = 1;
    REQUIRE_EQ(srt_setsockflag(grp, SRTO_ROBOTWEAX_DONTFRAG, &df,
                   static_cast<int>(sizeof(df))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    stats_size = static_cast<int>(sizeof(stats));
    REQUIRE_EQ(
        srt_getsockflag(grp, SRTO_ROBOTWEAX_PMTU_STATS, &stats, &stats_size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    REQUIRE_EQ(srt_close(grp), 0);
    REQUIRE_EQ(srt_close(sock), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_runtime_transient_send_errors_retry_original_data_once)
{
    for (const int first_error : {temporary_buffer_error,
             interrupted_send_error, temporary_route_error}) {
        BackpressureFixture fixture;
        fixture.output.failure = Error::io_error;
        fixture.output.system_error = first_error;
        fixture.enqueue();
        const auto first = fixture.runtime->poll();
        REQUIRE(!fixture.runtime->broken());
        REQUIRE(first.next_work_delay.has_value());
        REQUIRE_EQ(fixture.output.attempts.size(), 1U);
        REQUIRE_EQ(
            fixture.runtime->statistics(false, true).total.sent.packets, 0U);
        fixture.now += 1'000;
        fixture.output.system_error = first_error == interrupted_send_error
            ? temporary_buffer_error
            : interrupted_send_error;
        (void)fixture.runtime->poll();
        REQUIRE(!fixture.runtime->broken());
        REQUIRE_EQ(fixture.output.attempts.size(), 2U);
        REQUIRE_EQ(
            fixture.runtime->statistics(false, true).total.sent.packets, 0U);
        fixture.now += 1'000;
        fixture.output.blocked = false;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.output.attempts.size(), 3U);
        REQUIRE_EQ(fixture.output.attempts[0], fixture.output.attempts[1]);
        REQUIRE_EQ(fixture.output.attempts[0], fixture.output.attempts[2]);
        REQUIRE_EQ(
            fixture.runtime->statistics(false, true).total.sent_unique.packets,
            1U);
        REQUIRE(!fixture.runtime->broken());
    }
}

TEST(compat_runtime_transient_route_error_preserves_retransmission)
{
    BackpressureFixture fixture;
    fixture.output.blocked = false;
    fixture.enqueue();
    (void)fixture.runtime->poll();
    std::array<std::byte, 8> loss_bytes {};
    const std::array losses {
        SequenceRange {SequenceNumber {700}, SequenceNumber {700}}};
    const auto encoded_loss = encode_loss_ranges(losses, loss_bytes);
    REQUIRE(encoded_loss);
    fixture.runtime->process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::negative_acknowledgement},
            .payload =
                std::span {loss_bytes}.first(encoded_loss.bytes_written)},
        fixture.peer);
    fixture.output.blocked = true;
    fixture.output.failure = Error::io_error;
    fixture.output.system_error = temporary_route_error;
    fixture.now += 1'000;
    (void)fixture.runtime->poll();
    REQUIRE(!fixture.runtime->broken());
    REQUIRE_EQ(fixture.output.attempts.size(), 2U);
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.sent_retransmitted.packets,
        0U);
    fixture.now += 1'000;
    fixture.output.blocked = false;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 3U);
    REQUIRE_EQ(fixture.output.attempts[1], fixture.output.attempts[2]);
    const auto retransmission = decode_packet(fixture.output.attempts[2]);
    REQUIRE(retransmission);
    REQUIRE(retransmission.packet.data.retransmitted);
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.sent_retransmitted.packets,
        1U);
    REQUIRE(!fixture.runtime->broken());
}

TEST(compat_runtime_transient_send_errors_preserve_control_fifo)
{
    BackpressureFixture fixture;
    fixture.output.failure = Error::io_error;
    fixture.output.system_error = temporary_buffer_error;
    REQUIRE(fixture.runtime->report_peer_error(41));
    REQUIRE(fixture.runtime->report_peer_error(42));
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    fixture.now += 1'000;
    fixture.output.system_error = temporary_route_error;
    (void)fixture.runtime->poll();
    REQUIRE(!fixture.runtime->broken());
    REQUIRE_EQ(fixture.output.attempts.size(), 2U);
    fixture.now += 1'000;
    fixture.output.blocked = false;
    (void)fixture.runtime->poll();
    const auto sent = take_datagrams(fixture.output.accepted);
    REQUIRE_EQ(sent.size(), 2U);
    REQUIRE_EQ(fixture.output.attempts[0], fixture.output.attempts[1]);
    REQUIRE_EQ(fixture.output.attempts[0], fixture.output.attempts[2]);
    REQUIRE_EQ(decode_packet(sent[0]).packet.control.type_specific, 41U);
    REQUIRE_EQ(decode_packet(sent[1]).packet.control.type_specific, 42U);
    REQUIRE(!fixture.runtime->broken());
}

TEST(compat_runtime_transient_send_retry_survives_steady_inbound_control)
{
    for (const bool recover : {false, true}) {
        BackpressureFixture fixture {false, 30'000};
        fixture.output.failure = Error::io_error;
        fixture.output.system_error = temporary_route_error;
        fixture.enqueue();
        (void)fixture.runtime->poll();
        const auto original_data = fixture.output.attempts.front();
        std::array<std::byte, 64> ack_bytes {};
        const auto encoded = encode_acknowledgement_payload(
            {
                .next_sequence = SequenceNumber {700},
                .round_trip_time_microseconds = 10'000,
                .round_trip_time_variance_microseconds = 1'000,
                .available_receive_buffer_packets = 64,
            },
            ack_bytes);
        REQUIRE(encoded);
        for (std::uint32_t number = 1; number <= 400U; ++number) {
            fixture.now += 10'000;
            fixture.runtime->process_packet(
                {
                    .kind = PacketKind::control,
                    .control = {.type = ControlType::acknowledgement,
                        .type_specific = number},
                    .payload =
                        std::span {ack_bytes}.first(encoded.bytes_written),
                },
                fixture.peer);
            (void)fixture.runtime->poll();
            REQUIRE(!fixture.runtime->broken());
        }
        if (recover) {
            fixture.output.blocked = false;
            fixture.now += 1'000;
            (void)fixture.runtime->poll();
            REQUIRE(!fixture.runtime->broken());
            const auto sent = take_datagrams(fixture.output.accepted);
            REQUIRE(sent.size() <= 4U);
            REQUIRE_EQ(sent.front(), original_data);
            const auto ackack =
                std::find_if(sent.begin(), sent.end(), [](const auto& bytes) {
                    return decode_packet(bytes).packet.control.type
                        == ControlType::acknowledgement_of_ack;
                });
            REQUIRE(ackack != sent.end());
            REQUIRE_EQ(
                decode_packet(*ackack).packet.control.type_specific, 400U);
        } else {
            fixture.now += 1'000'000;
            (void)fixture.runtime->poll();
            REQUIRE(fixture.runtime->broken());
            const std::array payload {std::byte {'x'}};
            const auto result =
                fixture.runtime->queue_message(payload, 0, true, false, -1, -1);
            REQUIRE_EQ(result.system_error, temporary_route_error);
        }
    }
}

TEST(compat_runtime_persistent_transient_send_error_expires_retry_window)
{
    BackpressureFixture fixture {false, 30'000};
    fixture.output.failure = Error::io_error;
    fixture.output.system_error = temporary_buffer_error;
    fixture.enqueue();
    (void)fixture.runtime->poll();
    REQUIRE(!fixture.runtime->broken());
    fixture.now += 4'999'999;
    (void)fixture.runtime->poll();
    REQUIRE(!fixture.runtime->broken());
    fixture.now += 1'001;
    fixture.output.failure = Error::would_block;
    fixture.output.system_error = 0;
    (void)fixture.runtime->poll();
    REQUIRE(fixture.runtime->broken());
    REQUIRE_EQ(fixture.runtime->statistics(false, true).total.sent.packets, 0U);
    const std::array payload {std::byte {'x'}};
    const auto after_failure =
        fixture.runtime->queue_message(payload, 0, true, false, -1, -1);
    REQUIRE_EQ(after_failure.status, MessageIoStatus::broken);
    REQUIRE_EQ(after_failure.system_error, temporary_buffer_error);
}

#ifdef ROBOTWEAX_SRT_PROTOCOL_LOCK_TEST_HOOK
namespace robotweax::srt::compat {
struct ProtocolLockTestAccess {
    static void watch_contention(
        ConnectionRuntime& runtime, std::counting_semaphore<>& waiting)
    {
        runtime.mutex_.contention_context = &waiting;
        runtime.mutex_.contention_hook = [](void* context) noexcept {
            static_cast<std::counting_semaphore<>*>(context)->release();
        };
    }
};
} // namespace robotweax::srt::compat

TEST(compat_runtime_plain_data_admits_writer_but_orders_ack_and_close)
{
    using namespace std::chrono_literals;
    for (const bool close_during_send : {false, true}) {
        std::counting_semaphore<> protocol_waiting {0};
        BackpressureFixture fixture;
        auto& runtime = *fixture.runtime;
        struct PausedSend {
            std::binary_semaphore entered {0};
            std::binary_semaphore resume {0};
            bool original_intact = false;
        } paused;
        fixture.channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint,
                void* context) noexcept {
                auto& pause = *static_cast<PausedSend*>(context);
                const auto packet = decode_packet(bytes);
                if (packet && packet.packet.kind == PacketKind::data) {
                    pause.entered.release();
                    if (!pause.resume.try_acquire_for(5s))
                        return UdpIoResult {.error = Error::io_error};
                    const auto after = decode_packet(bytes);
                    pause.original_intact = after
                        && after.packet.data.sequence == SequenceNumber {700}
                        && after.packet.payload.size() == 1
                        && after.packet.payload.front() == std::byte {'x'};
                }
                return UdpIoResult {.bytes_transferred = bytes.size()};
            },
            &paused);
        fixture.enqueue();
        auto poll = std::async(std::launch::async, [&] {
            std::size_t budget = 1;
            return runtime.poll(budget, fixture.channel.get());
        });
        REQUIRE(paused.entered.try_acquire_for(2s));

        // The poll has already acquired the lock and is paused in UDP.
        ProtocolLockTestAccess::watch_contention(runtime, protocol_waiting);
        auto event = std::async(std::launch::async, [&] {
            if (close_during_send) {
                runtime.close();
                return;
            }
            std::array<std::byte, 32> bytes {};
            const auto ack = encode_acknowledgement_payload(
                {.kind = AcknowledgementKind::lite,
                    .next_sequence = SequenceNumber {701}},
                bytes);
            REQUIRE(ack);
            runtime.process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::acknowledgement},
                    .payload = std::span {bytes}.first(ack.bytes_written)},
                fixture.peer);
        });
        const bool event_waiting = protocol_waiting.try_acquire_for(2s);
        auto writer = std::async(std::launch::async, [&] {
            const std::array payload {std::byte {'y'}};
            const auto result =
                runtime.queue_message(payload, 0, true, false, 0);
            return result.status == MessageIoStatus::success
                && runtime.sender_buffer_status().packets == 2;
        });
        const auto writer_status = writer.wait_for(2s);
        const auto event_status = event.wait_for(0s);
        paused.resume.release();
        (void)poll.get();
        event.get();
        REQUIRE(event_waiting);
        REQUIRE_EQ(writer_status, std::future_status::ready);
        REQUIRE(writer.get());
        REQUIRE_EQ(event_status, std::future_status::timeout);
        REQUIRE(paused.original_intact);
        if (!close_during_send)
            REQUIRE_EQ(runtime.sender_buffer_status().packets, 1U);
    }
}
#endif

TEST(compat_runtime_backpressure_retries_identical_data_without_busy_polling)
{
    BackpressureFixture fixture;
    auto& runtime = *fixture.runtime;
    fixture.enqueue();
    fixture.enqueue();
    std::size_t budget = 1;
    const auto first_poll = runtime.poll(budget, fixture.channel.get());
    REQUIRE(!first_poll.immediate_work);
    REQUIRE(first_poll.next_work_delay.has_value());
    REQUIRE(!runtime.broken());
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    REQUIRE_EQ(runtime.statistics(false, true).total.sent.packets, 0U);
    for (fixture.now = 1'001; fixture.now < 2'000; ++fixture.now) {
        (void)runtime.poll();
    }
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    (void)runtime.poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 2U);
    fixture.output.blocked = false;
    fixture.now = 3'000;
    (void)runtime.poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 3U);
    REQUIRE_EQ(fixture.output.attempts[0], fixture.output.attempts[1]);
    REQUIRE_EQ(fixture.output.attempts[0], fixture.output.attempts[2]);
    REQUIRE_EQ(runtime.statistics(false, true).total.sent.packets, 1U);
    // Pacing starts at successful UDP submission, so a deferred packet cannot
    // create a catch-up burst of newly selected data in the same poll.
    (void)runtime.poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 3U);
    fixture.now = 4'000;
    (void)runtime.poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 4U);
    REQUIRE_EQ(runtime.statistics(false, true).total.sent_unique.packets, 2U);
    REQUIRE_EQ(
        decode_packet(fixture.output.attempts.back()).packet.data.sequence,
        SequenceNumber {701});
}

TEST(compat_runtime_backpressure_does_not_revive_expired_or_too_late_data)
{
    for (const bool too_late_drop : {false, true}) {
        BackpressureFixture fixture {too_late_drop};
        fixture.enqueue(too_late_drop ? -1 : 2);
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.output.attempts.size(), 1U);
        fixture.output.blocked = false;
        fixture.now = too_late_drop ? 1'021'001 : 3'001;
        (void)fixture.runtime->poll();
        REQUIRE(!fixture.runtime->broken());
        const auto sent = take_datagrams(fixture.output.accepted);
        REQUIRE(!sent.empty());
        bool saw_drop = false;
        for (const auto& datagram : sent) {
            const auto packet = decode_packet(datagram);
            REQUIRE(packet);
            REQUIRE_EQ(packet.packet.kind, PacketKind::control);
            saw_drop |= packet.packet.control.type == ControlType::drop_request;
        }
        REQUIRE(saw_drop);
        const auto stats = fixture.runtime->statistics(false, true);
        REQUIRE_EQ(stats.total.sent.packets, 0U);
        REQUIRE_EQ(too_late_drop
                ? stats.total.sender_tlpktdrop_dropped.packets
                : stats.total.sender_message_ttl_dropped.packets,
            1U);
        fixture.enqueue();
        fixture.now += 1'000;
        (void)fixture.runtime->poll();
        const auto fresh = take_datagrams(fixture.output.accepted);
        REQUIRE(std::any_of(fresh.begin(), fresh.end(), [](const auto& bytes) {
            const auto packet = decode_packet(bytes);
            return packet && packet.packet.kind == PacketKind::data
                && packet.packet.data.sequence == SequenceNumber {701};
        }));
    }
}

TEST(compat_runtime_backpressure_controls_preserve_fifo_and_drain)
{
    BackpressureFixture fixture;
    REQUIRE(fixture.runtime->report_peer_error(41));
    REQUIRE(fixture.runtime->report_peer_error(42));
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    REQUIRE(
        !fixture.runtime->wait_for_send_drain(std::chrono::milliseconds {0}));
    fixture.now += 1'000;
    fixture.output.blocked = false;
    (void)fixture.runtime->poll();
    const auto sent = take_datagrams(fixture.output.accepted);
    REQUIRE_EQ(sent.size(), 2U);
    REQUIRE_EQ(decode_packet(sent[0]).packet.control.type_specific, 41U);
    REQUIRE_EQ(decode_packet(sent[1]).packet.control.type_specific, 42U);
    REQUIRE(
        fixture.runtime->wait_for_send_drain(std::chrono::milliseconds {0}));
    REQUIRE(!fixture.runtime->broken());
}

namespace {
struct LiveLingerFixture {
    explicit LiveLingerFixture(
        std::uint16_t peer_delay_ms, std::uint64_t initial_time = 100'000U)
        : now(initial_time)
        , runtime({.channel = channel,
              .peer = peer,
              .peer_socket_id = 911U,
              .initial_sequence = SequenceNumber {700},
              .flow_window_packets = 256,
              .negotiated_options = {.send_tsbpd = peer_delay_ms != 0U,
                  .peer_receive_delay_milliseconds = peer_delay_ms},
              .origin = origin,
              .handshake_arrival_microseconds = now,
              .now_function = injected_now,
              .now_context = &now})
    {
        channel->set_send_hook_for_testing(capture_datagram, &output);
    }

    void send(std::int64_t source_time = 0)
    {
        const std::array payload {
            std::byte {'t'}, std::byte {'a'}, std::byte {'i'}, std::byte {'l'}};
        REQUIRE_EQ(
            runtime.queue_message(payload, source_time, true, false, -1).status,
            MessageIoStatus::success);
        (void)runtime.poll();
        const auto sent = take_datagrams(output);
        REQUIRE(std::any_of(sent.begin(), sent.end(), [](const auto& datagram) {
            const auto decoded = decode_packet(datagram);
            return decoded && decoded.packet.kind == PacketKind::data;
        }));
    }

    void acknowledge(SequenceNumber next)
    {
        std::array<std::byte, 4> payload {};
        REQUIRE(encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::lite, .next_sequence = next},
            payload));
        runtime.process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload = payload},
            peer);
    }

    const std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    const Ipv4Endpoint peer {{192, 0, 2, 91}, 14'901};
    const ConnectionRuntime::Clock::time_point origin =
        ConnectionRuntime::Clock::now();
    std::uint64_t now;
    ConnectionRuntime runtime;
};
} // namespace

TEST(compat_runtime_live_linger_waits_for_peer_tsbpd_window_after_final_ack)
{
    using namespace std::chrono_literals;
    LiveLingerFixture live {150U};
    REQUIRE(live.runtime.linger_drain_ready(ConnectionRuntime::Clock::now()));
    live.send();
    REQUIRE(!live.runtime.wait_for_send_drain(0ms));
    live.acknowledge(SequenceNumber {701});
    const auto after_ack = ConnectionRuntime::Clock::now();
    REQUIRE(live.runtime.wait_for_send_drain(0ms));
    REQUIRE(!live.runtime.linger_drain_ready(after_ack + 100ms));
    REQUIRE(live.runtime.linger_drain_ready(after_ack + 200ms));

    const std::array<std::byte, 4> shutdown_payload {};
    live.runtime.process_packet({.kind = PacketKind::control,
                                    .control = {.type = ControlType::shutdown},
                                    .payload = shutdown_payload},
        live.peer);
    REQUIRE(live.runtime.linger_drain_ready(after_ack));

    LiveLingerFixture plain {0U};
    plain.send();
    plain.acknowledge(SequenceNumber {701});
    REQUIRE(plain.runtime.wait_for_send_drain(0ms));
    REQUIRE(plain.runtime.linger_drain_ready(ConnectionRuntime::Clock::now()));
}

TEST(compat_runtime_live_linger_preserves_future_playout_across_timestamp_wrap)
{
    using namespace std::chrono_literals;
    LiveLingerFixture fixture {150U, 0xffff'0000ULL};
    const auto origin_microseconds =
        std::chrono::duration_cast<std::chrono::microseconds>(
            fixture.origin.time_since_epoch())
            .count();
    fixture.send(origin_microseconds
        + static_cast<std::int64_t>(fixture.now + 450'000U));
    // The later wire submission carries an earlier source timestamp.
    fixture.now += 10'000U;
    fixture.send();
    fixture.acknowledge(SequenceNumber {702});
    const auto after_ack = ConnectionRuntime::Clock::now();
    REQUIRE(fixture.runtime.wait_for_send_drain(0ms));
    REQUIRE(!fixture.runtime.wait_for_linger_drain(0ms));
    REQUIRE(!fixture.runtime.linger_drain_ready(after_ack + 350ms));
    REQUIRE(fixture.runtime.linger_drain_ready(after_ack + 750ms));
}

TEST(compat_runtime_live_linger_rechecks_send_buffer_after_concurrent_send)
{
    using namespace std::chrono_literals;
    LiveLingerFixture fixture {250U};
    fixture.send();
    fixture.acknowledge(SequenceNumber {701});
    REQUIRE(fixture.runtime.wait_for_send_drain(0ms));

    std::promise<void> starting_wait;
    auto linger = std::async(std::launch::async, [&] {
        starting_wait.set_value();
        return fixture.runtime.wait_for_linger_drain(2s);
    });
    starting_wait.get_future().wait();
    REQUIRE_EQ(linger.wait_for(40ms), std::future_status::timeout);
    fixture.now += 40'000U;
    fixture.send();
    // Let the first packet's playout window expire while the second packet
    // is still unacknowledged. The close must remain pending.
    const auto while_unacknowledged = linger.wait_for(500ms);
    fixture.acknowledge(SequenceNumber {702});
    REQUIRE(linger.get());
    REQUIRE_EQ(while_unacknowledged, std::future_status::timeout);
    REQUIRE(fixture.runtime.wait_for_send_drain(0ms));
}

TEST(compat_runtime_backpressure_close_cancels_and_permanent_errors_still_break)
{
    BackpressureFixture fixture;
    fixture.enqueue();
    (void)fixture.runtime->poll();
    fixture.runtime->close();
    // Close retried only SHUTDOWN; the queued DATA was never sent again.
    for (std::size_t index = 1; index < fixture.output.attempts.size();
        ++index) {
        const auto decoded = decode_packet(fixture.output.attempts[index]);
        REQUIRE(decoded);
        REQUIRE(decoded.packet.kind == PacketKind::control);
        REQUIRE(decoded.packet.control.type == ControlType::shutdown);
    }
    const auto attempts_at_close = fixture.output.attempts.size();
    fixture.now += 1'000;
    fixture.output.blocked = false;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.output.attempts.size(), attempts_at_close);
    REQUIRE(take_datagrams(fixture.output.accepted).empty());

    BackpressureFixture permanent;
    permanent.output.failure = Error::io_error;
    permanent.output.system_error = permanent_send_error;
    permanent.enqueue();
    (void)permanent.runtime->poll();
    REQUIRE(permanent.runtime->broken());
    const std::array payload {std::byte {'x'}};
    const auto after_failure =
        permanent.runtime->queue_message(payload, 0, true, false, -1, -1);
    REQUIRE_EQ(after_failure.status, MessageIoStatus::broken);
    REQUIRE_EQ(after_failure.system_error, permanent_send_error);
}

TEST(compat_runtime_close_sends_shutdown_ahead_of_queued_data)
{
    const auto shutdown_count = [](CapturedDatagrams& captured) {
        std::size_t shutdowns = 0;
        for (const auto& datagram : take_datagrams(captured)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            // The DATA queued behind backpressure is dropped at close.
            REQUIRE(decoded.packet.kind == PacketKind::control);
            if (decoded.packet.control.type == ControlType::shutdown)
                ++shutdowns;
        }
        return shutdowns;
    };

    // DATA waits for the socket when the application closes. SHUTDOWN must
    // not queue behind it: the socket accepts the next attempt.
    BackpressureFixture queued;
    queued.output.alternate = true;
    queued.enqueue();
    (void)queued.runtime->poll();
    REQUIRE_EQ(queued.output.attempts.size(), 1U);
    queued.runtime->close();
    REQUIRE_EQ(shutdown_count(queued.output.accepted), 1U);
}

TEST(compat_runtime_close_retries_only_shutdown_with_a_frozen_clock)
{
    for (const bool recovers : {true, false}) {
        BackpressureFixture fixture;
        // Recovery occurs on the immediate retry, regardless of timer
        // granularity. Permanent backpressure must end with the clock frozen.
        fixture.output.alternate = recovers;
        fixture.runtime->close();
        const auto sent = take_datagrams(fixture.output.accepted);
        REQUIRE_EQ(sent.size(), recovers ? 1U : 0U);
        const auto attempts = fixture.output.attempts.size();
        REQUIRE(attempts >= 2U);
        if (recovers)
            REQUIRE_EQ(attempts, 2U);
        for (const auto& datagram : fixture.output.attempts) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            REQUIRE_EQ(decoded.packet.kind, PacketKind::control);
            REQUIRE_EQ(decoded.packet.control.type, ControlType::shutdown);
        }
        fixture.output.blocked = false;
        fixture.runtime->close();
        fixture.now += 20'000;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.output.attempts.size(), attempts);
    }
}

TEST(compat_runtime_close_drops_queued_data_before_final_ack)
{
    BackpressureFixture fixture {false, 5'000, false, 64, true};
    fixture.enqueue();
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    const auto queued = decode_packet(fixture.output.attempts.front());
    REQUIRE(queued);
    REQUIRE_EQ(queued.packet.kind, PacketKind::data);

    const std::array payload {std::byte {'x'}};
    fixture.runtime->process_packet(
        {.kind = PacketKind::data,
            .data = {.sequence = SequenceNumber {700},
                .message_number = 1,
                .boundary = MessageBoundary::solo},
            .payload = payload},
        fixture.peer);
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    fixture.output.blocked = false;
    fixture.runtime->close();
    const auto sent = take_datagrams(fixture.output.accepted);
    REQUIRE_EQ(fixture.output.attempts.size(), 3U);
    REQUIRE_EQ(sent.size(), 2U);
    const auto ack = decode_packet(sent[0]);
    REQUIRE(ack);
    REQUIRE_EQ(ack.packet.kind, PacketKind::control);
    REQUIRE_EQ(ack.packet.control.type, ControlType::acknowledgement);
    const auto cumulative = decode_acknowledgement(ack.packet);
    REQUIRE(cumulative);
    REQUIRE_EQ(cumulative.acknowledgement.next_sequence, SequenceNumber {701});
    const auto shutdown = decode_packet(sent[1]);
    REQUIRE(shutdown);
    REQUIRE_EQ(shutdown.packet.kind, PacketKind::control);
    REQUIRE_EQ(shutdown.packet.control.type, ControlType::shutdown);
}

TEST(compat_runtime_backpressure_control_queue_has_a_bounded_failure)
{
    BackpressureFixture fixture;
    for (int index = 0; index < 128; ++index) {
        REQUIRE(fixture.runtime->report_peer_error(index));
    }
    REQUIRE(!fixture.runtime->broken());
    REQUIRE(!fixture.runtime->report_peer_error(128));
    REQUIRE(fixture.runtime->broken());
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
}

TEST(compat_runtime_efficient_retransmission_clock_uses_successful_udp_send)
{
    BackpressureFixture fixture {false, 5'000, true};
    fixture.output.blocked = false;
    fixture.enqueue();
    (void)fixture.runtime->poll();
    std::array<std::byte, 8> storage {};
    const std::array losses {
        SequenceRange {SequenceNumber {700}, SequenceNumber {700}}};
    const auto encoded = encode_loss_ranges(losses, storage);
    REQUIRE(encoded);
    const PacketView nak {.kind = PacketKind::control,
        .control = {.type = ControlType::negative_acknowledgement},
        .payload = std::span {storage}.first(encoded.bytes_written)};
    fixture.now += 1'000;
    fixture.runtime->process_packet(nak, fixture.peer);
    fixture.output.blocked = true;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.sent_retransmitted.packets,
        0U);
    fixture.now += 80'000;
    fixture.runtime->process_packet(nak, fixture.peer);
    fixture.output.blocked = false;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.sent_retransmitted.packets,
        1U);
    fixture.now += 99'999;
    fixture.runtime->process_packet(nak, fixture.peer);
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.sent_retransmitted.packets,
        1U);
    ++fixture.now;
    fixture.runtime->process_packet(nak, fixture.peer);
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.sent_retransmitted.packets,
        2U);
}

TEST(compat_runtime_backpressure_ack_cancels_a_deferred_retransmission)
{
    BackpressureFixture fixture;
    fixture.output.blocked = false;
    fixture.enqueue();
    (void)fixture.runtime->poll();
    REQUIRE_EQ(
        fixture.runtime->statistics(false, true).total.sent_unique.packets, 1U);
    std::array<std::byte, 8> loss_bytes {};
    const std::array losses {
        SequenceRange {SequenceNumber {700}, SequenceNumber {700}}};
    const auto encoded_loss = encode_loss_ranges(losses, loss_bytes);
    REQUIRE(encoded_loss);
    fixture.runtime->process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::negative_acknowledgement},
            .payload =
                std::span {loss_bytes}.first(encoded_loss.bytes_written)},
        fixture.peer);
    fixture.output.blocked = true;
    fixture.now += 1'000;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 2U);
    REQUIRE(decode_packet(fixture.output.attempts.back())
            .packet.data.retransmitted);
    std::array<std::byte, 32> ack_bytes {};
    const auto encoded_ack = encode_acknowledgement_payload(
        {.kind = AcknowledgementKind::lite,
            .next_sequence = SequenceNumber {701}},
        ack_bytes);
    REQUIRE(encoded_ack);
    fixture.runtime->process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::acknowledgement},
            .payload = std::span {ack_bytes}.first(encoded_ack.bytes_written)},
        fixture.peer);
    fixture.output.blocked = false;
    fixture.now += 1'000;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.output.attempts.size(), 2U);
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.sent_retransmitted.packets,
        0U);
    REQUIRE(
        fixture.runtime->wait_for_send_drain(std::chrono::milliseconds {0}));
}

TEST(compat_runtime_backpressure_preserves_crypto_rotation_and_fec)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        const auto sender_channel = std::make_shared<DatagramChannel>();
        const auto receiver_channel = std::make_shared<DatagramChannel>();
        BackpressureOutput sender_output;
        BackpressureOutput receiver_output;
        sender_output.alternate = receiver_output.alternate = true;
        sender_channel->set_send_hook_for_testing(
            backpressure_datagram, &sender_output);
        receiver_channel->set_send_hook_for_testing(
            backpressure_datagram, &receiver_output);
        const Ipv4Endpoint sender_peer {
            .address = {192, 0, 2, 92}, .port = 15'092};
        const Ipv4Endpoint receiver_peer {
            .address = {192, 0, 2, 93}, .port = 15'093};
        const CryptoConfiguration crypto_configuration {
            .passphrase = "backpressure test fixture",
            .mode = mode,
            .enable_aes_gcm = mode == CryptoMode::aes_gcm,
            .key_length = 32,
            .refresh_rate_packets = 4,
            .preannouncement_packets = 1,
        };
        auto sender_crypto =
            std::make_shared<CryptoSession>(crypto_configuration);
        auto receiver_crypto =
            std::make_shared<CryptoSession>(crypto_configuration);
        REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
        REQUIRE_EQ(receiver_crypto->accept_key_material(
                       sender_crypto->pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                       receiver_crypto->key_material_response(), true),
            Error::none);
        confirm_directional_test_keys(*sender_crypto, *receiver_crypto);
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::send_buffer_packets, 64), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::receive_buffer_packets, 64), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::maximum_payload_size, 16), Error::none);
        REQUIRE_EQ(options.set_packet_filter("fec,cols:2,rows:1,arq:always"),
            Error::none);
        std::uint64_t now = 1'000;
        const auto origin = ConnectionRuntime::Clock::now();
        ConnectionRuntime sender {{.channel = sender_channel,
            .peer = receiver_peer,
            .peer_socket_id = 930,
            .initial_sequence = SequenceNumber {700},
            .flow_window_packets = 64,
            .options = options,
            .negotiated_options = {.periodic_nak = true,
                .retransmit_flag = true},
            .origin = origin,
            .crypto = sender_crypto,
            .now_function = injected_now,
            .now_context = &now}};
        ConnectionRuntime receiver {{.channel = receiver_channel,
            .peer = sender_peer,
            .peer_socket_id = 920,
            .initial_sequence = SequenceNumber {700},
            .flow_window_packets = 64,
            .options = options,
            .negotiated_options = {.periodic_nak = true,
                .retransmit_flag = true},
            .origin = origin,
            .crypto = receiver_crypto,
            .now_function = injected_now,
            .now_context = &now}};
        for (unsigned index = 0; index < 8; ++index) {
            const std::array payload {static_cast<std::byte>(index)};
            REQUIRE_EQ(
                sender.queue_message(payload, 0, false, false, -1).status,
                MessageIoStatus::success);
        }
        unsigned received = 0;
        bool saw_even = false;
        bool saw_odd = false;
        bool saw_key_request = false;
        bool saw_key_response = false;
        for (unsigned step = 0; step < 100; ++step, now += 1'000) {
            (void)sender.poll();
            for (const auto& bytes : take_datagrams(sender_output.accepted)) {
                const auto packet = decode_packet(bytes);
                REQUIRE(packet);
                if (packet.packet.kind == PacketKind::data
                    && packet.packet.data.message_number != 0U) {
                    saw_even |= packet.packet.data.encryption_key
                        == EncryptionKey::even;
                    saw_odd |=
                        packet.packet.data.encryption_key == EncryptionKey::odd;
                } else if (packet.packet.kind == PacketKind::control) {
                    saw_key_request |=
                        packet.packet.control.type == ControlType::user_defined
                        && packet.packet.control.subtype
                            == key_material_request_subtype;
                }
                receiver.process_packet(packet.packet, sender_peer);
            }
            (void)receiver.poll();
            for (const auto& bytes : take_datagrams(receiver_output.accepted)) {
                const auto packet = decode_packet(bytes);
                REQUIRE(packet);
                saw_key_response |= packet.packet.kind == PacketKind::control
                    && packet.packet.control.type == ControlType::user_defined
                    && packet.packet.control.subtype
                        == key_material_response_subtype;
                sender.process_packet(packet.packet, receiver_peer);
            }
            std::array<std::byte, 16> payload {};
            while (true) {
                const auto result =
                    receiver.receive_message(payload, false, -1);
                if (result.status == MessageIoStatus::would_block) {
                    break;
                }
                REQUIRE_EQ(result.status, MessageIoStatus::success);
                REQUIRE_EQ(result.bytes, 1U);
                REQUIRE_EQ(payload[0], static_cast<std::byte>(received));
                ++received;
            }
            REQUIRE(!sender.broken());
            REQUIRE(!receiver.broken());
        }
        REQUIRE_EQ(received, 8U);
        REQUIRE(saw_even && saw_odd && saw_key_request && saw_key_response);
        REQUIRE_EQ(
            sender.statistics(false, true).total.sent_unique.packets, 8U);
        REQUIRE_EQ(
            sender.statistics(false, true).total.sender_filter_extra, 4U);
        REQUIRE_EQ(
            receiver.statistics(false, true).total.receiver_filter_extra, 4U);
        REQUIRE_EQ(receiver.statistics(false, true)
                       .total.receiver_undecryptable.packets,
            0U);
        for (const auto* output : {&sender_output, &receiver_output}) {
            REQUIRE(output->attempts.size() >= 2U);
            for (std::size_t index = 1; index < output->attempts.size();
                index += 2) {
                REQUIRE_EQ(
                    output->attempts[index - 1], output->attempts[index]);
            }
        }
    }
}

TEST(compat_runtime_backpressure_counts_control_packets_only_after_submission)
{
    BackpressureFixture fixture;
    const std::array payload {std::byte {'n'}};
    fixture.runtime->process_packet(
        {.kind = PacketKind::data,
            .data = {.sequence = SequenceNumber {702},
                .message_number = 3,
                .boundary = MessageBoundary::solo},
            .payload = payload},
        fixture.peer);
    REQUIRE_EQ(fixture.output.attempts.size(), 1U);
    REQUIRE_EQ(
        decode_packet(fixture.output.attempts.front()).packet.control.type,
        ControlType::negative_acknowledgement);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, true).total.sent_loss_reports, 0U);
    fixture.output.blocked = false;
    fixture.now += 1'000;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(
        fixture.runtime->statistics(false, true).total.sent_loss_reports, 1U);
    const auto first = decode_packet(fixture.output.attempts[0]);
    const auto retry = decode_packet(fixture.output.attempts[1]);
    REQUIRE(first);
    REQUIRE(retry);
    REQUIRE_EQ(retry.packet.control.type, first.packet.control.type);
    REQUIRE(std::equal(first.packet.payload.begin(), first.packet.payload.end(),
        retry.packet.payload.begin(), retry.packet.payload.end()));
    REQUIRE(!fixture.runtime->broken());
}

namespace {

struct FairnessClock {
    std::uint64_t* now = nullptr;
    std::size_t reads = 0;
    std::uint64_t advance_per_read = 0;
};

std::uint64_t fairness_now(void* context) noexcept
{
    auto& clock = *static_cast<FairnessClock*>(context);
    ++clock.reads;
    return *clock.now += clock.advance_per_read;
}

struct FairnessFixture {
    std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    std::uint64_t now = 1'000;
    std::uint32_t blocked_id = 0;
    std::vector<std::uint32_t> attempted_ids;
    std::vector<std::unique_ptr<FairnessClock>> clocks;
    std::vector<std::shared_ptr<ConnectionRuntime>> runtimes;

    FairnessFixture()
    {
        channel->set_send_hook_for_testing(send, this);
    }

    static UdpIoResult send(
        std::span<const std::byte> bytes, IpEndpoint, void* context) noexcept
    {
        auto& fixture = *static_cast<FairnessFixture*>(context);
        const auto packet = decode_packet(bytes);
        if (!packet) {
            return {.error = Error::io_error};
        }
        const auto id = packet.packet.kind == PacketKind::data
            ? packet.packet.data.destination_socket_id
            : packet.packet.control.destination_socket_id;
        fixture.attempted_ids.push_back(id);
        // Advance protocol time without sleeps so every next DATA is due.
        fixture.now += 10;
        return id == fixture.blocked_id
            ? UdpIoResult {.error = Error::would_block}
            : UdpIoResult {.bytes_transferred = bytes.size()};
    }

    std::shared_ptr<ConnectionRuntime> add(std::uint32_t id,
        std::size_t messages = 0, bool register_route = true,
        std::size_t receive_capacity = 4,
        NegotiatedLiveOptions live_options = {})
    {
        auto clock = std::make_unique<FairnessClock>();
        clock->now = &now;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
        // Staged DATA reaches the send hook only after the whole poll picked
        // it, so the hook cannot make the next packet due. Time moves on
        // with every reading instead.
        clock->advance_per_read = 10;
#endif
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::send_buffer_packets,
                       messages == 0 ? 4 : 128),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets,
                       static_cast<std::int64_t>(receive_capacity)),
            Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::maximum_payload_size, 16), Error::none);
        REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second,
                       1'000'000'000),
            Error::none);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = {.address = {192, 0, 2, 94}, .port = 15'094},
                .peer_socket_id = id,
                .initial_sequence = SequenceNumber {700},
                .flow_window_packets = static_cast<std::uint32_t>(
                    std::max<std::size_t>(128, receive_capacity)),
                .options = options,
                .negotiated_options = live_options,
                .origin = ConnectionRuntime::Clock::now(),
                .now_function = fairness_now,
                .now_context = clock.get(),
            });
        if (register_route) {
            REQUIRE(channel->register_connection(id, runtime));
        }
        const std::array payload {std::byte {7}};
        for (std::size_t index = 0; index < messages; ++index) {
            REQUIRE_EQ(
                runtime->queue_message(payload, 0, true, false, -1).status,
                MessageIoStatus::success);
        }
        clock->reads = 0;
        clocks.push_back(std::move(clock));
        runtimes.push_back(runtime);
        return runtime;
    }

    RuntimePollResult poll(std::chrono::microseconds elapsed = {})
    {
        return channel->poll_connections_for_testing(
            ConnectionRuntime::Clock::time_point {} + elapsed);
    }
};

} // namespace

TEST(compat_channel_fairness_shares_send_budget_and_rotates_busy_routes)
{
    FairnessFixture fixture;
    for (std::uint32_t id = 1; id <= 3; ++id) {
        fixture.add(id, 70);
    }
    for (std::uint32_t id = 1; id <= 3; ++id) {
        fixture.attempted_ids.clear();
        REQUIRE(fixture.poll().immediate_work);
        REQUIRE_EQ(fixture.attempted_ids.size(), 64U);
        REQUIRE(std::all_of(fixture.attempted_ids.begin(),
            fixture.attempted_ids.end(), [id](auto sent_id) {
                return sent_id == id;
            }));
    }
    fixture.attempted_ids.clear();
    (void)fixture.poll();
    REQUIRE_EQ(fixture.attempted_ids.size(), 18U);
    for (std::uint32_t id = 1; id <= 3; ++id) {
        REQUIRE_EQ(std::count(fixture.attempted_ids.begin(),
                       fixture.attempted_ids.end(), id),
            6);
        REQUIRE_EQ(fixture.runtimes[id - 1]
                       ->statistics(false, true)
                       .total.sent_unique.packets,
            70U);
        REQUIRE(!fixture.runtimes[id - 1]->broken());
    }
}

TEST(compat_channel_fairness_bounds_idle_sweeps_and_then_sleeps)
{
    FairnessFixture fixture;
    for (std::uint32_t id = 1; id <= 130; ++id) {
        fixture.add(id);
    }
    REQUIRE(fixture.poll().immediate_work);
    for (std::size_t index = 0; index < 130; ++index) {
        REQUIRE_EQ(fixture.clocks[index]->reads != 0U, index < 64U);
    }
    REQUIRE(fixture.poll().immediate_work);
    for (std::size_t index = 0; index < 130; ++index) {
        REQUIRE_EQ(fixture.clocks[index]->reads != 0U, index < 128U);
    }
    const auto reads_per_idle_poll = fixture.clocks.front()->reads;
    REQUIRE(reads_per_idle_poll != 0U);
    const auto finished = fixture.poll();
    REQUIRE(!finished.immediate_work);
    REQUIRE_EQ(finished.next_work_delay, std::chrono::milliseconds {2});
    REQUIRE(fixture.attempted_ids.empty());
    for (const auto& clock : fixture.clocks) {
        REQUIRE_EQ(clock->reads, reads_per_idle_poll);
    }
}

TEST(compat_channel_fairness_preserves_deadlines_across_continuations)
{
    FairnessFixture fixture;
    fixture.blocked_id = 1;
    fixture.add(1, 1);
    for (std::uint32_t id = 2; id <= 65; ++id) {
        fixture.add(id);
    }
    REQUIRE(fixture.poll().immediate_work);
    REQUIRE_EQ(fixture.attempted_ids.size(), 1U);
    // Only the last idle connection remains. The earlier 1 ms retry deadline
    // must not restart when this continuation runs half a millisecond later.
    fixture.now = 1'500;
    const auto continued = fixture.poll(std::chrono::microseconds {500});
#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
    REQUIRE(!continued.immediate_work);
    REQUIRE(continued.next_work_delay.has_value());
    REQUIRE(*continued.next_work_delay > std::chrono::microseconds {0});
    REQUIRE(*continued.next_work_delay <= std::chrono::microseconds {500});
#else
    REQUIRE(continued.immediate_work);
    REQUIRE(!continued.next_work_delay.has_value());
#endif
    REQUIRE_EQ(fixture.attempted_ids.size(), 1U);
    REQUIRE(!fixture.runtimes.front()->broken());

    // Repeated late timer wakes enable coarse mode. Linux and macOS use it
    // for fallback; Windows continues to resubmit short deadlines regardless.
    for (unsigned late = 0; late < TimerWakeMonitor::late_streak_to_enter;
        ++late) {
        fixture.channel->observe_timer_wake_for_testing(2'500);
    }
    REQUIRE(fixture.channel->coarse_timer_mode_for_testing());
    fixture.now = 1'600;
#if ROBOTWEAX_SRT_MOBILE_TIMER_PACING
    // A new 65-route sweep first needs its bounded 64-route continuation.
    REQUIRE(fixture.poll(std::chrono::microseconds {600}).immediate_work);
    // Once real work is drained, a coarse clock must not restore pacing spin.
    const auto coarse = fixture.poll(std::chrono::microseconds {600});
    REQUIRE(!coarse.immediate_work);
    REQUIRE(coarse.next_work_delay.has_value());
    REQUIRE(*coarse.next_work_delay > std::chrono::microseconds {0});
#else
    REQUIRE(fixture.poll(std::chrono::microseconds {600}).immediate_work);
#endif
    for (unsigned punctual = 0;
        punctual < TimerWakeMonitor::punctual_streak_to_leave; ++punctual) {
        fixture.channel->observe_timer_wake_for_testing(50);
    }
    REQUIRE(!fixture.channel->coarse_timer_mode_for_testing());
    fixture.now = 1'700;
#if ROBOTWEAX_SRT_MOBILE_TIMER_PACING
    REQUIRE(fixture.poll(std::chrono::microseconds {700}).immediate_work);
#endif
#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
    REQUIRE(!fixture.poll(std::chrono::microseconds {700}).immediate_work);
#else
    REQUIRE(fixture.poll(std::chrono::microseconds {700}).immediate_work);
#endif
}

#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
TEST(compat_channel_busy_timer_dispatch_leaves_coarse_fallback)
{
    DatagramChannel channel;
    for (unsigned index = 0; index < TimerWakeMonitor::late_streak_to_enter;
        ++index) {
        channel.observe_timer_wake_for_testing(2'500);
    }
    REQUIRE(channel.coarse_timer_mode_for_testing());
    channel.observe_timer_wake_for_testing(std::nullopt);
    REQUIRE(!channel.coarse_timer_mode_for_testing());
    // Busy dispatch also clears the old late streak. A fresh coarse host
    // still enters fallback after the required independent clock samples.
    for (unsigned index = 1; index < TimerWakeMonitor::late_streak_to_enter;
        ++index) {
        channel.observe_timer_wake_for_testing(2'500);
        REQUIRE(!channel.coarse_timer_mode_for_testing());
    }
    channel.observe_timer_wake_for_testing(2'500);
    REQUIRE(channel.coarse_timer_mode_for_testing());
}

#if !ROBOTWEAX_SRT_MOBILE_TIMER_PACING
TEST(compat_channel_coarse_timer_probes_under_sustained_paced_send)
{
    auto scheduler = std::make_shared<RuntimeScheduler>(
        RuntimeScheduler::Configuration {1, 8, 8});
    REQUIRE(scheduler->start());
    auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
    channel->set_idle_wait_for_testing(std::chrono::milliseconds {2});
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::send_buffer_packets, 4'096), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_bandwidth_bytes_per_second, 64'000),
        Error::none);
    constexpr std::uint32_t id = 0x3601U;
    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = {.address = {192, 0, 2, 97}, .port = 15'097},
            .peer_socket_id = id,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 4'096,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
        });
    REQUIRE(channel->register_connection(id, runtime));
    const std::array<std::byte, 16> payload {};
    for (int index = 0; index < 4'096; ++index) {
        REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    for (unsigned late = 0; late < TimerWakeMonitor::late_streak_to_enter;
        ++late) {
        channel->observe_timer_wake_for_testing(2'500);
    }
    REQUIRE(channel->coarse_timer_mode_for_testing());
    REQUIRE(channel->start(scheduler, 0));
    std::atomic<bool> notify_more {true};
    std::thread notifier([&] {
        while (notify_more.load(std::memory_order_relaxed)) {
            channel->notify_send_work();
            std::this_thread::sleep_for(std::chrono::microseconds {50});
        }
    });
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {3};
    while (channel->coarse_timer_probe_wakes_for_testing()
            < TimerWakeMonitor::punctual_streak_to_leave
        && channel->coarse_timer_mode_for_testing()
        && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    const auto probes = channel->coarse_timer_probe_wakes_for_testing();
    const bool recovered = !channel->coarse_timer_mode_for_testing();
    const bool healthy = !runtime->broken();
    notify_more.store(false, std::memory_order_relaxed);
    notifier.join();
    channel->unregister_connection(id);
    runtime.reset();
    channel.reset();
    scheduler->stop();
    // Precise hosts leave coarse mode after punctual probes. A genuinely
    // coarse host must keep sampling instead of getting stuck indefinitely.
    REQUIRE(probes >= TimerWakeMonitor::punctual_streak_to_leave || recovered);
    REQUIRE(healthy);
}
#endif
#endif

#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
TEST(compat_channel_waits_for_sub_millisecond_pacing_slots_with_a_timer)
#else
TEST(compat_channel_resubmits_sub_millisecond_pacing_slots)
#endif
{
    // A paced backlog has a next slot under a millisecond away. Linux and
    // macOS wait for a timer; Windows and other platforms resubmit at once.
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    std::uint64_t now = 1'000;
    FairnessClock clock {.now = &now};
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    // 32-byte datagrams at 64 kB/s: one slot every 500 us.
    REQUIRE_EQ(
        options.set(SocketOption::maximum_bandwidth_bytes_per_second, 64'000),
        Error::none);
    constexpr std::uint32_t id = 0x3600U;
    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = {.address = {192, 0, 2, 96}, .port = 15'096},
            .peer_socket_id = id,
            .initial_sequence = SequenceNumber {800},
            .flow_window_packets = 128,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .now_function = fairness_now,
            .now_context = &clock,
        });
    REQUIRE(channel->register_connection(id, runtime));
    const std::array<std::byte, 16> payload {};
    for (int index = 0; index < 4; ++index) {
        REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    const auto first = channel->poll_connections_for_testing(
        ConnectionRuntime::Clock::time_point {});
    // The first packet starts the schedule.
    REQUIRE_EQ(take_datagrams(output).size(), 1U);
#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
    REQUIRE(!first.immediate_work);
    REQUIRE(first.next_work_delay.has_value());
    REQUIRE(*first.next_work_delay > std::chrono::microseconds {0});
    REQUIRE(*first.next_work_delay <= std::chrono::microseconds {500});
#else
    REQUIRE(first.immediate_work);
    REQUIRE(!first.next_work_delay.has_value());
#endif

#if ROBOTWEAX_SRT_MOBILE_TIMER_PACING
    for (unsigned late_wake = 0;
        late_wake < TimerWakeMonitor::late_streak_to_enter; ++late_wake) {
        channel->observe_timer_wake_for_testing(2'500);
    }
    REQUIRE(channel->coarse_timer_mode_for_testing());
#endif

    // Poll 300 us after the missed slot. Linux/macOS retain the ideal pacer
    // schedule; Windows and other platforms resume immediately as before.
    now = 1'000 + 500 + 300;
    const auto late = channel->poll_connections_for_testing(
        ConnectionRuntime::Clock::time_point {}
        + std::chrono::microseconds {800});
    REQUIRE_EQ(take_datagrams(output).size(), 1U);
#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
    REQUIRE(!late.immediate_work);
    REQUIRE(late.next_work_delay.has_value());
    REQUIRE_EQ(*late.next_work_delay, std::chrono::microseconds {200});
#else
    REQUIRE(late.immediate_work);
    REQUIRE(!late.next_work_delay.has_value());
#endif
    channel->unregister_connection(id);
}

TEST(compat_channel_fairness_survives_cursor_erasure_rehash_and_empty_restart)
{
    FairnessFixture fixture;
    for (std::uint32_t id = 1; id <= 65; ++id) {
        fixture.add(id);
    }
    REQUIRE(fixture.poll().immediate_work);
    fixture.channel->unregister_connection(65); // The next route to be polled.
    for (std::uint32_t id = 66; id <= 265; ++id) {
        fixture.add(
            id); // Force unordered_map rehash while retaining the cursor.
    }
    REQUIRE(!fixture.channel->register_connection(1, fixture.runtimes[0]));
    for (unsigned turn = 0; turn < 6; ++turn) {
        (void)fixture.poll();
    }
    REQUIRE_EQ(fixture.clocks[64]->reads, 0U);
    for (std::size_t index = 0; index < fixture.clocks.size(); ++index) {
        if (index != 64U) {
            REQUIRE(fixture.clocks[index]->reads != 0U);
        }
    }
    for (std::uint32_t id = 1; id <= 265; ++id) {
        fixture.channel->unregister_connection(id);
    }
    REQUIRE(!fixture.poll().immediate_work);
    fixture.add(266, 1);
    (void)fixture.poll();
    REQUIRE_EQ(fixture.attempted_ids, std::vector<std::uint32_t> {266});
}

TEST(compat_channel_fairness_releases_route_lock_before_udp_submission)
{
    FairnessFixture fixture;
    fixture.add(1, 1);
    fixture.add(2, 1);
    auto replacement = fixture.add(3, 1, false);
    struct Mutation {
        FairnessFixture* fixture;
        std::binary_semaphore send_started {0};
        std::binary_semaphore routes_changed {0};
        bool hook_called = false;
        bool completed_in_send = false;
    } mutation {&fixture};
    bool registered = false;
    std::thread mutator([&] {
        mutation.send_started.acquire();
        fixture.channel->unregister_connection(2);
        registered = fixture.channel->register_connection(3, replacement);
        mutation.routes_changed.release();
    });
    fixture.channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, IpEndpoint peer,
            void* context) noexcept {
            auto& state = *static_cast<Mutation*>(context);
            if (!state.hook_called) {
                state.hook_called = true;
                state.send_started.release();
                state.completed_in_send = state.routes_changed.try_acquire_for(
                    std::chrono::seconds {2});
            }
            return FairnessFixture::send(bytes, peer, state.fixture);
        },
        &mutation);
    (void)fixture.poll();
    if (!mutation.hook_called)
        mutation.send_started.release();
    mutator.join();
    REQUIRE(mutation.completed_in_send);
    (void)fixture.poll();
    REQUIRE(registered);
    REQUIRE_EQ(fixture.attempted_ids, (std::vector<std::uint32_t> {1, 3}));
}

TEST(compat_channel_fairness_blocked_route_does_not_starve_a_healthy_route)
{
    FairnessFixture fixture;
    fixture.blocked_id = 1;
    fixture.add(1, 70);
    fixture.add(2, 70);
    REQUIRE(fixture.poll().immediate_work);
    REQUIRE_EQ(fixture.attempted_ids.size(), 64U);
    REQUIRE_EQ(fixture.attempted_ids.front(), 1U);
    REQUIRE_EQ(std::count(fixture.attempted_ids.begin(),
                   fixture.attempted_ids.end(), 2U),
        63);
    fixture.attempted_ids.clear();
    (void)fixture.poll();
    REQUIRE_EQ(
        fixture.runtimes[1]->statistics(false, true).total.sent_unique.packets,
        70U);
    REQUIRE_EQ(
        fixture.runtimes[0]->statistics(false, true).total.sent.packets, 0U);
    REQUIRE(!fixture.runtimes[0]->broken());
}

TEST(compat_runtime_fairness_budget_covers_queued_controls_without_backoff)
{
    BackpressureFixture fixture;
    for (int index = 0; index < 3; ++index) {
        REQUIRE(fixture.runtime->report_peer_error(index));
    }
    fixture.now += 1'000;
    fixture.output.blocked = false;
    for (int index = 0; index < 3; ++index) {
        std::size_t budget = 1;
        const auto result = fixture.runtime->poll(budget);
        REQUIRE_EQ(budget, 0U);
        const auto sent = take_datagrams(fixture.output.accepted);
        REQUIRE_EQ(sent.size(), 1U);
        REQUIRE_EQ(decode_packet(sent.front()).packet.control.type_specific,
            static_cast<std::uint32_t>(index));
        if (index != 2) {
            REQUIRE(result.immediate_work);
        }
        // No clock advance: exhausting a scheduler budget is not EAGAIN.
    }
    REQUIRE(
        fixture.runtime->wait_for_send_drain(std::chrono::milliseconds {0}));
    REQUIRE(!fixture.runtime->broken());
}

namespace {
template <class Predicate>
void await_idle_readiness(Predicate predicate,
    std::chrono::seconds timeout = std::chrono::seconds {2})
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!predicate() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    REQUIRE(predicate());
}

struct IdleReadinessFixture {
    std::shared_ptr<RuntimeScheduler> scheduler =
        std::make_shared<RuntimeScheduler>(
            RuntimeScheduler::Configuration {1, 8, 8});
    CapturedDatagrams output;
    std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    std::shared_ptr<SocketReadiness> watcher;
    IdleReadinessFixture()
    {
        REQUIRE(scheduler->start());
        REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
        channel->set_send_hook_for_testing(capture_datagram, &output);
        REQUIRE(channel->start(scheduler, 0));
        watcher = scheduler->acquire_socket_readiness();
        REQUIRE(watcher != nullptr);
        await_idle_readiness([&] {
            const auto state = scheduler->snapshot();
            return watcher->snapshot().armed == 1U && state.executing == 0U
                && state.queued == 0U && state.timers == 0U;
        });
    }
    ~IdleReadinessFixture()
    {
        channel.reset();
        scheduler->stop();
    }
};
}

TEST(
    compat_idle_readiness_parks_empty_channel_and_dispatches_repeated_datagrams)
{
    IdleReadinessFixture fixture;
    const auto before = fixture.scheduler->snapshot().completed;
    std::this_thread::sleep_for(std::chrono::milliseconds {30});
    REQUIRE_EQ(fixture.scheduler->snapshot().completed, before);
    UdpSocket source;
    REQUIRE_EQ(source.bind(IpEndpoint::loopback()), Error::none);
    const auto peer = source.local_endpoint();
    REQUIRE(peer);
    const auto target = fixture.channel->socket.local_endpoint();
    REQUIRE(target);
    auto inbox = std::make_shared<DatagramInbox>(2);
    REQUIRE(fixture.channel->register_setup_inbox(42, peer.endpoint, inbox));
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = 42;
    packet.data.boundary = MessageBoundary::solo;
    const std::array payload {std::byte {7}};
    packet.payload = payload;
    std::array<std::byte, 64> bytes {};
    const auto encoded = encode_packet(packet, bytes);
    REQUIRE(encoded);
    for (unsigned index = 0; index < 3; ++index) {
        REQUIRE(source.send_to(
            std::span {bytes}.first(encoded.bytes_written), target.endpoint));
        DatagramEnvelope received;
        REQUIRE_EQ(inbox->pop_for(received, std::chrono::seconds {2}),
            InboxPopStatus::received);
        REQUIRE_EQ(received.size, encoded.bytes_written);
        await_idle_readiness([&] {
            return fixture.watcher->snapshot().armed == 1U;
        });
    }
    REQUIRE(fixture.watcher->snapshot().notifications >= 3U);
    fixture.channel.reset();
    await_idle_readiness([&] {
        return fixture.watcher->snapshot().registered == 0U;
    });
}

TEST(compat_idle_readiness_recovers_after_transient_arm_failures)
{
    const auto scheduler = std::make_shared<RuntimeScheduler>(
        RuntimeScheduler::Configuration {1, 8, 8});
    REQUIRE(scheduler->start());
    const auto watcher = scheduler->acquire_socket_readiness();
    REQUIRE(watcher != nullptr);
    watcher->fail_arms_for_testing(3);
    auto channel = std::make_shared<DatagramChannel>();
    REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE(channel->start(scheduler, 0));
    await_idle_readiness([&] {
        const auto state = scheduler->snapshot();
        return watcher->snapshot().armed == 1U && state.completed >= 4U
            && state.executing == 0U && state.queued == 0U
            && state.timers == 0U;
    });
    REQUIRE(scheduler->snapshot().timers_scheduled >= 3U);
    REQUIRE(watcher->snapshot().running);

    UdpSocket source;
    REQUIRE_EQ(source.bind(IpEndpoint::loopback()), Error::none);
    const auto inbox = std::make_shared<DatagramInbox>(1);
    REQUIRE(channel->register_setup_inbox(
        42, source.local_endpoint().endpoint, inbox));
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = 42;
    std::array<std::byte, 64> bytes {};
    const auto encoded = encode_packet(packet, bytes);
    REQUIRE(encoded);
    REQUIRE(source.send_to(std::span {bytes}.first(encoded.bytes_written),
        channel->socket.local_endpoint().endpoint));
    DatagramEnvelope received;
    REQUIRE_EQ(inbox->pop_for(received, std::chrono::seconds {2}),
        InboxPopStatus::received);
    await_idle_readiness([&] {
        const auto state = scheduler->snapshot();
        return watcher->snapshot().armed == 1U && state.executing == 0U
            && state.queued == 0U && state.timers == 0U;
    });
    REQUIRE_EQ(watcher->snapshot().notifications, 1U);
    channel.reset();
    scheduler->stop();
}

TEST(compat_idle_readiness_stopped_watcher_retains_timer_fallback)
{
    IdleReadinessFixture fixture;
    fixture.watcher->stop();
    const auto before = fixture.scheduler->snapshot().completed;
    fixture.channel->notify_send_work();
    await_idle_readiness([&] {
        return fixture.scheduler->snapshot().completed >= before + 3U;
    });
    REQUIRE(fixture.channel->running());
    REQUIRE(!fixture.watcher->snapshot().running);
    UdpSocket source;
    REQUIRE_EQ(source.bind(IpEndpoint::loopback()), Error::none);
    const auto inbox = std::make_shared<DatagramInbox>(1);
    REQUIRE(fixture.channel->register_setup_inbox(
        42, source.local_endpoint().endpoint, inbox));
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = 42;
    std::array<std::byte, 64> bytes {};
    const auto encoded = encode_packet(packet, bytes);
    REQUIRE(encoded);
    REQUIRE(source.send_to(std::span {bytes}.first(encoded.bytes_written),
        fixture.channel->socket.local_endpoint().endpoint));
    DatagramEnvelope received;
    REQUIRE_EQ(inbox->pop_for(received, std::chrono::seconds {2}),
        InboxPopStatus::received);
    REQUIRE_EQ(fixture.watcher->snapshot().notifications, 0U);
}

TEST(compat_idle_readiness_registration_and_new_send_wake_a_quiet_channel)
{
    IdleReadinessFixture fixture;
    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = fixture.channel,
            .peer = Ipv4Endpoint::loopback(10000),
            .peer_socket_id = 43,
            .initial_sequence = SequenceNumber {100},
            .flow_window_packets = 256,
            .origin = ConnectionRuntime::Clock::now(),
        });
    const auto before = fixture.scheduler->snapshot().completed;
    REQUIRE(fixture.channel->register_connection(42, runtime));
    await_idle_readiness([&] {
        return fixture.scheduler->snapshot().completed > before
            && fixture.scheduler->snapshot().timers == 1U;
    });
    const auto quiet = fixture.scheduler->snapshot().completed;
    std::this_thread::sleep_for(std::chrono::milliseconds {30});
    REQUIRE_EQ(fixture.scheduler->snapshot().completed, quiet);
    const std::array payload {std::byte {9}};
    REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    await_idle_readiness([&] {
        return runtime->statistics(false, true).total.sent_unique.packets == 1U;
    });
    REQUIRE(fixture.scheduler->snapshot().timers_canceled >= 1U);
    REQUIRE(!runtime->broken());
}

TEST(compat_idle_readiness_protocol_timer_expires_without_inbound_traffic)
{
    IdleReadinessFixture fixture;
    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = fixture.channel,
            .peer = Ipv4Endpoint::loopback(10000),
            .peer_socket_id = 43,
            .initial_sequence = SequenceNumber {100},
            .origin = ConnectionRuntime::Clock::now(),
            .peer_idle_timeout_milliseconds = 80,
        });
    REQUIRE(fixture.channel->register_connection(42, runtime));
    await_idle_readiness([&] {
        return fixture.scheduler->snapshot().timers == 1U;
    });
    REQUIRE(!runtime->broken());
    await_idle_readiness(
        [&] {
            return runtime->broken();
        },
        std::chrono::seconds {8});
    REQUIRE_EQ(fixture.watcher->snapshot().notifications, 0U);
}

TEST(compat_idle_readiness_capacity_falls_back_to_timer_polling)
{
    IdleReadinessFixture fixture;
    // Exhaust the remaining watcher slots with disarmed registrations.
    std::vector<SocketReadiness::Token> slots;
    for (unsigned index = 0; index < 7; ++index) {
        const auto token =
            fixture.watcher->watch(fixture.channel->socket.native_handle(),
                {[](void*) noexcept { }, {}});
        REQUIRE(token.valid());
        slots.push_back(token);
    }
    auto fallback = std::make_shared<DatagramChannel>();
    REQUIRE_EQ(fallback->socket.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE(fallback->start(fixture.scheduler, 0));
    await_idle_readiness([&] {
        return fixture.scheduler->snapshot().completed >= 4U;
    });
    REQUIRE(fallback->running());
    REQUIRE_EQ(fixture.watcher->snapshot().registered, 8U);
    UdpSocket source;
    REQUIRE_EQ(source.bind(IpEndpoint::loopback()), Error::none);
    auto inbox = std::make_shared<DatagramInbox>(1);
    REQUIRE(fallback->register_setup_inbox(
        42, source.local_endpoint().endpoint, inbox));
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = 42;
    std::array<std::byte, 64> bytes {};
    const auto encoded = encode_packet(packet, bytes);
    REQUIRE(encoded);
    REQUIRE(source.send_to(std::span {bytes}.first(encoded.bytes_written),
        fallback->socket.local_endpoint().endpoint));
    DatagramEnvelope received;
    REQUIRE_EQ(inbox->pop_for(received, std::chrono::seconds {2}),
        InboxPopStatus::received);
    fallback.reset();
    for (auto token : slots) {
        fixture.watcher->cancel(token);
    }
}

TEST(
    compat_runtime_idle_liveness_cadence_preserves_default_and_bounds_short_idle)
{
    for (const auto timeout_ms : {20U, 40U, 2000U, 4000U, 5000U}) {
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        std::uint64_t now = 0;
        ConnectionRuntime runtime {{.channel = channel,
            .peer = Ipv4Endpoint::loopback(10000),
            .peer_socket_id = 43,
            .initial_sequence = SequenceNumber {100},
            .origin =
                ConnectionRuntime::Clock::now() + std::chrono::seconds {1},
            .peer_idle_timeout_milliseconds = timeout_ms,
            .now_function = injected_now,
            .now_context = &now}};
        const auto interval =
            std::clamp<std::uint64_t>(timeout_ms * 250ULL, 10'000, 1'000'000);
        REQUIRE_EQ(runtime.poll().next_work_delay,
            std::chrono::microseconds {interval});
        now = interval - 1;
        (void)runtime.poll();
        REQUIRE(take_datagrams(output).empty());
        ++now;
        (void)runtime.poll();
        const auto sent = take_datagrams(output);
        REQUIRE_EQ(sent.size(), 1U);
        REQUIRE_EQ(decode_packet(sent.front()).packet.control.type,
            ControlType::keepalive);
        for (unsigned attempt = 0; attempt < 10; ++attempt) {
            (void)runtime.poll();
        }
        REQUIRE(take_datagrams(output).empty());
    }
}

TEST(compat_runtime_idle_liveness_survives_one_lost_keepalive_with_delay)
{
    for (unsigned profile = 0; profile < 4; ++profile) {
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::transmission_type,
                static_cast<std::int64_t>(profile == 2 ? TransmissionType::live
                        : profile == 3 ? TransmissionType::control
                        : profile == 1 ? TransmissionType::file
                                       : TransmissionType::live)),
            Error::none);
        if (profile == 2) {
            REQUIRE_EQ(options.set_packet_filter(
                           "fec-sensor-v1,cols:4,rows:1,arq:never"),
                Error::none);
        }
        const auto a_channel = std::make_shared<DatagramChannel>();
        const auto b_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams a_output, b_output;
        a_channel->set_send_hook_for_testing(capture_datagram, &a_output);
        b_channel->set_send_hook_for_testing(capture_datagram, &b_output);
        const auto a_endpoint = Ipv4Endpoint::loopback(10001);
        const auto b_endpoint = Ipv4Endpoint::loopback(10002);
        std::uint64_t now = 0;
        const auto origin =
            ConnectionRuntime::Clock::now() + std::chrono::seconds {1};
        ConnectionRuntime a {{.channel = a_channel,
            .peer = b_endpoint,
            .peer_socket_id = 42,
            .initial_sequence = SequenceNumber {100},
            .options = options,
            .origin = origin,
            .peer_idle_timeout_milliseconds = 2000,
            .now_function = injected_now,
            .now_context = &now}};
        ConnectionRuntime b {{.channel = b_channel,
            .peer = a_endpoint,
            .peer_socket_id = 43,
            .initial_sequence = SequenceNumber {100},
            .options = options,
            .origin = origin,
            .peer_idle_timeout_milliseconds = 2000,
            .now_function = injected_now,
            .now_context = &now}};
        struct Pending {
            std::uint64_t due;
            bool to_b;
            std::vector<std::byte> bytes;
        };
        std::vector<Pending> pending;
        bool dropped = false;
        std::uint64_t last_a = 0, last_b = 0;
        for (now = 0; now <= 3'500'000; now += 10'000) {
            (void)a.poll();
            (void)b.poll();
            REQUIRE(!a.broken());
            REQUIRE(!b.broken());
            for (bool to_b : {true, false}) {
                for (auto& bytes : take_datagrams(to_b ? a_output : b_output)) {
                    const auto decoded = decode_packet(bytes);
                    REQUIRE(decoded);
                    REQUIRE_EQ(
                        decoded.packet.control.type, ControlType::keepalive);
                    if (to_b && !dropped) {
                        dropped = true;
                        continue;
                    }
                    pending.push_back({now + 21'000, to_b, std::move(bytes)});
                }
            }
            for (auto it = pending.begin(); it != pending.end();) {
                if (it->due > now) {
                    ++it;
                    continue;
                }
                const auto decoded = decode_packet(it->bytes);
                (it->to_b ? b : a)
                    .process_packet(
                        decoded.packet, it->to_b ? a_endpoint : b_endpoint);
                (it->to_b ? last_b : last_a) = now;
                it = pending.erase(it);
            }
        }
        REQUIRE(dropped);
        REQUIRE(pending.size() <= 2U);
        // Total silence expires at the response-expiration boundary.
        REQUIRE_EQ(last_a, last_b);
        now = last_a + 5'110'000;
        (void)a.poll();
        (void)b.poll();
        REQUIRE(!a.broken());
        REQUIRE(!b.broken());
        ++now;
        (void)a.poll();
        (void)b.poll();
        REQUIRE(a.broken());
        REQUIRE(b.broken());
    }
}

TEST(compat_idle_readiness_runtime_deadlines_preserve_keepalive_and_timeout)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    std::uint64_t now = 0;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = Ipv4Endpoint::loopback(10000),
        .peer_socket_id = 43,
        .initial_sequence = SequenceNumber {100},
        .origin = ConnectionRuntime::Clock::now() + std::chrono::seconds {1},
        .peer_idle_timeout_milliseconds = 1500,
        .now_function = injected_now,
        .now_context = &now,
    }};
    auto result = runtime.poll();
    REQUIRE(result.receive_wait_safe);
    REQUIRE_EQ(result.next_work_delay, std::chrono::microseconds {375'000});
    now = 1'100'000;
    result = runtime.poll();
    REQUIRE(result.receive_wait_safe);
    REQUIRE_EQ(result.next_work_delay, std::chrono::microseconds {375'000});
    const auto packets = take_datagrams(output);
    REQUIRE_EQ(packets.size(), 1U);
    REQUIRE_EQ(decode_packet(packets.front()).packet.control.type,
        ControlType::keepalive);
    now = 5'110'000;
    REQUIRE_EQ(runtime.poll().next_work_delay, std::chrono::microseconds {1});
    REQUIRE(!runtime.broken());
    ++now;
    (void)runtime.poll();
    REQUIRE(runtime.broken());
}

TEST(compat_idle_readiness_application_read_advertises_reopened_window)
{
    IdleReadinessFixture fixture;
    UdpSocket source;
    REQUIRE_EQ(source.bind(IpEndpoint::loopback()), Error::none);
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 2), Error::none);
    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = fixture.channel,
            .peer = source.local_endpoint().endpoint,
            .peer_socket_id = 43,
            .initial_sequence = SequenceNumber {100},
            .flow_window_packets = 256,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
        });
    REQUIRE(fixture.channel->register_connection(42, runtime));
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = 42;
    packet.data.boundary = MessageBoundary::solo;
    packet.data.in_order = true;
    const std::array payload {std::byte {7}};
    packet.payload = payload;
    std::array<std::byte, 64> bytes {};
    for (unsigned index = 0; index < 2; ++index) {
        packet.data.sequence = SequenceNumber {100 + index};
        packet.data.message_number = 1 + index;
        const auto encoded = encode_packet(packet, bytes);
        REQUIRE(encoded);
        REQUIRE(source.send_to(std::span {bytes}.first(encoded.bytes_written),
            fixture.channel->socket.local_endpoint().endpoint));
    }
    const auto advertised_window = [&](unsigned expected) {
        std::lock_guard lock(fixture.output.mutex);
        for (const auto& bytes : fixture.output.values) {
            const auto decoded = decode_packet(bytes);
            if (decoded && decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type
                    == ControlType::acknowledgement) {
                const auto ack = decode_acknowledgement(decoded.packet);
                if (ack
                    && ack.acknowledgement.available_receive_buffer_packets
                        == expected) {
                    return true;
                }
            }
        }
        return false;
    };
    await_idle_readiness([&] {
        return advertised_window(0);
    });
    (void)take_datagrams(fixture.output);
    std::array<std::byte, 1> received {};
    for (unsigned index = 0; index < 2; ++index) {
        REQUIRE_EQ(runtime->receive_message(received, false, -1).status,
            MessageIoStatus::success);
        REQUIRE_EQ(received, payload);
    }
    await_idle_readiness([&] {
        return advertised_window(2);
    });
    await_idle_readiness([&] {
        return fixture.watcher->snapshot().armed == 1U;
    });
    REQUIRE(!runtime->broken());
}

TEST(compat_idle_readiness_application_read_reuses_scheduled_poll)
{
    for (const bool stream : {false, true}) {
        auto scheduler = std::make_shared<RuntimeScheduler>(
            RuntimeScheduler::Configuration {1, 8, 8});
        REQUIRE(scheduler->start());
        auto channel = std::make_shared<DatagramChannel>();
        REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
        // Stretch the normal polling interval so the assertion does not race a
        // two-millisecond timer. No wait for this timer is needed.
        channel->set_idle_wait_for_testing(std::chrono::seconds {10});
        REQUIRE(channel->start(scheduler, 0));
        await_idle_readiness([&] {
            return scheduler->snapshot().timers == 1U;
        });
        const auto before = scheduler->snapshot();
        SocketOptions options;
        if (stream) {
            REQUIRE_EQ(options.set(SocketOption::transmission_type,
                           static_cast<std::int64_t>(TransmissionType::file)),
                Error::none);
        }
        ConnectionRuntime runtime {{
            .channel = channel,
            .peer = Ipv4Endpoint::loopback(10000),
            .peer_socket_id = 43,
            .initial_sequence = SequenceNumber {100},
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
        }};
        const std::array payload {std::byte {7}};
        PacketView packet;
        packet.kind = PacketKind::data;
        packet.data.sequence = SequenceNumber {100};
        packet.data.message_number = 1;
        packet.data.boundary = MessageBoundary::solo;
        packet.payload = payload;
        runtime.process_packet(packet, Ipv4Endpoint::loopback(10000));
        std::array<std::byte, 1> received {};
        const auto read = stream ? runtime.receive_stream(received, false, -1)
                                 : runtime.receive_message(received, false, -1);
        REQUIRE_EQ(read.status, MessageIoStatus::success);
        REQUIRE_EQ(received, payload);
        REQUIRE_EQ(
            scheduler->snapshot().timers_canceled, before.timers_canceled);
        REQUIRE_EQ(
            scheduler->snapshot().timers_scheduled, before.timers_scheduled);
        // Actual outbound work must still interrupt that same timer immediately.
        channel->notify_send_work();
        REQUIRE_EQ(
            scheduler->snapshot().timers_canceled, before.timers_canceled + 1U);
        channel.reset();
        scheduler->stop();
    }
}

namespace {

struct QueuedReceiveSlice {
    std::size_t remaining = 0;
    std::size_t bytes = 16;
    std::size_t calls = 0;
    std::size_t consumed = 0;
    Error exhausted = Error::would_block;
    int exhausted_system_error = 0;

    UdpIoResult operator()(std::span<std::byte> destination) noexcept
    {
        ++calls;
        if (remaining == 0) {
            return {.error = exhausted, .system_error = exhausted_system_error};
        }
        --remaining;
        ++consumed;
        if (bytes > destination.size()) {
            return {.error = Error::buffer_too_small,
                .bytes_transferred = destination.size()};
        }
        // Canonical DATA for an unknown route, or an invalid short datagram.
        std::fill_n(destination.begin(), bytes, std::byte {});
        return {.bytes_transferred = bytes};
    }
};

} // namespace

#if defined(_WIN32)
TEST(compat_channel_windows_receive_errors_preserve_shared_udp_routes)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer_a = Ipv4Endpoint::loopback(9000);
    const auto peer_b = Ipv4Endpoint::loopback(9001);
    auto config = ConnectionRuntime::Configuration {
        .channel = channel,
        .peer = peer_a,
        .local_socket_id = 41,
        .peer_socket_id = 51,
        .initial_sequence = SequenceNumber {100},
        .origin = ConnectionRuntime::Clock::now(),
    };
    const auto first = std::make_shared<ConnectionRuntime>(config);
    config.peer = peer_b;
    config.local_socket_id = 42;
    config.peer_socket_id = 52;
    const auto second = std::make_shared<ConnectionRuntime>(config);
    REQUIRE(channel->register_connection(41, first));
    REQUIRE(channel->register_connection(42, second));

    const std::array errors {WSAECONNRESET, WSAENETRESET, WSAEINTR, WSAENOBUFS,
        WSAECONNREFUSED, WSAETIMEDOUT, WSAEHOSTUNREACH, WSAENETUNREACH,
        WSAENETDOWN};
    const std::array payload {std::byte {'x'}};
    std::array<std::byte, 64> wire {};
    const auto packet =
        encode_packet({.kind = PacketKind::data,
                          .data = {.sequence = SequenceNumber {100},
                              .message_number = 1,
                              .boundary = MessageBoundary::solo,
                              .destination_socket_id = 42},
                          .payload = payload},
            wire);
    REQUIRE(packet);
    std::size_t next = 0;
    auto receive = [&](std::span<std::byte> slot) noexcept -> UdpIoResult {
        if (next < errors.size()) {
            return {.error = Error::io_error, .system_error = errors[next++]};
        }
        if (next++ == errors.size()) {
            std::copy_n(wire.begin(), packet.bytes_written, slot.begin());
            return {.bytes_transferred = packet.bytes_written, .peer = peer_b};
        }
        return {.error = Error::would_block, .system_error = WSAEWOULDBLOCK};
    };
    (void)channel->run_once_for_testing(receive);
    REQUIRE(!first->broken());
    REQUIRE(!second->broken());
    REQUIRE_EQ(
        second->statistics(false, false).total.received_unique.packets, 1U);

    auto invalid_socket = [](std::span<std::byte>) noexcept -> UdpIoResult {
        return {.error = Error::io_error, .system_error = WSAENOTSOCK};
    };
    (void)channel->run_once_for_testing(invalid_socket);
    REQUIRE(first->broken());
    REQUIRE(second->broken());
}
#endif

TEST(compat_channel_same_pass_nak_rechecks_one_packet_gap)
{
    struct Case {
        std::vector<unsigned> trace;
        unsigned empty_datagrams;
        unsigned first_nak_read;
    };
    // Read 2 reveals the gap. Read 3 either fills it, exposes a later
    // original, or returns would_block. At the slice limit no read remains.
    for (const Case& scenario :
        {Case {{0, 2, 1, 3}, 0, 0}, Case {{0, 2, 3}, 0, 3}, Case {{0, 2}, 0, 3},
            Case {{0, 2}, 62, 64}}) {
        const auto& trace = scenario.trace;
        const bool swapped = scenario.first_nak_read == 0;
        const auto sender_channel = std::make_shared<DatagramChannel>();
        const auto receiver_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams sender_output, feedback;
        sender_channel->set_send_hook_for_testing(
            capture_datagram, &sender_output);
        receiver_channel->set_send_hook_for_testing(
            capture_datagram, &feedback);
        const auto peer = Ipv4Endpoint::loopback(9000);
        std::uint64_t now = 1000;
        const ConnectionRuntime::Configuration config {
            .channel = sender_channel,
            .peer = peer,
            .peer_socket_id = 42,
            .initial_sequence = SequenceNumber {103},
            .negotiated_options = {.periodic_nak = false,
                .retransmit_flag = true},
            .origin = ConnectionRuntime::Clock::now(),
            .now_function = injected_now,
            .now_context = &now,
        };
        ConnectionRuntime sender {config};
        auto receiver_config = config;
        receiver_config.channel = receiver_channel;
        auto receiver = std::make_shared<ConnectionRuntime>(receiver_config);
        REQUIRE(receiver_channel->register_connection(42, receiver));
        std::vector<std::vector<std::byte>> originals;
        for (unsigned index = 0; index < 4; ++index) {
            const std::array payload {static_cast<std::byte>(index)};
            REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
                MessageIoStatus::success);
            now += 1000;
            (void)sender.poll();
            for (auto& bytes : take_datagrams(sender_output)) {
                const auto packet = decode_packet(bytes);
                REQUIRE(packet);
                if (packet.packet.kind == PacketKind::data) {
                    REQUIRE_EQ(packet.packet.data.sequence,
                        SequenceNumber {103 + index});
                    originals.push_back(std::move(bytes));
                }
            }
        }
        REQUIRE_EQ(originals.size(), 4U);
        const auto slice_start = now;
        std::size_t next = 0;
        auto receive = [&](std::span<std::byte> slot) noexcept -> UdpIoResult {
            ++now; // One logical tick per nonblocking receive attempt.
            if (now - slice_start <= scenario.empty_datagrams)
                return {.bytes_transferred = 0, .peer = peer};
            if (next == trace.size())
                return {.error = Error::would_block};
            const auto& bytes = originals[trace[next++]];
            std::copy(bytes.begin(), bytes.end(), slot.begin());
            return {.bytes_transferred = bytes.size(), .peer = peer};
        };
        (void)receiver_channel->run_once_for_testing(receive);
        std::size_t naks = 0;
        for (const auto& bytes : take_datagrams(feedback)) {
            const auto decoded = decode_packet(bytes);
            REQUIRE(decoded);
            if (decoded.packet.control.type
                == ControlType::negative_acknowledgement) {
                const auto loss = decode_loss_range(decoded.packet.payload);
                REQUIRE(loss);
                REQUIRE_EQ(loss.range.first, SequenceNumber {104});
                REQUIRE_EQ(loss.range.last, SequenceNumber {104});
                REQUIRE_EQ(decoded.packet.control.timestamp.value(),
                    slice_start + scenario.first_nak_read);
                ++naks;
            }
            sender.process_packet(decoded.packet, peer);
        }
        (void)sender.poll();
        std::size_t retransmissions = 0;
        for (const auto& bytes : take_datagrams(sender_output)) {
            const auto decoded = decode_packet(bytes);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                REQUIRE(decoded.packet.data.retransmitted);
                REQUIRE_EQ(decoded.packet.data.sequence, SequenceNumber {104});
                ++retransmissions;
                receiver->process_packet(decoded.packet, peer);
            }
        }
        REQUIRE_EQ(naks, swapped ? 0U : 1U);
        REQUIRE_EQ(retransmissions, swapped ? 0U : 1U);
        const unsigned delivered = trace.size() == 2 ? 3 : 4;
        for (unsigned index = 0; index < delivered; ++index) {
            std::array<std::byte, 1> payload {};
            REQUIRE_EQ(receiver->receive_message(payload, false, -1).status,
                MessageIoStatus::success);
            REQUIRE_EQ(payload[0], static_cast<std::byte>(index));
        }
    }
}

TEST(compat_channel_receive_slice_invalidates_cache_when_route_changes)
{
    FairnessFixture fixture;
    const auto original = fixture.add(1);
    const auto replacement = fixture.add(1, 0, false);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 94}, .port = 15'094};
    constexpr std::array payloads {std::byte {1}, std::byte {2}};
    std::array<std::array<std::byte, packet_header_size + 1>, 2> datagrams {};
    for (std::size_t index = 0; index < datagrams.size(); ++index) {
        REQUIRE(encode_packet(
            {.kind = PacketKind::data,
                .data = {.sequence = SequenceNumber {700},
                    .message_number = 1,
                    .boundary = MessageBoundary::solo,
                    .destination_socket_id = 1},
                .payload = std::span {payloads}.subspan(index, 1)},
            datagrams[index]));
    }

    std::barrier phase {2};
    bool registered = false;
    std::thread mutator([&] {
        phase.arrive_and_wait();
        fixture.channel->unregister_connection(1);
        registered = fixture.channel->register_connection(1, replacement);
        phase.arrive_and_wait();
    });
    std::size_t next = 0;
    auto receive = [&](std::span<std::byte> slot) noexcept -> UdpIoResult {
        if (next == datagrams.size())
            return {.error = Error::would_block};
        if (next == 1U) {
            // Replace the route after the first packet populated the cache
            // and before the next packet is dispatched within the same slice.
            phase.arrive_and_wait();
            phase.arrive_and_wait();
        }
        const auto& datagram = datagrams[next++];
        std::ranges::copy(datagram, slot.begin());
        return {.bytes_transferred = datagram.size(), .peer = peer};
    };
    (void)fixture.channel->run_once_for_testing(receive);
    mutator.join();

    REQUIRE(registered);
    std::array<std::byte, 1> received {};
    REQUIRE_EQ(original->receive_message(received, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(received.front(), payloads.front());
    REQUIRE_EQ(replacement->receive_message(received, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(received.front(), payloads.back());
}

TEST(compat_channel_receive_slice_drained_burst_preserves_the_poll_wait)
{
    for (const std::size_t packets : {0U, 1U, 63U}) {
        DatagramChannel channel;
        QueuedReceiveSlice input {.remaining = packets};
        const auto result = channel.run_once_for_testing(input);
        REQUIRE(!result.immediate_work);
        REQUIRE(result.next_work_delay.has_value());
        REQUIRE(*result.next_work_delay > std::chrono::microseconds::zero());
        REQUIRE_EQ(input.consumed, packets);
        REQUIRE_EQ(input.calls, packets + 1U); // Includes the empty read.
    }
}

TEST(compat_channel_receive_slice_full_budget_retains_immediate_continuation)
{
    for (const std::size_t packets : {64U, 65U}) {
        DatagramChannel channel;
        QueuedReceiveSlice input {.remaining = packets};
        const auto first = channel.run_once_for_testing(input);
        REQUIRE(first.immediate_work);
        REQUIRE(!first.next_work_delay.has_value());
        REQUIRE_EQ(input.calls, 64U); // No 65th read, including an empty probe.
        REQUIRE_EQ(input.remaining, packets - 64U);
        REQUIRE(!channel.run_once_for_testing(input).immediate_work);
        REQUIRE_EQ(input.consumed, packets);
        REQUIRE_EQ(input.calls, packets + 1U);
    }
}

TEST(compat_channel_receive_slice_discarded_packets_follow_the_same_budget)
{
    for (const std::size_t bytes : {0U, 1U, 1'501U}) {
        DatagramChannel channel;
        QueuedReceiveSlice input {.remaining = 1, .bytes = bytes};
        REQUIRE(!channel.run_once_for_testing(input).immediate_work);
        REQUIRE_EQ(input.consumed, 1U);
        REQUIRE_EQ(input.calls, 2U);
        input.remaining = 64;
        const auto before = input.calls;
        REQUIRE(channel.run_once_for_testing(input).immediate_work);
        REQUIRE_EQ(input.calls - before, 64U);
        REQUIRE_EQ(input.consumed, 65U);
        REQUIRE(!channel.run_once_for_testing(input).immediate_work);
        REQUIRE_EQ(input.calls - before, 65U);
    }
}

TEST(compat_channel_receive_slice_partial_arrival_can_drain_before_budget)
{
    DatagramChannel channel;
    QueuedReceiveSlice input {.remaining = 31};
    REQUIRE(!channel.run_once_for_testing(input).immediate_work);
    REQUIRE_EQ(input.calls, 32U);
    input.remaining = 34; // The rest of a 65-packet burst arrives later.
    REQUIRE(!channel.run_once_for_testing(input).immediate_work);
    REQUIRE_EQ(input.consumed, 65U);
    REQUIRE_EQ(input.calls, 67U);
}

TEST(compat_channel_receive_slice_io_error_marks_connections_broken)
{
    FairnessFixture fixture;
    auto runtime = fixture.add(1);
    QueuedReceiveSlice input {.exhausted = Error::io_error};
    (void)fixture.channel->run_once_for_testing(input);
    REQUIRE_EQ(input.calls, 1U);
    REQUIRE(runtime->broken());
}

TEST(compat_channel_receive_slice_transient_report_keeps_connections)
{
    // A queued ICMP error for one peer (Winsock WSAECONNRESET, POSIX
    // ECONNREFUSED) or an interrupted call is not a fault of the shared
    // UDP socket: the other routes must stay connected.
#if defined(_WIN32)
    constexpr int transient_error = WSAECONNRESET;
    constexpr int fatal_error = WSAENOTSOCK;
#else
    constexpr int transient_error = ECONNREFUSED;
    constexpr int fatal_error = EBADF;
#endif
    REQUIRE(UdpSocket::is_transient_receive_error(transient_error));
    REQUIRE(!UdpSocket::is_transient_receive_error(fatal_error));
    FairnessFixture fixture;
    auto runtime = fixture.add(1);
    QueuedReceiveSlice input {.remaining = 1,
        .exhausted = Error::io_error,
        .exhausted_system_error = transient_error};
    (void)fixture.channel->run_once_for_testing(input);
    // Every attempt after the datagram reports the transient condition;
    // the slice skips each one until its receive budget is spent.
    REQUIRE_EQ(input.calls, 64U);
    REQUIRE_EQ(input.consumed, 1U);
    REQUIRE(!runtime->broken());

    QueuedReceiveSlice fatal {
        .exhausted = Error::io_error, .exhausted_system_error = fatal_error};
    (void)fixture.channel->run_once_for_testing(fatal);
    REQUIRE(runtime->broken());
}

TEST(compat_channel_receive_slice_native_socket_dispatches_after_readiness)
{
    DatagramChannel channel;
    UdpSocket sender;
    REQUIRE_EQ(channel.socket.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE_EQ(sender.bind(IpEndpoint::loopback()), Error::none);
    const auto destination = channel.socket.local_endpoint();
    const auto source = sender.local_endpoint();
    REQUIRE(destination);
    REQUIRE(source);
    auto inbox = std::make_shared<DatagramInbox>(1);
    REQUIRE(channel.register_setup_inbox(42, source.endpoint, inbox));
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = 42;
    const std::array payload {std::byte {7}};
    packet.payload = payload;
    std::array<std::byte, 64> bytes {};
    const auto encoded = encode_packet(packet, bytes);
    REQUIRE(encoded);
    REQUIRE(sender.send_to(
        std::span {bytes}.first(encoded.bytes_written), destination.endpoint));
    const auto ready = channel.socket.wait_readable(2'000);
    REQUIRE(ready);
    REQUIRE(ready.ready);
    REQUIRE(!channel.run_once_for_testing().immediate_work);
    DatagramEnvelope received;
    REQUIRE_EQ(inbox->pop_for(received, std::chrono::milliseconds {0}),
        InboxPopStatus::received);
    REQUIRE_EQ(received.size, encoded.bytes_written);
    REQUIRE(std::equal(bytes.begin(), bytes.begin() + encoded.bytes_written,
        received.bytes.begin()));
    REQUIRE_EQ(received.peer, source.endpoint);
    REQUIRE(!inbox->ready());
}

TEST(compat_channel_receive_slice_keeps_pending_send_and_round_continuations)
{
    FairnessFixture fixture;
    fixture.add(1, 70);
    QueuedReceiveSlice input {.remaining = 1};
    REQUIRE(fixture.channel->run_once_for_testing(input).immediate_work);
    REQUIRE_EQ(fixture.attempted_ids.size(), 64U);
    (void)fixture.channel->run_once_for_testing(input);
    REQUIRE_EQ(fixture.attempted_ids.size(), 70U);
    REQUIRE_EQ(input.consumed, 1U);

    FairnessFixture idle;
    for (std::uint32_t id = 1; id <= 65; ++id) {
        idle.add(id);
    }
    // No native receive on the fixture's unbound socket: Winsock reports an
    // I/O error there instead of an empty queue, breaking every idle route.
    QueuedReceiveSlice empty_input;
    REQUIRE(idle.channel->run_once_for_testing(empty_input).immediate_work);
    REQUIRE_EQ(idle.clocks.back()->reads, 0U);
    (void)idle.channel->run_once_for_testing(empty_input);
    // A real scheduler delay can expire the earlier 2 ms deadline and
    // legitimately request immediate work again. Check the completed route
    // sweep here; deadline behavior uses the injected channel clock below.
    const auto reads_per_poll = idle.clocks.front()->reads;
    REQUIRE(reads_per_poll != 0U);
    for (const auto& clock : idle.clocks) {
        REQUIRE_EQ(clock->reads, reads_per_poll);
    }
    REQUIRE_EQ(empty_input.calls, 2U);
    for (const auto& runtime : idle.runtimes) {
        REQUIRE(!runtime->broken());
    }
    REQUIRE(idle.attempted_ids.empty());
}

TEST(compat_channel_fairness_idle_round_preserves_elapsed_deadline)
{
    for (const auto elapsed :
        {std::chrono::microseconds {0}, std::chrono::microseconds {2'000}}) {
        FairnessFixture fixture;
        for (std::uint32_t id = 1; id <= 65; ++id) {
            fixture.add(id);
        }
        REQUIRE(fixture.poll().immediate_work);
        REQUIRE_EQ(fixture.clocks.back()->reads, 0U);
        const auto result = fixture.poll(elapsed);
        REQUIRE_EQ(result.immediate_work, elapsed.count() != 0);
        if (elapsed.count() == 0) {
            REQUIRE_EQ(result.next_work_delay, std::chrono::milliseconds {2});
        } else {
            REQUIRE(!result.next_work_delay.has_value());
        }
        const auto reads_per_poll = fixture.clocks.front()->reads;
        REQUIRE(reads_per_poll != 0U);
        for (const auto& clock : fixture.clocks) {
            REQUIRE_EQ(clock->reads, reads_per_poll);
        }
        REQUIRE(fixture.attempted_ids.empty());
    }
}

TEST(compat_runtime_close_backpressure_releases_the_scheduler_shard)
{
    struct RetryGate {
        std::mutex mutex;
        std::condition_variable changed;
        bool entered = false;
        bool released = false;

        static void pause(void* context) noexcept
        {
            auto& gate = *static_cast<RetryGate*>(context);
            std::unique_lock lock(gate.mutex);
            gate.entered = true;
            gate.changed.notify_all();
            gate.changed.wait(lock, [&] {
                return gate.released;
            });
        }
    } gate;
    auto scheduler = std::make_shared<RuntimeScheduler>(
        RuntimeScheduler::Configuration {1, 8, 8});
    REQUIRE(scheduler->start());
    auto channel = std::make_shared<DatagramChannel>();
    BackpressureOutput blocked_output;
    channel->set_send_hook_for_testing(backpressure_datagram, &blocked_output);
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type, 1), Error::none);
    std::uint64_t now = 100;
    const Ipv4Endpoint peer {.address = {192, 0, 2, 91}, .port = 15091};
    ConnectionRuntime closing {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 910,
        .initial_sequence = SequenceNumber {700},
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
        .close_retry_hook_for_testing = RetryGate::pause,
        .close_retry_context_for_testing = &gate}};
    const std::array payload {std::byte {'x'}};
    PacketView data {.kind = PacketKind::data,
        .data = {.sequence = SequenceNumber {700},
            .message_number = 1,
            .boundary = MessageBoundary::solo},
        .payload = payload};
    closing.process_packet(data, peer);

    auto healthy_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams healthy_output;
    healthy_channel->set_send_hook_for_testing(
        capture_datagram, &healthy_output);
    ConnectionRuntime healthy {{.channel = healthy_channel,
        .peer = peer,
        .peer_socket_id = 911,
        .initial_sequence = SequenceNumber {900},
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now}};
    REQUIRE_EQ(healthy.queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);

    struct PollTask {
        ConnectionRuntime* closing;
        ConnectionRuntime* healthy;
        PacketView data;
        Ipv4Endpoint peer;
        std::promise<MessageIoStatus> completed;

        static void run(void* context) noexcept
        {
            auto& task = *static_cast<PollTask*>(context);
            (void)task.closing->poll();
            // A queued receive and a concurrent duplicate close must not
            // extend or replace the FIFO owned by the first close caller.
            task.closing->process_packet(task.data, task.peer);
            const auto queued = task.closing->queue_message(
                task.data.payload, 0, true, false, -1);
            task.closing->close();
            (void)task.healthy->poll();
            task.completed.set_value(queued.status);
        }
    };
    auto task = std::make_shared<PollTask>();
    task->closing = &closing;
    task->healthy = &healthy;
    task->data = data;
    task->data.data.sequence = SequenceNumber {701};
    task->data.data.message_number = 2;
    task->peer = peer;
    auto completed = task->completed.get_future();
    auto closer = std::async(std::launch::async, [&] {
        closing.close();
    });
    bool retry_entered;
    {
        std::unique_lock lock(gate.mutex);
        retry_entered =
            gate.changed.wait_for(lock, std::chrono::seconds {2}, [&] {
                return gate.entered;
            });
    }
    const auto submitted =
        scheduler->submit(0, {.function = PollTask::run, .context = task});
    // The retry gate, rather than a sub-10 ms timing assertion, keeps close
    // suspended until this same-shard poll and the healthy send complete.
    const bool shard_progress = completed.wait_for(std::chrono::seconds {2})
        == std::future_status::ready;
    const auto healthy_datagrams = take_datagrams(healthy_output);
    {
        std::lock_guard lock(gate.mutex);
        gate.released = true;
    }
    gate.changed.notify_all();
    closer.get();
    scheduler->stop();
    // Always release the gate and join both workers before asserting, so
    // this regression also fails cleanly with the old close implementation.
    REQUIRE(retry_entered);
    REQUIRE_EQ(submitted, RuntimeScheduler::SubmitStatus::accepted);
    REQUIRE(shard_progress);
    REQUIRE_EQ(completed.get(), MessageIoStatus::local_closed);
    REQUIRE_EQ(healthy_datagrams.size(), 1U);
    REQUIRE_EQ(
        decode_packet(healthy_datagrams.front()).packet.kind, PacketKind::data);
    REQUIRE(take_datagrams(blocked_output.accepted).empty());
    for (const auto& attempt : blocked_output.attempts) {
        const auto packet = decode_packet(attempt);
        REQUIRE(packet);
        REQUIRE_EQ(packet.packet.control.type, ControlType::acknowledgement);
        const auto ack = decode_acknowledgement(packet.packet);
        REQUIRE(ack);
        REQUIRE_EQ(ack.acknowledgement.next_sequence, SequenceNumber {701});
    }
}

TEST(compat_runtime_first_shard_close_hands_off_drain_and_keeps_owners_alive)
{
    // Both paths must leave the shard available. Only the owning boundary
    // can hand retries off and retain the channel while they run.
    for (const bool handoff : {false, true}) {
        struct RetryGate {
            std::mutex mutex;
            std::condition_variable changed;
            bool entered = false;
            bool released = false;
            static void pause(void* context) noexcept
            {
                auto& gate = *static_cast<RetryGate*>(context);
                std::unique_lock lock(gate.mutex);
                gate.entered = true;
                gate.changed.notify_all();
                gate.changed.wait(lock, [&] {
                    return gate.released;
                });
            }
        } gate;
        auto scheduler = std::make_shared<RuntimeScheduler>(
            RuntimeScheduler::Configuration {1, 8, 8});
        auto executor = std::make_shared<RuntimeWorkExecutor>(
            RuntimeWorkExecutor::Configuration {1, 8});
        REQUIRE(scheduler->start());
        REQUIRE(executor->start());
        REQUIRE(!RuntimeScheduler::on_worker_thread());
        auto channel = std::make_shared<DatagramChannel>();
        BackpressureOutput output;
        channel->set_send_hook_for_testing(backpressure_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::transmission_type, 1), Error::none);
        std::uint64_t now = 100;
        const Ipv4Endpoint peer {.address = {192, 0, 2, 91}, .port = 15091};
        auto closing = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = channel,
                .peer = peer,
                .peer_socket_id = 910,
                .initial_sequence = SequenceNumber {700},
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .now_function = injected_now,
                .now_context = &now,
                .close_retry_hook_for_testing = RetryGate::pause,
                .close_retry_context_for_testing = &gate});
        const std::array payload {std::byte {'x'}};
        PacketView data {.kind = PacketKind::data,
            .data = {.sequence = SequenceNumber {700},
                .message_number = 1,
                .boundary = MessageBoundary::solo},
            .payload = payload};
        closing->process_packet(data, peer);

        auto healthy_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams healthy_output;
        healthy_channel->set_send_hook_for_testing(
            capture_datagram, &healthy_output);
        auto healthy = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = healthy_channel,
                .peer = peer,
                .peer_socket_id = 911,
                .initial_sequence = SequenceNumber {900},
                .options = options,
                .origin = ConnectionRuntime::Clock::now()});
        REQUIRE_EQ(healthy->queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);

        struct CloseTask {
            std::shared_ptr<ConnectionRuntime> runtime;
            std::shared_ptr<RuntimeWorkExecutor> executor;
            bool handoff;
            std::promise<bool> completed;
            static void run(void* context) noexcept
            {
                auto& task = *static_cast<CloseTask*>(context);
                const bool on_shard = RuntimeScheduler::on_worker_thread();
                if (task.handoff) {
                    close_connection_runtime(task.runtime, task.executor);
                } else {
                    task.runtime->close();
                }
                task.completed.set_value(on_shard);
            }
        };
        auto close_task = std::make_shared<CloseTask>();
        close_task->runtime = closing;
        close_task->executor = executor;
        close_task->handoff = handoff;
        auto closed = close_task->completed.get_future();
        const auto close_status = scheduler->submit(
            0, {.function = CloseTask::run, .context = close_task});
        close_task.reset();
        bool entered = false;
        if (handoff) {
            std::unique_lock lock(gate.mutex);
            entered =
                gate.changed.wait_for(lock, std::chrono::seconds {2}, [&] {
                    return gate.entered;
                });
        }
        struct HealthyTask {
            std::shared_ptr<ConnectionRuntime> runtime;
            std::promise<void> completed;
            static void run(void* context) noexcept
            {
                auto& task = *static_cast<HealthyTask*>(context);
                (void)task.runtime->poll();
                task.completed.set_value();
            }
        };
        auto healthy_task = std::make_shared<HealthyTask>();
        healthy_task->runtime = healthy;
        auto progressed = healthy_task->completed.get_future();
        const auto healthy_status = scheduler->submit(
            0, {.function = HealthyTask::run, .context = healthy_task});
        const bool shard_progress =
            progressed.wait_for(std::chrono::seconds {2})
            == std::future_status::ready;
        if (!handoff) {
            std::lock_guard lock(gate.mutex);
            entered = gate.entered;
        }
        const auto before_release = take_datagrams(healthy_output);
        const auto closed_send =
            closing->queue_message(payload, 0, true, false, -1).status;
        closing->close(); // Duplicate must not take over the pending drain.
        std::weak_ptr<ConnectionRuntime> weak_runtime = closing;
        std::weak_ptr<DatagramChannel> weak_channel = channel;
        closing.reset();
        channel.reset();
        const bool owners_retained =
            !weak_runtime.expired() && !weak_channel.expired();
        {
            std::lock_guard lock(gate.mutex);
            gate.released = true;
        }
        gate.changed.notify_all();
        scheduler->stop();
        executor->stop();
        REQUIRE_EQ(entered, handoff);
        REQUIRE_EQ(close_status, RuntimeScheduler::SubmitStatus::accepted);
        REQUIRE_EQ(healthy_status, RuntimeScheduler::SubmitStatus::accepted);
        REQUIRE(shard_progress);
        REQUIRE(closed.get());
        REQUIRE_EQ(before_release.size(), 1U);
        REQUIRE_EQ(closed_send, MessageIoStatus::local_closed);
        REQUIRE(owners_retained == handoff);
        REQUIRE(weak_runtime.expired());
        REQUIRE(weak_channel.expired());
        const auto sent = take_datagrams(output.accepted);
        REQUIRE(sent.empty());
    }
}

TEST(
    compat_runtime_shard_close_preserves_ack_order_and_resource_failure_cleanup)
{
    // Available executor, full queue, stopped executor, and a send-only
    // close with a full queue. Rejection must finish without retry pauses.
    for (int scenario = 0; scenario < 4; ++scenario) {
        const bool send_only = scenario == 3;
        const bool executor_full = scenario == 1 || send_only;
        auto scheduler = std::make_shared<RuntimeScheduler>(
            RuntimeScheduler::Configuration {1, 8, 8});
        auto executor = std::make_shared<RuntimeWorkExecutor>(
            RuntimeWorkExecutor::Configuration {1, 1});
        REQUIRE(scheduler->start());
        REQUIRE(executor->start());
        struct WorkGate {
            std::mutex mutex;
            std::condition_variable changed;
            bool entered = false;
            bool released = false;
            static void run(void* context) noexcept
            {
                auto& gate = *static_cast<WorkGate*>(context);
                std::unique_lock lock(gate.mutex);
                gate.entered = true;
                gate.changed.notify_all();
                gate.changed.wait(lock, [&] {
                    return gate.released;
                });
            }
        };
        auto work_gate = std::make_shared<WorkGate>();
        if (executor_full) {
            REQUIRE_EQ(executor->submit(
                           {.function = WorkGate::run, .context = work_gate}),
                RuntimeWorkExecutor::SubmitStatus::accepted);
            bool entered;
            {
                std::unique_lock lock(work_gate->mutex);
                entered = work_gate->changed.wait_for(
                    lock, std::chrono::seconds {2}, [&] {
                        return work_gate->entered;
                    });
            }
            // Release before any assertion if a resource failure occurs.
            const auto queued = executor->submit(
                {.function = [](void*) noexcept { }, .context = work_gate});
            if (!entered
                || queued != RuntimeWorkExecutor::SubmitStatus::accepted) {
                {
                    std::lock_guard lock(work_gate->mutex);
                    work_gate->released = true;
                }
                work_gate->changed.notify_all();
                executor->stop();
            }
            REQUIRE(entered);
            REQUIRE_EQ(queued, RuntimeWorkExecutor::SubmitStatus::accepted);
        } else if (scenario == 2) {
            executor->stop();
        }
        auto channel = std::make_shared<DatagramChannel>();
        BackpressureOutput output;
        // Exercise ACK then SHUTDOWN on accepted work; exercise permanently
        // blocked FIFO and a frozen protocol clock on resource-failure paths.
        output.blocked = scenario != 0;
        channel->set_send_hook_for_testing(backpressure_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::transmission_type, 1), Error::none);
        std::uint64_t now = 100;
        const Ipv4Endpoint peer {.address = {192, 0, 2, 91}, .port = 15091};
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = channel,
                .peer = peer,
                .peer_socket_id = 910,
                .initial_sequence = SequenceNumber {700},
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .now_function = injected_now,
                .now_context = &now});
        const std::array payload {std::byte {'x'}};
        PacketView data {.kind = PacketKind::data,
            .data = {.sequence = SequenceNumber {700},
                .message_number = 1,
                .boundary = MessageBoundary::solo},
            .payload = payload};
        if (!send_only)
            runtime->process_packet(data, peer);
        struct CloseTask {
            std::shared_ptr<ConnectionRuntime> runtime;
            std::shared_ptr<RuntimeWorkExecutor> executor;
            std::promise<void> completed;
            static void run(void* context) noexcept
            {
                auto& task = *static_cast<CloseTask*>(context);
                close_connection_runtime(task.runtime, task.executor);
                task.completed.set_value();
            }
        };
        auto task = std::make_shared<CloseTask>();
        task->runtime = runtime;
        task->executor = executor;
        auto completed = task->completed.get_future();
        const auto submitted =
            scheduler->submit(0, {.function = CloseTask::run, .context = task});
        const bool finished = completed.wait_for(std::chrono::seconds {2})
            == std::future_status::ready;
        // Always unblock and join before assertions, including failure paths.
        {
            std::lock_guard lock(work_gate->mutex);
            work_gate->released = true;
        }
        work_gate->changed.notify_all();
        scheduler->stop();
        executor->stop();
        REQUIRE_EQ(submitted, RuntimeScheduler::SubmitStatus::accepted);
        REQUIRE(finished);
        const auto snapshot = executor->snapshot();
        REQUIRE_EQ(snapshot.rejected_full, executor_full ? 1U : 0U);
        REQUIRE_EQ(snapshot.rejected_stopped, scenario == 2 ? 1U : 0U);
        REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::local_closed);
        const auto sent = take_datagrams(output.accepted);
        if (scenario == 0) {
            REQUIRE_EQ(sent.size(), 2U);
            REQUIRE_EQ(decode_packet(sent[0]).packet.control.type,
                ControlType::acknowledgement);
            REQUIRE_EQ(decode_packet(sent[1]).packet.control.type,
                ControlType::shutdown);
        } else {
            REQUIRE(sent.empty());
            REQUIRE_EQ(output.attempts.size(), 1U);
            const auto packet = decode_packet(output.attempts.front());
            REQUIRE(packet);
            REQUIRE_EQ(packet.packet.kind, PacketKind::control);
            const auto expected = send_only ? ControlType::shutdown
                                            : ControlType::acknowledgement;
            REQUIRE_EQ(packet.packet.control.type, expected);
            REQUIRE_EQ(runtime->poll().immediate_work, false);
        }
    }
}

TEST(compat_runtime_file_close_flushes_ack_before_shutdown_with_bounded_retries)
{
    // Successful send, transient backpressure, permanent backpressure,
    // hard I/O failure, and an ACK already queued by the cadence poll.
    for (int scenario = 0; scenario < 5; ++scenario) {
        auto channel = std::make_shared<DatagramChannel>();
        BackpressureOutput output;
        output.blocked = scenario != 0;
        output.alternate = scenario == 1 || scenario == 4;
        if (scenario == 3)
            output.failure = Error::io_error;
        channel->set_send_hook_for_testing(backpressure_datagram, &output);
        std::uint64_t now = 100;
        Ipv4Endpoint peer {.address = {192, 0, 2, 91}, .port = 15091};
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::transmission_type, 1), Error::none);
        ConnectionRuntime runtime {{.channel = channel,
            .peer = peer,
            .peer_socket_id = 910,
            .initial_sequence = SequenceNumber {700},
            .flow_window_packets = 64,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .now_function = injected_now,
            .now_context = &now}};
        const std::array payload {std::byte {'x'}};
        PacketView data {.kind = PacketKind::data,
            .data = {.sequence = SequenceNumber {700},
                .message_number = 1,
                .boundary = MessageBoundary::solo},
            .payload = payload};
        runtime.process_packet(data, peer);
        REQUIRE(output.attempts.empty());
        if (scenario == 4) {
            now = 11'000;
            (void)runtime.poll();
            REQUIRE_EQ(output.attempts.size(), 1U);
        }
        // Keep the injected clock frozen during close: retry termination must
        // depend on real elapsed time, not on this test clock advancing.
        runtime.close();
        const auto sent = take_datagrams(output.accepted);
        REQUIRE(!output.attempts.empty());
        REQUIRE(output.attempts.size() <= 12U);
        if (scenario == 2 || scenario == 3) {
            REQUIRE(sent.empty());
            for (const auto& attempt : output.attempts) {
                const auto decoded = decode_packet(attempt);
                REQUIRE(decoded);
                REQUIRE_EQ(
                    decoded.packet.control.type, ControlType::acknowledgement);
            }
            REQUIRE_EQ(runtime.broken(), scenario == 3);
        } else {
            REQUIRE_EQ(sent.size(), 2U);
            const auto ack = decode_packet(sent[0]);
            REQUIRE(ack);
            REQUIRE_EQ(ack.packet.control.type, ControlType::acknowledgement);
            const auto decoded_ack = decode_acknowledgement(ack.packet);
            REQUIRE(decoded_ack);
            REQUIRE_EQ(decoded_ack.acknowledgement.next_sequence,
                SequenceNumber {701});
            REQUIRE_EQ(decode_packet(sent[1]).packet.control.type,
                ControlType::shutdown);
        }
        const auto attempts = output.attempts.size();
        runtime.close();
        output.blocked = false;
        now += 20'000;
        (void)runtime.poll();
        REQUIRE_EQ(output.attempts.size(), attempts);
    }
}

TEST(
    compat_runtime_checks_sequence_budget_before_udp_and_counts_expired_packets)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        for (const bool invalid_position : {false, true}) {
            const CryptoConfiguration configuration {
                .passphrase = "runtime budget fixture",
                .mode = mode,
                .enable_aes_gcm = true,
                .refresh_rate_packets = 64,
                .preannouncement_packets = 8};
            auto crypto = std::make_shared<CryptoSession>(configuration);
            CryptoSession receiver {configuration};
            REQUIRE_EQ(crypto->start_initiator(), Error::none);
            REQUIRE_EQ(receiver.accept_key_material(
                           crypto->pending_key_material(), true),
                Error::none);
            REQUIRE_EQ(crypto->acknowledge_key_material(
                           receiver.key_material_response(), true),
                Error::none);
            confirm_directional_test_keys(*crypto, receiver);
            if (invalid_position) {
                // A transport must never restart the monotonic stream beneath
                // an existing key. The first runtime packet must not escape.
                REQUIRE_EQ(crypto->prepare_data_packet(3), Error::none);
                REQUIRE_EQ(crypto->note_data_packet_sent(), Error::none);
            }
            auto channel = std::make_shared<DatagramChannel>();
            CapturedDatagrams output;
            channel->set_send_hook_for_testing(capture_datagram, &output);
            SocketOptions options;
            REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 1),
                Error::none);
            std::uint64_t now = 100;
            ConnectionRuntime runtime {{.channel = channel,
                .peer =
                    Ipv4Endpoint {.address = {192, 0, 2, 91}, .port = 15091},
                .peer_socket_id = 910,
                .initial_sequence = SequenceNumber {SequenceNumber::mask},
                .flow_window_packets = 64,
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = crypto,
                .now_function = injected_now,
                .now_context = &now}};
            const std::array one {std::byte {1}};
            REQUIRE_EQ(
                runtime.queue_message(one, 0, true, false, -1, -1).status,
                MessageIoStatus::success);
            (void)runtime.poll();
            auto sent = take_datagrams(output);
            if (invalid_position) {
                REQUIRE(runtime.broken());
                REQUIRE(std::none_of(
                    sent.begin(), sent.end(), [](const auto& bytes) {
                        const auto packet = decode_packet(bytes);
                        return packet && packet.packet.kind == PacketKind::data;
                    }));
                continue;
            }
            REQUIRE_EQ(crypto->packets_on_active_key(), 1U);
            const std::array three {
                std::byte {2}, std::byte {3}, std::byte {4}};
            REQUIRE_EQ(
                runtime.queue_message(three, 0, true, false, -1, 1).status,
                MessageIoStatus::success);
            REQUIRE_EQ(
                runtime.queue_message(one, 0, true, false, -1, -1).status,
                MessageIoStatus::success);
            now += 2'000;
            (void)runtime.poll();
            REQUIRE(!runtime.broken());
            REQUIRE_EQ(crypto->packets_on_active_key(), 5U);
            sent = take_datagrams(output);
            std::size_t data_count = 0;
            for (const auto& bytes : sent) {
                const auto packet = decode_packet(bytes);
                if (packet && packet.packet.kind == PacketKind::data) {
                    REQUIRE_EQ(packet.packet.data.sequence, SequenceNumber {3});
                    ++data_count;
                }
            }
            REQUIRE_EQ(data_count, 1U);
        }
    }
}

TEST(compat_runtime_optional_receiver_answers_repeated_bad_key_requests)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 43}, .port = 14203};
    SocketOptions options;
    REQUIRE_EQ(options.set_passphrase("receiver wrong secret"), Error::none);
    REQUIRE_EQ(options.set(SocketOption::enforced_encryption, 0), Error::none);
    CryptoSession initiator {
        {.passphrase = "sender other secret", .key_length = 16}};
    REQUIRE_EQ(initiator.start_initiator(), Error::none);
    auto crypto = std::make_shared<CryptoSession>(CryptoConfiguration {
        .passphrase = "receiver wrong secret", .key_length = 16});
    REQUIRE_EQ(
        crypto->accept_key_material(initiator.pending_key_material(), true),
        Error::cryptographic_failure);
    REQUIRE_EQ(crypto->continue_without_peer_key(CryptoState::bad_secret),
        Error::none);
    std::uint64_t now = 1'000'000;
    ConnectionRuntime receiver {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 430,
        .initial_sequence = SequenceNumber {900},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = crypto,
        .now_function = injected_now,
        .now_context = &now}};
    const PacketView request {.kind = PacketKind::control,
        .control = {.type = ControlType::user_defined,
            .subtype = key_material_request_subtype,
            .destination_socket_id = 430},
        .payload = initiator.pending_key_material()};
    for (int retry = 0; retry < 3; ++retry) {
        now += 100'000;
        receiver.process_packet(request, peer);
        REQUIRE(!receiver.broken());
        REQUIRE_EQ(receiver.receiver_crypto_state(), CryptoState::bad_secret);
        REQUIRE_EQ(receiver.sender_crypto_state(), CryptoState::bad_secret);
        REQUIRE(crypto->sending_without_peer_key());
        const auto responses = take_datagrams(output);
        REQUIRE_EQ(responses.size(), 1U);
        const auto decoded = decode_packet(responses.front());
        REQUIRE(decoded);
        REQUIRE_EQ(
            decoded.packet.control.subtype, key_material_response_subtype);
        REQUIRE(decode_key_material_state(decoded.packet.payload)
            == CryptoState::bad_secret);
    }
}

TEST(compat_runtime_control_timestamp_cannot_delay_legitimate_data)
{
    for (const auto mode : {
             CryptoMode::automatic,
             CryptoMode::aes_ctr,
#ifdef ENABLE_AEAD_API_PREVIEW
             CryptoMode::aes_gcm,
#endif
         }) {
        for (const bool attack : {false, true}) {
            CapturedDatagrams output;
            const auto channel = std::make_shared<DatagramChannel>();
            channel->set_send_hook_for_testing(capture_datagram, &output);
            std::uint64_t now = 6'000'000;
            const auto peer = IpEndpoint::loopback(9000);
            const CryptoConfiguration configuration {
                .passphrase = "timing control crypto fixture",
                .mode = mode,
                .enable_aes_gcm = mode == CryptoMode::aes_gcm};
            CryptoSession sender {configuration};
            std::shared_ptr<CryptoSession> crypto;
            if (mode != CryptoMode::automatic) {
                crypto = std::make_shared<CryptoSession>(configuration);
                REQUIRE_EQ(sender.start_initiator(), Error::none);
                REQUIRE_EQ(crypto->accept_key_material(
                               sender.pending_key_material(), false),
                    Error::none);
                REQUIRE_EQ(sender.acknowledge_key_material(
                               crypto->key_material_response(), false),
                    Error::none);
            }
            ConnectionRuntime runtime {{.channel = channel,
                .peer = peer,
                .initial_sequence = SequenceNumber {500},
                .negotiated_options = {.receive_tsbpd = true,
                    .receive_delay_milliseconds = 100},
                .handshake_arrival_microseconds = 1'000'000,
                .peer_handshake_timestamp = PacketTimestamp {0},
                .crypto = crypto,
                .now_function = injected_now,
                .now_context = &now}};
            const std::array<std::byte, 4> zero {};
            if (attack) {
                for (const auto stamp : {0x7fffffffU, 0xfffffffeU}) {
                    runtime.process_packet(
                        {.kind = PacketKind::control,
                            .control = {.type = ControlType::keepalive,
                                .timestamp = PacketTimestamp {stamp}},
                            .payload = zero},
                        peer);
                }
            }
            const std::array<std::byte, 1> payload {std::byte {'v'}};
            DataHeader header {.sequence = SequenceNumber {500},
                .message_number = 1,
                .boundary = MessageBoundary::solo,
                .in_order = true,
                .timestamp = PacketTimestamp {5'000'000}};
            std::array<std::byte, 17> protected_payload {};
            std::span<const std::byte> wire_payload = payload;
            if (crypto) {
                header.encryption_key = sender.active_sender_key();
                EncryptionKey key = EncryptionKey::none;
                const auto error = mode == CryptoMode::aes_gcm
                    ? sender.seal(header, payload,
                          std::span {protected_payload}.first(1),
                          std::span {protected_payload}.last(16), key)
                    : sender.encrypt(header.sequence, payload,
                          std::span {protected_payload}.first(1), key);
                REQUIRE_EQ(error, Error::none);
                header.encryption_key = key;
                wire_payload = std::span {protected_payload}.first(
                    mode == CryptoMode::aes_gcm ? 17U : 1U);
            }
            runtime.process_packet({.kind = PacketKind::data,
                                       .data = header,
                                       .payload = wire_payload},
                peer);
            std::array<std::byte, 8> bytes {};
            now = 6'099'999;
            REQUIRE_EQ(runtime.receive_message(bytes, false, 0).status,
                MessageIoStatus::would_block);
            now = 6'100'000;
            REQUIRE_EQ(runtime.receive_message(bytes, false, 0).status,
                MessageIoStatus::success);
            REQUIRE_EQ(bytes[0], payload[0]);
            REQUIRE(!runtime.broken());
        }
    }
}

TEST(compat_runtime_backpressure_rearms_all_unsent_naks_and_bounds_eagain_flood)
{
    for (const bool route_error : {false, true}) {
        BackpressureFixture fixture {false, 5'000, false, 1024};
        if (route_error) {
            fixture.output.failure = Error::io_error;
            fixture.output.system_error = temporary_route_error;
        }
        const std::array<std::byte, 1> payload {std::byte {'x'}};
        for (unsigned index = 0; index < 200; ++index) {
            fixture.now += 1'000;
            fixture.runtime->process_packet(
                {.kind = PacketKind::data,
                    .data = {.sequence = SequenceNumber {701 + index * 2},
                        .message_number = index + 1,
                        .boundary = MessageBoundary::solo,
                        .in_order = true},
                    .payload = payload},
                fixture.peer);
            REQUIRE(!fixture.runtime->broken());
        }
        // Recover one old loss before UDP recovers. It must not be revived by
        // rearming the superseded NAK, even with periodic NAK disabled.
        fixture.runtime->process_packet(
            {.kind = PacketKind::data,
                .data = {.sequence = SequenceNumber {700},
                    .message_number = 201,
                    .boundary = MessageBoundary::solo,
                    .in_order = true},
                .payload = payload},
            fixture.peer);
        fixture.output.blocked = false;
        for (unsigned poll = 0; poll < 8; ++poll) {
            fixture.now += 1'000;
            (void)fixture.runtime->poll();
        }
        std::array<bool, 200> reported {};
        for (const auto& bytes : take_datagrams(fixture.output.accepted)) {
            const auto decoded = decode_packet(bytes);
            REQUIRE(decoded);
            REQUIRE(bytes.size() <= DatagramEnvelope::maximum_size);
            if (decoded.packet.kind != PacketKind::control
                || decoded.packet.control.type
                    != ControlType::negative_acknowledgement) {
                continue;
            }
            auto loss_bytes = decoded.packet.payload;
            while (!loss_bytes.empty()) {
                const auto loss = decode_loss_range(loss_bytes);
                REQUIRE(loss);
                REQUIRE(loss.range.first != SequenceNumber {700});
                for (unsigned index = 1; index < reported.size(); ++index) {
                    const SequenceNumber sequence {700 + index * 2};
                    if (sequence.distance_from(loss.range.first) >= 0
                        && loss.range.last.distance_from(sequence) >= 0) {
                        reported[index] = true;
                    }
                }
                loss_bytes = loss_bytes.subspan(loss.bytes_consumed);
            }
        }
        for (unsigned index = 1; index < reported.size(); ++index) {
            REQUIRE(reported[index]);
        }
        REQUIRE(!fixture.runtime->broken());
    }
}

namespace {

struct DelayedKeyResponseResult {
    std::uint64_t queued = 0;
    std::uint64_t delivered = 0;
    std::uint64_t maximum_sender_buffer_milliseconds = 0;
    std::uint64_t overrun_positions = 0;
    std::uint64_t pause_microseconds = 0;
    std::uint64_t tlpktdrop = 0;
    std::size_t rotations = 0;
    std::size_t key_changes = 0;
    std::size_t dropped_responses = 0;
};

DelayedKeyResponseResult run_with_delayed_key_responses(CryptoMode mode,
    std::uint64_t response_delay_microseconds, bool npd = false,
    std::size_t key_size = 16, bool drop_first = false)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 91}, .port = 16'001};
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 92}, .port = 16'002};
    const CryptoConfiguration configuration {
        .passphrase = "delayed key response fixture",
        .mode = mode,
        .enable_aes_gcm = true,
        .key_length = key_size,
        .refresh_rate_packets = 200,
        .preannouncement_packets = 80,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(configuration);
    auto receiver_crypto = std::make_shared<CryptoSession>(configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    // About 6,000 live messages per second, paced at input rate + 25 %.
    constexpr unsigned messages_per_millisecond = 6;
    constexpr std::int64_t message_size = 1'316;
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::send_buffer_packets, 16'384), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 16'384), Error::none);
    REQUIRE_EQ(options.set(SocketOption::input_bandwidth_bytes_per_second,
                   messages_per_millisecond * message_size * 1'000),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second, 0),
        Error::none);
#ifdef ENABLE_AEAD_API_PREVIEW
    if (mode == CryptoMode::aes_gcm) {
        REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
    }
#endif
    if (npd)
        REQUIRE_EQ(options.reserve_npd_prefix(true), Error::none);
    const SequenceNumber initial_sequence {5'000};
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t sender_now = 1'000'000;
    std::uint64_t receiver_now = 1'000'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 920,
        .initial_sequence = initial_sequence,
        .flow_window_packets = 25'600,
        .npd_enabled = npd,
        .options = options,
        .negotiated_options = {.periodic_nak = true, .retransmit_flag = true},
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 910,
        .initial_sequence = initial_sequence,
        .flow_window_packets = 25'600,
        .npd_enabled = npd,
        .options = options,
        .negotiated_options = {.periodic_nak = true, .retransmit_flag = true},
        .origin = origin,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    struct DelayedResponse {
        std::uint64_t due = 0;
        std::vector<std::byte> bytes;
    };
    std::vector<DelayedResponse> delayed;
    DelayedKeyResponseResult result;
    const auto make_message = [npd](std::uint64_t index) {
        std::array<std::byte, message_size> message {};
        if (npd) {
            message.fill(std::byte {0xff});
            for (std::size_t offset = 0; offset < message.size();
                offset += 188) {
                message[offset] = std::byte {0x47};
                message[offset + 1] = std::byte {0x1f};
                message[offset + 3] = std::byte {0x10};
            }
            if (index % 3 != 0) {
                message[1] = std::byte {0};
                for (unsigned byte = 0; byte < 8; ++byte)
                    message[4 + byte] =
                        static_cast<std::byte>(index >> (8 * byte));
            }
            if (index % 3 == 2)
                message[0] = std::byte {0};
        }
        return message;
    };
    std::optional<EncryptionKey> last_key;
    const auto offered_milliseconds = npd ? 200U : 2000U;
    std::array<std::byte, 1'500> received {};
    // Windows restarts a late pacing slot at the actual send time, while
    // Linux/macOS can retain schedule credit. A 250 us simulation tick caps
    // the former at 4,000 packets/s, below the 6,000 packets/s offered load.
    // At 25 us both policies can service the ~140 us slots without backlog
    // unrelated to key rotation. Keep identical assertions on every platform.
    constexpr std::uint64_t tick_microseconds = 25;
    constexpr std::uint64_t steps_per_millisecond = 1000 / tick_microseconds;
    for (std::uint64_t step = 0; step < 2'000U * steps_per_millisecond;
        ++step) {
        if (step < offered_milliseconds * steps_per_millisecond
            && step % steps_per_millisecond == 0U) {
            for (unsigned index = 0; index < messages_per_millisecond;
                ++index) {
                const auto message = make_message(result.queued);
                if (sender.queue_message(message, 0, true, false, 0).status
                    == MessageIoStatus::success) {
                    ++result.queued;
                }
            }
        }
        (void)sender.poll();
        for (const auto& datagram : take_datagrams(sender_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data
                && !decoded.packet.data.retransmitted) {
                const auto key = decoded.packet.data.encryption_key;
                if (last_key && *last_key != key)
                    ++result.key_changes;
                last_key = key;
            }
            receiver.process_packet(decoded.packet, sender_endpoint);
        }
        (void)receiver.poll();
        for (auto& datagram : take_datagrams(receiver_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type == ControlType::user_defined
                && decoded.packet.control.subtype
                    == key_material_response_subtype) {
                ++result.rotations;
                if (drop_first && result.dropped_responses == 0U) {
                    ++result.dropped_responses;
                    continue;
                }
                delayed.push_back({sender_now + response_delay_microseconds,
                    std::move(datagram)});
                continue;
            }
            sender.process_packet(decoded.packet, receiver_endpoint);
        }
        std::erase_if(delayed, [&](DelayedResponse& response) {
            if (response.due > sender_now) {
                return false;
            }
            const auto decoded = decode_packet(response.bytes);
            REQUIRE(decoded);
            sender.process_packet(decoded.packet, receiver_endpoint);
            return true;
        });
        for (;;) {
            const auto got = receiver.receive_message(received, false, 0);
            if (got.status != MessageIoStatus::success) {
                break;
            }
            REQUIRE_EQ(got.bytes, static_cast<std::size_t>(message_size));
            const auto expected = make_message(result.delivered);
            REQUIRE(
                std::equal(expected.begin(), expected.end(), received.begin()));
            REQUIRE_EQ(got.first_sequence.value(),
                initial_sequence.value() + result.delivered);
            ++result.delivered;
        }
        if (step % steps_per_millisecond == 0U) {
            result.maximum_sender_buffer_milliseconds = std::max<std::uint64_t>(
                result.maximum_sender_buffer_milliseconds,
                sender.statistics(false, false)
                    .instantaneous.sender_buffer_milliseconds);
        }
        REQUIRE(!sender.broken());
        REQUIRE(!receiver.broken());
        REQUIRE(sender_crypto->packets_on_active_key() < 400U);
        sender_now += tick_microseconds;
        receiver_now += tick_microseconds;
        if (npd && step >= offered_milliseconds * steps_per_millisecond
            && result.delivered == result.queued)
            break;
    }
    const auto totals = sender.statistics(false, true).total;
    result.overrun_positions = totals.sender_key_refresh_overrun_positions;
    result.pause_microseconds = totals.sender_key_pause_microseconds;
    result.tlpktdrop = totals.sender_tlpktdrop_dropped.packets;
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_undecryptable.packets,
        0U);
    if (npd) {
        REQUIRE_EQ(
            result.queued, messages_per_millisecond * offered_milliseconds);
        REQUIRE_EQ(result.delivered, result.queued);
        REQUIRE_EQ(result.dropped_responses, drop_first ? 1U : 0U);
        REQUIRE(result.key_changes >= 2U);
        const auto expected_units = result.queued / 3U * 13U;
        REQUIRE_EQ(sender.npd_statistics().deleted_units, expected_units);
        REQUIRE_EQ(receiver.npd_statistics().restored_units, expected_units);
        REQUIRE_EQ(receiver.npd_statistics().malformed_payloads, 0U);
    }
    return result;
}

} // namespace

TEST(npd_late_and_missing_key_acknowledgements_preserve_delivery)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
#ifndef ENABLE_AEAD_API_PREVIEW
        if (mode == CryptoMode::aes_gcm)
            continue;
#endif
        for (const auto key_size : {16U, 24U, 32U}) {
            for (const auto delay : {30000U, 100000U}) {
                for (const bool drop_first : {false, true}) {
                    const auto result = run_with_delayed_key_responses(
                        mode, delay, true, key_size, drop_first);
                    REQUIRE_EQ(result.tlpktdrop, 0U);
                    REQUIRE(result.overrun_positions > 0U);
                    if (delay == 100000U)
                        REQUIRE(result.pause_microseconds > 0U);
                }
            }
        }
    }
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
namespace {

// Every reading moves time on, so one poll finds several DATA due and stages
// them together.
std::uint64_t batching_now(void* context) noexcept
{
    return *static_cast<std::uint64_t*>(context) += 20;
}

void run_encrypted_send_batches_across_rotations(CryptoMode mode)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 97}, .port = 16'201};
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 98}, .port = 16'202};
    const CryptoConfiguration configuration {
        .passphrase = "batched key rotation fixture",
        .mode = mode,
        .enable_aes_gcm = true,
        .key_length = 16,
        .refresh_rate_packets = 200,
        .preannouncement_packets = 80,
    };
    auto sender_crypto = std::make_shared<CryptoSession>(configuration);
    auto receiver_crypto = std::make_shared<CryptoSession>(configuration);
    REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(*sender_crypto, *receiver_crypto);

    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::send_buffer_packets, 2'048), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 2'048), Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second,
                   1'000'000'000),
        Error::none);
#ifdef ENABLE_AEAD_API_PREVIEW
    if (mode == CryptoMode::aes_gcm) {
        REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
    }
#endif
    const SequenceNumber initial_sequence {8'000};
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t now = 1'000'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 940,
        .initial_sequence = initial_sequence,
        .flow_window_packets = 2'048,
        .options = options,
        .negotiated_options = {.periodic_nak = true, .retransmit_flag = true},
        .origin = origin,
        .crypto = sender_crypto,
        .now_function = batching_now,
        .now_context = &now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 930,
        .initial_sequence = initial_sequence,
        .flow_window_packets = 2'048,
        .options = options,
        .negotiated_options = {.periodic_nak = true, .retransmit_flag = true},
        .origin = origin,
        .crypto = receiver_crypto,
        .now_function = batching_now,
        .now_context = &now,
    }};

    constexpr std::uint32_t messages = 700;
    std::uint32_t queued = 0;
    std::uint32_t delivered = 0;
    std::size_t largest_batch = 0;
    std::size_t rotations = 0;
    std::array<std::byte, 64> message {};
    std::array<std::byte, 1'500> received {};
    for (int round = 0; round < 20'000 && delivered < messages; ++round) {
        for (int burst = 0; burst < 50 && queued < messages; ++burst) {
            message.fill(static_cast<std::byte>(queued));
            if (sender.queue_message(message, 0, true, false, 0).status
                != MessageIoStatus::success) {
                break;
            }
            ++queued;
        }
        (void)sender.poll();
        std::size_t data_in_poll = 0;
        for (const auto& datagram : take_datagrams(sender_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::data) {
                ++data_in_poll;
            }
            receiver.process_packet(decoded.packet, sender_endpoint);
        }
        largest_batch = std::max(largest_batch, data_in_poll);
        (void)receiver.poll();
        for (const auto& datagram : take_datagrams(receiver_output)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            if (decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type == ControlType::user_defined
                && decoded.packet.control.subtype
                    == key_material_response_subtype) {
                ++rotations;
            }
            sender.process_packet(decoded.packet, receiver_endpoint);
        }
        for (;;) {
            const auto got = receiver.receive_message(received, false, 0);
            if (got.status != MessageIoStatus::success) {
                break;
            }
            // In order, whole, and decrypted with the right key.
            REQUIRE_EQ(got.bytes, message.size());
            REQUIRE(std::all_of(received.begin(),
                received.begin() + static_cast<std::ptrdiff_t>(got.bytes),
                [&](std::byte value) {
                    return value == static_cast<std::byte>(delivered);
                }));
            ++delivered;
        }
        REQUIRE(!sender.broken());
        REQUIRE(!receiver.broken());
        // A key never covers more than its refresh period plus one
        // preannouncement window, however the packets were batched.
        REQUIRE(sender_crypto->packets_on_active_key() < 400U);
        now += 200;
    }
    REQUIRE_EQ(delivered, messages);
    REQUIRE(largest_batch > 1U);
    // 700 packets at a refresh period of 200: each position counted once
    // gives three rotations. Counting a staged packet twice would give more.
    REQUIRE_EQ(rotations, 3U);
    const auto sender_totals = sender.statistics(false, true).total;
    REQUIRE_EQ(sender_totals.sent_unique.packets, messages);
    REQUIRE_EQ(sender_totals.sender_key_refresh_overrun_positions, 0U);
    REQUIRE_EQ(
        receiver.statistics(false, true).total.receiver_undecryptable.packets,
        0U);
}

} // namespace

TEST(compat_runtime_encrypted_send_batches_rotate_keys_ctr)
{
    run_encrypted_send_batches_across_rotations(CryptoMode::aes_ctr);
}

TEST(compat_runtime_encrypted_send_batches_rotate_keys_gcm)
{
    run_encrypted_send_batches_across_rotations(CryptoMode::aes_gcm);
}
#endif

TEST(compat_runtime_sender_late_drop_spares_packets_that_were_never_sent)
{
    // The application writes a burst far beyond the paced sending rate, so
    // queued packets wait longer than the 1,020 ms sender drop deadline before
    // their first transmission. Too-late drop must not abandon them: every
    // message is still sent and delivered in order.
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint {
        .address = {192, 0, 2, 95}, .port = 16'101};
    const Ipv4Endpoint receiver_endpoint {
        .address = {192, 0, 2, 96}, .port = 16'102};
    constexpr std::size_t message_size = 1'316;
    constexpr std::uint32_t messages = 3'000;
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::send_buffer_packets, 8'192), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 8'192), Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_bandwidth_bytes_per_second, 2'000'000),
        Error::none);
    const SequenceNumber initial_sequence {7'000};
    const auto origin = ConnectionRuntime::Clock::now();
    std::uint64_t sender_now = 1'000'000;
    std::uint64_t receiver_now = 1'000'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_endpoint,
        .peer_socket_id = 960,
        .initial_sequence = initial_sequence,
        .flow_window_packets = 8'192,
        .options = options,
        .negotiated_options = {.too_late_packet_drop = true,
            .sender_too_late_packet_drop = true,
            .periodic_nak = true,
            .retransmit_flag = true},
        .origin = origin,
        .now_function = injected_now,
        .now_context = &sender_now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 950,
        .initial_sequence = initial_sequence,
        .flow_window_packets = 8'192,
        .options = options,
        .negotiated_options = {.too_late_packet_drop = true,
            .sender_too_late_packet_drop = true,
            .periodic_nak = true,
            .retransmit_flag = true},
        .origin = origin,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    std::array<std::byte, message_size> message {};
    for (std::uint32_t index = 0; index < messages; ++index) {
        std::memcpy(message.data(), &index, sizeof index);
        REQUIRE_EQ(sender.queue_message(message, 0, true, false, 0).status,
            MessageIoStatus::success);
    }
    std::uint32_t delivered = 0;
    std::array<std::byte, 1'500> received {};
    for (unsigned step = 0; step < 4 * 4'000U && delivered < messages; ++step) {
        (void)sender.poll();
        deliver(sender_output, receiver, sender_endpoint);
        (void)receiver.poll();
        deliver(receiver_output, sender, receiver_endpoint);
        for (;;) {
            const auto got = receiver.receive_message(received, false, 0);
            if (got.status != MessageIoStatus::success) {
                break;
            }
            REQUIRE_EQ(got.bytes, message_size);
            std::uint32_t index = 0;
            std::memcpy(&index, received.data(), sizeof index);
            REQUIRE_EQ(index, delivered);
            ++delivered;
        }
        REQUIRE(!sender.broken());
        REQUIRE(!receiver.broken());
        sender_now += 250;
        receiver_now += 250;
    }
    // At 2 MB/s the burst needs about two seconds to leave the sender.
    REQUIRE(sender_now - 1'000'000U > 1'500'000U);
    REQUIRE_EQ(delivered, messages);
    REQUIRE_EQ(
        sender.statistics(false, true).total.sender_tlpktdrop_dropped.packets,
        0U);
}

TEST(compat_runtime_keeps_live_data_flowing_while_a_key_response_is_late)
{
    for (const CryptoMode mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
#ifndef ENABLE_AEAD_API_PREVIEW
        if (mode == CryptoMode::aes_gcm) {
            continue;
        }
#endif
        // The 30 ms response exceeds the capped announcement window
        // (99 positions, about 17 ms) but fits within one further refresh
        // period (200 positions, about 33 ms): DATA continues on the active
        // key, the sender buffer stays bounded and nothing pauses.
        const auto late = run_with_delayed_key_responses(mode, 30'000U);
        REQUIRE(late.maximum_sender_buffer_milliseconds < 50U);
        REQUIRE(late.delivered + 600U >= late.queued);
        REQUIRE_EQ(late.tlpktdrop, 0U);
        REQUIRE(late.rotations > 30U);
        REQUIRE(late.overrun_positions > 0U);
        REQUIRE_EQ(late.pause_microseconds, 0U);

        // A 100 ms response outlasts the bounded overrun. New DATA pauses
        // at the bound, the pause is accounted, and the key budget holds.
        const auto later = run_with_delayed_key_responses(mode, 100'000U);
        REQUIRE(later.rotations > 5U);
        REQUIRE(later.overrun_positions > 0U);
        REQUIRE(later.pause_microseconds > 0U);
    }
}

TEST(compat_runtime_km_retry_is_bounded_by_local_idle_horizon_and_recovers)
{
    for (const auto mode : {
             CryptoMode::aes_ctr,
#ifdef ENABLE_AEAD_API_PREVIEW
             CryptoMode::aes_gcm,
#endif
         }) {
        for (const auto estimate : {4'000U, 2'000'000U, 120'000'000U}) {
            const CryptoConfiguration configuration {
                .passphrase = "bounded km retry fixture",
                .mode = mode,
                .enable_aes_gcm = true,
                .key_length = 16,
                .refresh_rate_packets = 3,
                .preannouncement_packets = 1};
            auto crypto = std::make_shared<CryptoSession>(configuration);
            CryptoSession receiver {configuration};
            REQUIRE_EQ(crypto->start_initiator(), Error::none);
            REQUIRE_EQ(receiver.accept_key_material(
                           crypto->pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(crypto->acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
            CapturedDatagrams output;
            const auto channel = std::make_shared<DatagramChannel>();
            channel->set_send_hook_for_testing(capture_datagram, &output);
            std::uint64_t now = 1'000'000;
            const auto peer = IpEndpoint::loopback(9000);
            ConnectionRuntime runtime {{.channel = channel,
                .peer = peer,
                .initial_sequence = SequenceNumber {100},
                .peer_idle_timeout_milliseconds = 10'000,
                .crypto = crypto,
                .now_function = injected_now,
                .now_context = &now}};
            std::array<std::byte, 64> ack_storage {};
            const auto encoded = encode_acknowledgement_payload(
                {.kind = AcknowledgementKind::small,
                    .next_sequence = SequenceNumber {100},
                    .round_trip_time_microseconds = estimate,
                    .round_trip_time_variance_microseconds = 1,
                    .available_receive_buffer_packets = 64},
                ack_storage);
            REQUIRE(encoded);
            const PacketView ack {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload =
                    std::span {ack_storage}.first(encoded.bytes_written)};
            runtime.process_packet(ack, peer);
            const std::array payload {std::byte {'x'}};
            // Three messages reach the refresh interval; three more exhaust
            // the bounded overrun so the sixth waits for the KMRSP.
            for (unsigned index = 0; index < 6; ++index) {
                REQUIRE_EQ(
                    runtime.queue_message(payload, 0, true, false, -1).status,
                    MessageIoStatus::success);
                now += 1'000;
                (void)runtime.poll();
            }
            std::vector<std::byte> request;
            for (const auto& bytes : take_datagrams(output)) {
                const auto decoded = decode_packet(bytes);
                REQUIRE(decoded);
                if (decoded.packet.kind == PacketKind::control
                    && decoded.packet.control.subtype
                        == key_material_request_subtype) {
                    request.assign(decoded.packet.payload.begin(),
                        decoded.packet.payload.end());
                }
            }
            REQUIRE(!request.empty());
            // The first request is deliberately lost. Even a 120-second peer
            // RTT must generate another attempt within this local horizon.
            const auto interval = std::min<std::uint64_t>(5'000'000,
                std::max<std::uint64_t>(10'000, 3ULL * estimate / 2));
            now += interval;
            runtime.process_packet(ack, peer);
            (void)runtime.poll();
            unsigned retries = 0;
            for (const auto& bytes : take_datagrams(output)) {
                const auto decoded = decode_packet(bytes);
                REQUIRE(decoded);
                if (decoded.packet.kind == PacketKind::control
                    && decoded.packet.control.subtype
                        == key_material_request_subtype) {
                    ++retries;
                    REQUIRE(std::equal(request.begin(), request.end(),
                        decoded.packet.payload.begin(),
                        decoded.packet.payload.end()));
                }
            }
            REQUIRE_EQ(retries, 1U);
            REQUIRE_EQ(
                receiver.accept_key_material(request, false), Error::none);
            runtime.process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::user_defined,
                        .subtype = key_material_response_subtype},
                    .payload = receiver.key_material_response()},
                peer);
            for (unsigned poll = 0; poll < 8; ++poll) {
                now += 1'000;
                (void)runtime.poll();
            }
            unsigned recovered_data = 0;
            for (const auto& bytes : take_datagrams(output)) {
                const auto decoded = decode_packet(bytes);
                REQUIRE(decoded);
                if (decoded.packet.kind != PacketKind::data) {
                    continue;
                }
                std::array<std::byte, 1> plaintext {};
                const auto error = mode == CryptoMode::aes_gcm
                    ? receiver.open(decoded.packet.data,
                          decoded.packet.payload.first(1),
                          decoded.packet.payload.last(
                              srt_gcm_authentication_tag_size),
                          plaintext)
                    : receiver.decrypt(decoded.packet.data.encryption_key,
                          decoded.packet.data.sequence, decoded.packet.payload,
                          plaintext);
                REQUIRE_EQ(error, Error::none);
                REQUIRE_EQ(plaintext, payload);
                if (decoded.packet.data.sequence == SequenceNumber {105}) {
                    ++recovered_data;
                }
            }
            REQUIRE_EQ(recovered_data, 1U);
            REQUIRE(crypto->ready_to_send_data());
            REQUIRE(crypto->packets_on_active_key() <= 3U);
            REQUIRE(!runtime.broken());
        }
    }
}

TEST(compat_runtime_oversized_data_does_not_ack_or_refresh_peer_liveness)
{
    CapturedDatagrams output;
    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const auto peer = IpEndpoint::loopback(9000);
    std::uint64_t now = 1'000'000;
    ConnectionRuntime runtime {{.channel = channel,
        .peer = peer,
        .initial_sequence = SequenceNumber {500},
        .handshake_arrival_microseconds = now,
        .peer_idle_timeout_milliseconds = 5,
        .now_function = injected_now,
        .now_context = &now}};
    const std::array<std::byte, 1485> oversized {};
    for (const auto size : {1457U, 1484U, 1485U}) {
        now += 1'000;
        runtime.process_packet(
            {.kind = PacketKind::data,
                .data = {.sequence = SequenceNumber {500},
                    .message_number = 1,
                    .boundary = MessageBoundary::solo,
                    .in_order = true},
                .payload = std::span {oversized}.first(size)},
            peer);
        REQUIRE(!runtime.broken());
        REQUIRE(take_datagrams(output).empty());
    }
    now = 6'111'000;
    (void)runtime.poll();
    REQUIRE(runtime.broken());
}

TEST(maxrexmitbw_budget_preserves_fraction_and_has_exact_packet_deadline)
{
    RetransmissionBudget budget;
    budget.configure(17, 1000);
    REQUIRE(!budget.ready(17, 1000));
    REQUIRE_EQ(*budget.delay(17, 1000), 1000000U);
    REQUIRE(!budget.ready(17, 1000999));
    REQUIRE_EQ(*budget.delay(17, 1000999), 1U);
    REQUIRE(budget.ready(17, 1001000));
    budget.consume(17, 1001000);
    REQUIRE(!budget.ready(17, 1001000));
    budget.configure(17, 1001000);
    REQUIRE_EQ(*budget.delay(17, 1001000), 1000000U);
}

TEST(maxrexmitbw_budget_zero_transitions_and_int64_max_are_defined)
{
    RetransmissionBudget budget;
    budget.configure(100000, 0);
    REQUIRE(budget.ready(1500, 1000000));
    budget.configure(0, 1000000);
    REQUIRE(!budget.ready(1, 1000000));
    REQUIRE(!budget.delay(1, 2000000).has_value());
    budget.configure(-1, 2000000);
    REQUIRE(budget.ready(1500, 2000000));
    budget.configure(1, 3000000);
    REQUIRE_EQ(*budget.delay(1500, 3000000), 1500000000U);
    budget.configure(INT64_MAX, 3000000);
    REQUIRE(budget.ready(1500, 3000001));
    budget.consume(1500, 3000001);
    REQUIRE(budget.ready(1500, UINT64_MAX));
}

TEST(maxrexmitbw_budget_recomputes_capacity_on_rate_change)
{
    RetransmissionBudget budget;
    budget.configure(1000, 0);
    REQUIRE(budget.ready(1500, 2000000));
    budget.configure(100000, 2000000);
    REQUIRE(!budget.ready(1, 2000000));
    REQUIRE(budget.ready(10000, 2100000));
    REQUIRE(!budget.ready(10001, 2200000));
}

#ifdef ENABLE_MAXREXMITBW
TEST(maxrexmitbw_runtime_zero_allows_new_data_and_budget_wakes_retransmission)
{
    for (const bool file_mode : {false, true}) {
        BackpressureFixture fixture {false, 5000, false, 64, file_mode};
        fixture.output.blocked = false;
        SocketOptions options;
        if (file_mode) {
            REQUIRE_EQ(
                options.set(SocketOption::transmission_type, 1), Error::none);
            REQUIRE_EQ(options.set(SocketOption::message_api, 1), Error::none);
        }
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                0),
            Error::none);
        fixture.runtime->apply_options(options);
        fixture.enqueue();
        (void)fixture.runtime->poll();
        REQUIRE_EQ(
            fixture.runtime->statistics(false, true).total.sent_unique.packets,
            1U);
        std::array<std::byte, 8> loss_bytes {};
        const std::array losses {
            SequenceRange {SequenceNumber {700}, SequenceNumber {700}}};
        const auto encoded = encode_loss_ranges(losses, loss_bytes);
        REQUIRE(encoded);
        fixture.runtime->process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::negative_acknowledgement},
                .payload = std::span {loss_bytes}.first(encoded.bytes_written)},
            fixture.peer);
        fixture.now += 1000;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            0U);
        fixture.enqueue();
        fixture.now += 1000;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(
            fixture.runtime->statistics(false, true).total.sent_unique.packets,
            2U);
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                17),
            Error::none);
        fixture.runtime->apply_options(options);
        auto result = fixture.runtime->poll();
        REQUIRE(!result.immediate_work);
        REQUIRE(result.next_work_delay.has_value());
        REQUIRE_EQ(result.next_work_delay->count(), 1000000);
        fixture.now += 999999;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            0U);
        fixture.now += 1;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            1U);
    }
}

TEST(
    maxrexmitbw_runtime_backpressure_debits_only_success_and_changes_cancel_retry)
{
    for (const auto changed_limit : {std::int64_t {0}, std::int64_t {34}}) {
        BackpressureFixture fixture;
        fixture.channel->set_send_hook_for_testing(
            +[](std::span<const std::byte> bytes, Ipv4Endpoint peer,
                 void* context) noexcept {
                auto& output = *static_cast<BackpressureOutput*>(context);
                const auto decoded = decode_packet(bytes);
                if (decoded && decoded.packet.kind == PacketKind::control)
                    return capture_datagram(bytes, peer, &output.accepted);
                return backpressure_datagram(bytes, peer, context);
            },
            &fixture.output);
        fixture.output.blocked = false;
        fixture.enqueue();
        (void)fixture.runtime->poll();
        SocketOptions options;
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                17),
            Error::none);
        fixture.runtime->apply_options(options);
        std::array<std::byte, 8> loss_bytes {};
        const std::array losses {
            SequenceRange {SequenceNumber {700}, SequenceNumber {700}}};
        const auto encoded = encode_loss_ranges(losses, loss_bytes);
        fixture.runtime->process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::negative_acknowledgement},
                .payload = std::span {loss_bytes}.first(encoded.bytes_written)},
            fixture.peer);
        fixture.output.blocked = true;
        fixture.now += 1000000;
        (void)fixture.runtime->poll();
        const auto last_retransmission = [&]() {
            for (auto it = fixture.output.attempts.rbegin();
                it != fixture.output.attempts.rend(); ++it) {
                const auto decoded = decode_packet(*it);
                if (decoded && decoded.packet.kind == PacketKind::data
                    && decoded.packet.data.retransmitted)
                    return *it;
            }
            return std::vector<std::byte> {};
        };
        const auto original = last_retransmission();
        REQUIRE(!original.empty());
        for (int i = 0; i < 3; ++i) {
            fixture.now += 1000;
            (void)fixture.runtime->poll();
            REQUIRE(last_retransmission() == original);
        }
        fixture.output.blocked = false;
        fixture.now += 1000;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            1U);
        // A new NAK cannot immediately spend the successful packet's budget again.
        fixture.runtime->process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::negative_acknowledgement},
                .payload = std::span {loss_bytes}.first(encoded.bytes_written)},
            fixture.peer);
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            1U);
        fixture.now += 1000000;
        fixture.output.blocked = true;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                changed_limit),
            Error::none);
        fixture.runtime->apply_options(options);
        fixture.output.blocked = false;
        fixture.now += 1000;
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            1U);
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                -1),
            Error::none);
        fixture.runtime->apply_options(options);
        (void)fixture.runtime->poll();
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            2U);
    }
}
#endif

#ifdef ENABLE_MAXREXMITBW
TEST(maxrexmitbw_runtime_counts_protected_payload_and_preserves_ciphertext)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        const CryptoConfiguration config {
            .passphrase = "maxrexmitbw protected payload",
            .mode = mode,
            .enable_aes_gcm = mode == CryptoMode::aes_gcm,
            .key_length = 16};
        auto crypto = std::make_shared<CryptoSession>(config);
        CryptoSession peer_crypto {config};
        REQUIRE_EQ(crypto->start_initiator(), Error::none);
        REQUIRE_EQ(peer_crypto.accept_key_material(
                       crypto->pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(crypto->acknowledge_key_material(
                       peer_crypto.key_material_response(), true),
            Error::none);
        confirm_directional_test_keys(*crypto, peer_crypto);
        CapturedDatagrams output;
        auto channel = std::make_shared<DatagramChannel>();
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const Ipv4Endpoint peer {.address = {192, 0, 2, 94}, .port = 15094};
        std::uint64_t now = 1000;
        const std::int64_t cost = mode == CryptoMode::aes_gcm ? 33 : 17;
        SocketOptions options;
        REQUIRE_EQ(
            options.set(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                cost),
            Error::none);
        ConnectionRuntime runtime {{.channel = channel,
            .peer = peer,
            .peer_socket_id = 94,
            .initial_sequence = SequenceNumber {700},
            .flow_window_packets = 64,
            .options = options,
            .negotiated_options = {.retransmit_flag = true},
            .crypto = crypto,
            .now_function = injected_now,
            .now_context = &now}};
        const std::array payload {std::byte {'x'}};
        REQUIRE_EQ(
            runtime.queue_message(payload, 0, true, false, -1, -1).status,
            MessageIoStatus::success);
        (void)runtime.poll();
        const auto initial = take_datagrams(output);
        REQUIRE_EQ(initial.size(), 1U);
        REQUIRE_EQ(initial[0].size(), static_cast<std::size_t>(cost));
        std::array<std::byte, 8> loss_bytes {};
        const std::array losses {
            SequenceRange {SequenceNumber {700}, SequenceNumber {700}}};
        const auto encoded = encode_loss_ranges(losses, loss_bytes);
        runtime.process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::negative_acknowledgement},
                .payload = std::span {loss_bytes}.first(encoded.bytes_written)},
            peer);
        const auto wait = runtime.poll();
        REQUIRE(wait.next_work_delay.has_value());
        REQUIRE_EQ(wait.next_work_delay->count(), 1000000);
        now += 999999;
        (void)runtime.poll();
        REQUIRE_EQ(
            runtime.statistics(false, true).total.sent_retransmitted.packets,
            0U);
        now += 1;
        (void)runtime.poll();
        REQUIRE_EQ(
            runtime.statistics(false, true).total.sent_retransmitted.packets,
            1U);
        bool found = false;
        for (const auto& bytes : take_datagrams(output)) {
            const auto decoded = decode_packet(bytes);
            if (decoded.packet.kind == PacketKind::data
                && decoded.packet.data.retransmitted) {
                REQUIRE_EQ(bytes.size(), initial[0].size());
                REQUIRE(std::equal(bytes.begin() + packet_header_size,
                    bytes.end(), initial[0].begin() + packet_header_size));
                found = true;
            }
        }
        REQUIRE(found);
    }
}
#endif

TEST(compat_runtime_sensor_blackhole_continuous_ttl_expiry_recovers)
{
    auto sc = std::make_shared<DatagramChannel>();
    auto rc = std::make_shared<DatagramChannel>();
    CapturedDatagrams so, ro;
    sc->set_send_hook_for_testing(capture_datagram, &so);
    rc->set_send_hook_for_testing(capture_datagram, &ro);
    const Ipv4Endpoint se {{192, 0, 2, 81}, 14601}, re {{192, 0, 2, 82}, 14602};
    SocketOptions options;
    REQUIRE_EQ(
        options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 16), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 16), Error::none);
    std::uint64_t now = 1000;
    const auto origin = ConnectionRuntime::Clock::now();
    ConnectionRuntime sender {{.channel = sc,
        .peer = re,
        .peer_socket_id = 820,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 16,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &now}};
    ConnectionRuntime receiver {{.channel = rc,
        .peer = se,
        .peer_socket_id = 810,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 16,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &now}};
    unsigned latest = 0, received = 0;
    for (unsigned tick = 0; tick < 180; ++tick) {
        now = 1000U + tick * 1000U;
        const std::array<std::byte, 1> payload {static_cast<std::byte>(tick)};
        const auto queued =
            sender.queue_message(payload, 0, false, false, -1, 1);
        REQUIRE(queued.status == MessageIoStatus::success
            || queued.status == MessageIoStatus::would_block);
        (void)sender.poll();
        for (const auto& datagram : take_datagrams(so)) {
            const auto packet = decode_packet(datagram);
            REQUIRE(packet);
            if (packet.packet.kind == PacketKind::data)
                REQUIRE(!packet.packet.data.retransmitted);
            if (tick >= 60)
                receiver.process_packet(packet.packet, se);
        }
        (void)receiver.poll();
        if (tick >= 60)
            deliver(ro, sender, re);
        else
            (void)take_datagrams(ro);
        std::array<std::byte, 16> out {};
        for (;;) {
            const auto read = receiver.receive_message(out, false, -1);
            if (read.status == MessageIoStatus::would_block)
                break;
            REQUIRE_EQ(read.status, MessageIoStatus::success);
            latest = std::max(latest, std::to_integer<unsigned>(out[0]));
            ++received;
        }
    }
    REQUIRE(received > 0U);
    REQUIRE(latest >= 170U);
}

TEST(compat_runtime_sensor_blackhole_expiry_restores_writable_readiness)
{
    auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams captured;
    channel->set_send_hook_for_testing(capture_datagram, &captured);
    SocketOptions options;
    REQUIRE_EQ(
        options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 4), Error::none);
    std::uint64_t now = 1000;
    ConnectionRuntime runtime {{.channel = channel,
        .peer = {{192, 0, 2, 82}, 14602},
        .peer_socket_id = 820,
        .initial_sequence = SequenceNumber {700},
        .flow_window_packets = 4,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now}};
    const std::array<std::byte, 1> payload {std::byte {'x'}};
    for (unsigned i = 0; i < 4; ++i)
        REQUIRE_EQ(
            runtime.queue_message(payload, 0, false, false, -1, 1).status,
            MessageIoStatus::success);
    REQUIRE(!runtime.writable());
    now = 3000;
    (void)runtime.poll(); // Every datagram is lost; no peer ACK exists.
    REQUIRE(runtime.writable());
    REQUIRE((runtime.readiness_snapshot(false).events & SRT_EPOLL_OUT) != 0);
}

TEST(compat_setup_routes_are_bounded_and_capacity_is_reusable)
{
    DatagramChannel channel;
    const auto inbox = std::make_shared<DatagramInbox>(1);
    for (std::uint32_t id = 1; id <= 4096; ++id)
        REQUIRE(channel.register_setup_inbox(
            id, IpEndpoint::loopback(), inbox, id));
    REQUIRE(!channel.register_setup_inbox(
        4097, IpEndpoint::loopback(), inbox, 4097));
    channel.unregister_setup_inbox(2048, inbox);
    REQUIRE(channel.register_setup_inbox(
        4097, IpEndpoint::loopback(), inbox, 4097));
}

TEST(session_authentication_runtime_drops_foreign_and_bare_key_controls)
{
    constexpr std::string_view secret = "public-session-runtime-test";
    CryptoSession caller {{.passphrase = secret, .key_length = 16}};
    auto crypto = std::make_shared<CryptoSession>(
        CryptoConfiguration {.passphrase = secret, .key_length = 16});
    REQUIRE_EQ(caller.start_initiator(), Error::none);
    const auto initial = caller.pending_key_material();
    std::vector<std::byte> material(initial.begin(), initial.end());
    REQUIRE_EQ(crypto->accept_key_material(material, true), Error::none);
    REQUIRE_EQ(caller.start_session_authentication(true), Error::none);
    REQUIRE_EQ(crypto->start_session_authentication(false), Error::none);
    REQUIRE_EQ(crypto->establish_session_authentication(
                   caller.session_authentication()->parameters(), 200, 100),
        Error::none);
    REQUIRE_EQ(caller.establish_session_authentication(
                   crypto->session_authentication()->parameters(), 100, 200),
        Error::none);
    CryptoSession foreign {{.passphrase = secret, .key_length = 16}};
    CryptoSession foreign_listener {{.passphrase = secret, .key_length = 16}};
    REQUIRE_EQ(foreign.start_session_authentication(true), Error::none);
    REQUIRE_EQ(
        foreign_listener.start_session_authentication(false), Error::none);
    REQUIRE_EQ(foreign_listener.establish_session_authentication(
                   foreign.session_authentication()->parameters(), 200, 100),
        Error::none);
    REQUIRE_EQ(
        foreign.establish_session_authentication(
            foreign_listener.session_authentication()->parameters(), 100, 200),
        Error::none);
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 43}, .port = 14203};
    SocketOptions options;
    REQUIRE_EQ(options.set_passphrase(secret), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::session_authentication, 1), Error::none);
    std::uint64_t now = 1000000;
    ConnectionRuntime receiver {{.channel = channel,
        .peer = peer,
        .peer_socket_id = 100,
        .initial_sequence = SequenceNumber {900},
        .flow_window_packets = 256,
        .options = options,
        .crypto = crypto,
        .now_function = injected_now,
        .now_context = &now}};
    std::array<std::byte, 256> bytes {};
    std::size_t size = 0;
    REQUIRE_EQ(
        foreign.session_authentication()->seal(false, material, bytes, size),
        Error::none);
    PacketView request {.kind = PacketKind::control,
        .control = {.type = ControlType::user_defined,
            .subtype = authenticated_key_request_subtype},
        .payload = std::span {bytes}.first(size)};
    receiver.process_packet(request, peer);
    REQUIRE(take_datagrams(output).empty());
    request.control.subtype = key_material_request_subtype;
    request.payload = material;
    receiver.process_packet(request, peer);
    REQUIRE(take_datagrams(output).empty());
    REQUIRE_EQ(
        caller.session_authentication()->seal(false, material, bytes, size),
        Error::none);
    request.control.subtype = authenticated_key_request_subtype;
    request.payload = std::span {bytes}.first(size);
    bytes[size - 1] ^= std::byte {1};
    receiver.process_packet(request, peer);
    REQUIRE(take_datagrams(output).empty());
    bytes[size - 1] ^= std::byte {1};
    receiver.process_packet(request, peer);
    const auto responses = take_datagrams(output);
    REQUIRE_EQ(responses.size(), 1U);
    const auto response = decode_packet(responses.front());
    REQUIRE(response);
    REQUIRE_EQ(
        response.packet.control.subtype, authenticated_key_response_subtype);
    std::span<const std::byte> opened;
    REQUIRE(caller.session_authentication()->open(
        true, response.packet.payload, opened));
    REQUIRE(!receiver.broken());
    REQUIRE_EQ(receiver.receiver_crypto_state(), CryptoState::secured);
}

TEST(session_authentication_fec_recovers_after_forgery_and_replay)
{
    constexpr std::array row_dropped {0U};
    exercise_gcm_fec_geometry("fec,cols:2,rows:1,arq:onreq", 2U, row_dropped,
        1U, 1U, false, true, true);
    exercise_gcm_fec_geometry("fec,cols:2,rows:-2,layout:even,arq:onreq", 4U,
        row_dropped, 2U, 1U, false, true);
    constexpr std::array matrix_dropped {0U, 1U, 3U, 5U, 8U};
    exercise_gcm_fec_geometry("fec,cols:3,rows:3,layout:even,arq:onreq", 9U,
        matrix_dropped, 6U, 5U, false, true);
}

TEST(compat_runtime_ctr_clear_data_cannot_poison_secured_fec)
{
    for (bool enforced : {false, true}) {
        const CryptoConfiguration configuration {
            .passphrase = "ctr fec policy fixture", .key_length = 16};
        auto tx = std::make_shared<CryptoSession>(configuration);
        auto rx = std::make_shared<CryptoSession>(configuration);
        REQUIRE_EQ(tx->start_initiator(), Error::none);
        REQUIRE_EQ(rx->accept_key_material(tx->pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(
            tx->acknowledge_key_material(rx->key_material_response(), true),
            Error::none);
        confirm_directional_test_keys(*tx, *rx);
        SocketOptions options;
        REQUIRE_EQ(options.set_packet_filter("fec,cols:2,rows:1,arq:onreq"),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::enforced_encryption, enforced),
            Error::none);
        auto sc = std::make_shared<DatagramChannel>();
        auto rc = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        sc->set_send_hook_for_testing(capture_datagram, &output);
        const Ipv4Endpoint se {{192, 0, 2, 71}, 14501};
        const Ipv4Endpoint re {{192, 0, 2, 72}, 14502};
        std::uint64_t now = 1000000;
        ConnectionRuntime sender {{.channel = sc,
            .peer = re,
            .peer_socket_id = 720,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 256,
            .options = options,
            .crypto = tx,
            .now_function = injected_now,
            .now_context = &now}};
        ConnectionRuntime receiver {{.channel = rc,
            .peer = se,
            .peer_socket_id = 710,
            .initial_sequence = SequenceNumber {900},
            .flow_window_packets = 256,
            .options = options,
            .crypto = rx,
            .now_function = injected_now,
            .now_context = &now}};
        for (unsigned i = 0; i < 2; ++i) {
            const std::array payload {static_cast<std::byte>('A' + i)};
            REQUIRE_EQ(
                sender.queue_message(payload, 0, false, false, -1).status,
                MessageIoStatus::success);
        }
        for (unsigned i = 0; i < 80; ++i) {
            (void)sender.poll();
            now += 10;
        }
        unsigned parity = 0;
        for (const auto& bytes : take_datagrams(output)) {
            const auto decoded = decode_packet(bytes);
            REQUIRE(decoded);
            if (decoded.packet.kind != PacketKind::data)
                continue;
            auto packet = decoded.packet;
            if (packet.data.message_number != 0
                && packet.data.sequence == SequenceNumber {900}) {
                // Substitute clear garbage for the missing first encrypted source.
                // The genuine second source and parity must still reconstruct it.
                const std::array garbage {std::byte {0xff}};
                packet.data.encryption_key = EncryptionKey::none;
                packet.payload = garbage;
                receiver.process_packet(packet, se);
            } else {
                if (packet.data.message_number == 0)
                    ++parity;
                receiver.process_packet(packet, se);
            }
        }
        REQUIRE_EQ(parity, 1U);
        std::array<std::byte, 16> out {};
        for (unsigned i = 0; i < 2; ++i) {
            const auto read = receiver.receive_message(out, false, -1);
            REQUIRE_EQ(read.status, MessageIoStatus::success);
            REQUIRE_EQ(read.bytes, 1U);
            REQUIRE_EQ(out[0], static_cast<std::byte>('A' + i));
        }
        const auto stats = receiver.statistics(false, true);
        REQUIRE_EQ(stats.total.receiver_undecryptable.packets, 1U);
        REQUIRE_EQ(stats.total.receiver_filter_supply, 1U);
    }
}

TEST(compat_channel_sparse_receive_burst_preserves_healthy_delivery_and_timers)
{
    for (const bool timed : {false, true}) {
        for (const std::size_t capacity : {8'192U, 65'536U}) {
            FairnessFixture fixture;
            const NegotiatedLiveOptions live {.receive_tsbpd = timed,
                .too_late_packet_drop = false,
                .receive_delay_milliseconds = 100};
            auto sparse = fixture.add(1, 0, true, capacity, live);
            auto healthy = fixture.add(2, 0, true, 4, live);
            const IpEndpoint peer {.address = {192, 0, 2, 94}, .port = 15'094};
            const std::array payload {std::byte {'h'}};
            PacketView distant_packet;
            distant_packet.kind = PacketKind::data;
            distant_packet.data.sequence = SequenceNumber {700}.advanced(
                static_cast<std::uint32_t>(capacity - 1U));
            distant_packet.data.boundary = MessageBoundary::solo;
            distant_packet.data.message_number = 1;
            distant_packet.data.destination_socket_id = 1;
            distant_packet.payload = payload;
            sparse->process_packet(distant_packet, peer);
            for (std::uint32_t turn = 0; turn < 3; ++turn) {
                std::size_t received = 0;
                auto input =
                    [&](std::span<std::byte> destination) -> UdpIoResult {
                    MutablePacketView packet;
                    packet.kind = PacketKind::control;
                    packet.control.type = ControlType::keepalive;
                    packet.control.destination_socket_id = 1;
                    if (received == 63U || received % 2U == 0U) {
                        packet.kind = PacketKind::data;
                        packet.data = distant_packet.data;
                        packet.payload = payload;
                        if (received == 63U) {
                            packet.data.sequence =
                                SequenceNumber {700}.advanced(turn);
                            packet.data.destination_socket_id = 2;
                            packet.data.message_number = turn + 1U;
                        }
                    }
                    const auto encoded = encode_packet(packet, destination);
                    REQUIRE(encoded);
                    ++received;
                    return {.bytes_transferred = encoded.bytes_written,
                        .peer = peer};
                };
                REQUIRE(fixture.channel->run_once_for_testing(input)
                        .immediate_work);
                REQUIRE_EQ(received, 64U);
                fixture.now += 200'000;
                (void)fixture.poll();
                std::array<std::byte, 1> output {};
                const auto result = healthy->receive_message(output, false, 0);
                REQUIRE_EQ(result.status, MessageIoStatus::success);
                REQUIRE_EQ(output, payload);
                REQUIRE_EQ(
                    result.first_sequence, SequenceNumber {700}.advanced(turn));
                REQUIRE_EQ(sparse->receive_message(output, false, 0).status,
                    MessageIoStatus::would_block);
                REQUIRE(!healthy->broken());
                REQUIRE(!sparse->broken());
            }
        }
    }
}

TEST(compat_channel_deferred_drop_backlog_preserves_other_peer_delivery)
{
    FairnessFixture fixture;
    const NegotiatedLiveOptions live {.receive_tsbpd = true,
        .too_late_packet_drop = true,
        .receive_delay_milliseconds = 100};
    auto busy = fixture.add(1, 0, true, 8192, live);
    auto healthy = fixture.add(2, 0, true, 4, live);
    const IpEndpoint peer {.address = {192, 0, 2, 94}, .port = 15'094};
    const std::array payload {std::byte {'h'}};
    PacketView retained;
    retained.kind = PacketKind::data;
    retained.data.sequence = SequenceNumber {700}.advanced(8191);
    retained.data.boundary = MessageBoundary::solo;
    retained.data.message_number = 1;
    retained.data.timestamp = PacketTimestamp {10'000};
    retained.data.destination_socket_id = 1;
    retained.payload = payload;
    busy->process_packet(retained, peer);
    std::array<std::byte, 64> storage {};
    for (std::uint32_t offset = 512; offset > 0; --offset) {
        const auto sequence = SequenceNumber {700}.advanced(offset - 1);
        const ReliabilityAction action {
            .kind = ReliabilityActionKind::drop_request,
            .drop = {0, {sequence, sequence}}};
        const auto encoded =
            encode_reliability_action(action, PacketTimestamp {20}, 1, storage);
        REQUIRE(encoded);
        const auto decoded =
            decode_packet(std::span {storage}.first(encoded.bytes_written));
        REQUIRE(decoded);
        busy->process_packet(decoded.packet, peer);
    }
    REQUIRE(!busy->broken());
    fixture.now = 101'020;
    retained.data.sequence = SequenceNumber {700};
    retained.data.timestamp = PacketTimestamp {0};
    retained.data.destination_socket_id = 2;
    healthy->process_packet(retained, peer);
    (void)fixture.poll();
    REQUIRE_EQ(
        busy->statistics(false, true).total.receiver_dropped.packets, 64U);
    std::array<std::byte, 1> output {};
    REQUIRE_EQ(healthy->receive_message(output, false, 0).status,
        MessageIoStatus::success);
    REQUIRE_EQ(output, payload);
    REQUIRE(!busy->broken());
    REQUIRE(!healthy->broken());
}

TEST(compat_channel_stale_nak_backlog_preserves_other_peer_delivery)
{
    FairnessFixture fixture;
    auto busy = fixture.add(1);
    auto healthy = fixture.add(2, 1);
    REQUIRE_EQ(busy->skip_group_sequences(SequenceNumber {2748}).status,
        MessageIoStatus::success);
    const IpEndpoint peer {.address = {192, 0, 2, 94}, .port = 15'094};
    std::array<SequenceRange, maximum_loss_words_per_packet> losses {};
    for (std::uint32_t i = 0; i < losses.size(); ++i) {
        const auto sequence = SequenceNumber {700U + 2U * i};
        losses[i] = {sequence, sequence};
    }
    const ReliabilityAction action {
        .kind = ReliabilityActionKind::loss_report, .loss = losses.front()};
    std::array<std::byte, maximum_data_payload_size + packet_header_size>
        storage {};
    const auto encoded = encode_reliability_action(
        action, losses, PacketTimestamp {0}, 1, storage);
    REQUIRE(encoded);
    const auto decoded =
        decode_packet(std::span {storage}.first(encoded.bytes_written));
    REQUIRE(decoded);
    for (unsigned report = 0; report < 32U; ++report)
        busy->process_packet(decoded.packet, peer);
    const std::array payload {std::byte {'h'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber {700};
    data.data.boundary = MessageBoundary::solo;
    data.data.message_number = 1;
    data.data.destination_socket_id = 2;
    data.payload = payload;
    healthy->process_packet(data, peer);
    fixture.attempted_ids.clear();
    (void)fixture.poll();
    (void)fixture.poll();
    REQUIRE(std::find(
                fixture.attempted_ids.begin(), fixture.attempted_ids.end(), 2U)
        != fixture.attempted_ids.end());
    REQUIRE_EQ(healthy->statistics(false, true).total.sent_unique.packets, 1U);
    std::array<std::byte, 1> output {};
    REQUIRE_EQ(healthy->receive_message(output, false, 0).status,
        MessageIoStatus::success);
    REQUIRE_EQ(output, payload);
    REQUIRE(!busy->broken());
    REQUIRE(!healthy->broken());
}

TEST(compat_runtime_group_member_ack_is_independent_of_group_retirement)
{
    for (const auto type : {SRT_GTYPE_BROADCAST, SRT_GTYPE_BACKUP}) {
        for (const auto initial : {SequenceNumber {900},
                 SequenceNumber {SequenceNumber::mask - 2U}}) {
            for (const bool rebased : {false, true}) {
                const auto group = std::make_shared<GroupRecord>();
                group->type = type;
                const auto channel = std::make_shared<DatagramChannel>();
                CapturedDatagrams output;
                channel->set_send_hook_for_testing(capture_datagram, &output);
                SocketOptions options;
                REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets, 8),
                    Error::none);
                std::uint64_t now = 1'000;
                const auto peer = IpEndpoint::loopback(9'026);
                ConnectionRuntime runtime {{.channel = channel,
                    .group = group,
                    .peer = peer,
                    .peer_socket_id = 77,
                    .initial_sequence = initial,
                    .peer_initial_sequence =
                        rebased ? initial.advanced(60U) : initial,
                    .has_distinct_peer_initial_sequence = rebased,
                    .peer_wire_initial_sequence =
                        rebased ? std::optional {initial} : std::nullopt,
                    .options = options,
                    .origin = ConnectionRuntime::Clock::now(),
                    .now_function = injected_now,
                    .now_context = &now}};
                const auto expect_ack = [&](SequenceNumber expected) {
                    now += 20'000U;
                    (void)runtime.poll();
                    std::size_t acknowledgements = 0;
                    for (const auto& bytes : take_datagrams(output)) {
                        const auto packet = decode_packet(bytes);
                        REQUIRE(packet);
                        if (packet.packet.kind == PacketKind::control
                            && packet.packet.control.type
                                == ControlType::acknowledgement) {
                            const auto ack =
                                decode_acknowledgement(packet.packet);
                            REQUIRE(ack);
                            REQUIRE_EQ(
                                ack.acknowledgement.next_sequence, expected);
                            REQUIRE_EQ(
                                packet.packet.control.destination_socket_id,
                                77U);
                            ++acknowledgements;
                        }
                    }
                    REQUIRE(acknowledgements > 0U);
                };
                // Retire more than the member's capacity without receiving DATA.
                REQUIRE(runtime.discard_received_before(initial.advanced(70U)));
                REQUIRE_EQ(
                    runtime.receive_snapshot(initial.advanced(70U), false)
                        .floor_sequence,
                    initial.advanced(70U));
                // Neither Backup nor Broadcast members acknowledge DATA that
                // only another member delivered.
                expect_ack(initial);
                const std::array payload {std::byte {'b'}};
                PacketView data {.kind = PacketKind::data,
                    .data = {.sequence = initial.advanced(70U),
                        .message_number = 71,
                        .boundary = MessageBoundary::solo},
                    .payload = payload};
                runtime.process_packet(data, peer);
                expect_ack(initial.advanced(71U));
                std::array<std::byte, 1> received {};
                REQUIRE_EQ(runtime.receive_message(received, false, 0).status,
                    MessageIoStatus::success);
                REQUIRE_EQ(received, payload);
                REQUIRE(
                    runtime.discard_received_before(initial.advanced(160U)));
                expect_ack(initial.advanced(71U));
                data.data.sequence = initial.advanced(160U);
                data.data.message_number = 161;
                runtime.process_packet(data, peer);
                expect_ack(initial.advanced(161U));
                REQUIRE_EQ(runtime.receive_message(received, false, 0).status,
                    MessageIoStatus::success);
                REQUIRE_EQ(received, payload);
            }
        }
    }
}

TEST(compat_runtime_rtt_metadata_ages_survive_keepalive_clear_and_broken)
{
    std::uint64_t now = 1'000;
    const auto peer = IpEndpoint::loopback(9'022);
    ConnectionRuntime runtime {{.channel = std::make_shared<DatagramChannel>(),
        .peer = peer,
        .peer_socket_id = 77,
        .initial_sequence = SequenceNumber {900},
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now}};
    auto data = runtime.rtt_data();
    REQUIRE_EQ(data.flags, 0U);
    REQUIRE_EQ(data.smoothed_microseconds, 100'000U);
    REQUIRE_EQ(
        data.local_ackack_age_microseconds, ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE);
    REQUIRE_EQ(
        data.peer_estimate_age_microseconds, ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE);
    std::array<std::byte, 64> storage {};
    const Acknowledgement ack {.kind = AcknowledgementKind::full,
        .acknowledgement_number = 1,
        .next_sequence = SequenceNumber {900},
        .round_trip_time_microseconds = 40'000,
        .round_trip_time_variance_microseconds = 5'000};
    const auto encoded = encode_acknowledgement_payload(ack, storage);
    REQUIRE(encoded);
    runtime.process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::acknowledgement,
                .type_specific = 1,
                .destination_socket_id = 0},
            .payload = std::span {storage}.first(encoded.bytes_written)},
        peer);
    data = runtime.rtt_data();
    REQUIRE_EQ(data.flags,
        ROBOTWEAX_SRT_RTT_OBSERVED | ROBOTWEAX_SRT_RTT_PEER_ESTIMATE);
    REQUIRE_EQ(data.peer_estimate_age_microseconds, 0U);
    REQUIRE_EQ(data.last_update_source, ROBOTWEAX_SRT_RTT_SOURCE_PEER_ESTIMATE);
    now = 2'000;
    runtime.process_packet({.kind = PacketKind::control,
                               .control = {.type = ControlType::keepalive}},
        peer);
    static_cast<void>(runtime.statistics(true, true));
    REQUIRE_EQ(runtime.rtt_data().peer_estimate_age_microseconds, 1'000U);
    runtime.mark_broken(0);
    now = 3'000;
    REQUIRE_EQ(runtime.rtt_data().peer_estimate_age_microseconds, 2'000U);
    REQUIRE_EQ(runtime.rtt_data().local_ackack_age_microseconds,
        ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE);
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
namespace {
struct AcpRuntimeFixture {
    constexpr static std::string_view secret = "acp1-runtime-test-password";
    const Ipv4Endpoint peer {.address = {192, 0, 2, 43}, .port = 14203};
    CryptoSession caller {{.passphrase = secret, .key_length = 16}};
    std::shared_ptr<CryptoSession> listener = std::make_shared<CryptoSession>(
        CryptoConfiguration {.passphrase = secret, .key_length = 16});
    std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    std::vector<std::byte> initial_material;
    std::uint64_t now = 1'000'000;
    std::unique_ptr<ConnectionRuntime> runtime;
    AcpRuntimeFixture(unsigned idle_ms = 5000, unsigned mss = 1500)
    {
        REQUIRE_EQ(caller.start_initiator(), Error::none);
        initial_material.assign(caller.pending_key_material().begin(),
            caller.pending_key_material().end());
        REQUIRE_EQ(
            listener->accept_key_material(caller.pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(caller.acknowledge_key_material(
                       listener->key_material_response(), true),
            Error::none);
        confirm_directional_test_keys(caller, *listener);
        REQUIRE_EQ(caller.start_session_authentication(true, 3), Error::none);
        REQUIRE_EQ(
            listener->start_session_authentication(false, 3), Error::none);
        REQUIRE_EQ(listener->establish_session_authentication(
                       caller.session_authentication()->parameters(), 200, 100),
            Error::none);
        REQUIRE_EQ(
            caller.establish_session_authentication(
                listener->session_authentication()->parameters(), 100, 200),
            Error::none);
        channel->set_send_hook_for_testing(capture_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(options.set_passphrase(secret), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::session_authentication, 1), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::experimental_acp1, 1), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::maximum_segment_size, mss), Error::none);
        runtime = std::make_unique<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = channel,
                .peer = peer,
                .local_socket_id = 200,
                .peer_socket_id = 100,
                .initial_sequence = SequenceNumber {900},
                .flow_window_packets = 256,
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .handshake_arrival_microseconds = now,
                .peer_idle_timeout_milliseconds = idle_ms,
                .crypto = listener,
                .now_function = injected_now,
                .now_context = &now});
    }
    std::vector<std::byte> wire(ControlType type,
        std::span<const std::byte> payload = {}, std::uint16_t subtype = 0,
        bool protect = true)
    {
        std::array<std::byte, 1500> bytes {}, sealed {};
        const auto encoded = encode_packet(
            {.kind = PacketKind::control,
                .control = {.type = type,
                    .subtype = subtype,
                    .timestamp =
                        PacketTimestamp {static_cast<std::uint32_t>(now)},
                    .destination_socket_id = 200},
                .payload = payload},
            bytes);
        REQUIRE(encoded);
        std::size_t written = encoded.bytes_written;
        if (protect) {
            REQUIRE_EQ(caller.session_authentication()->seal_control(
                           std::span {bytes}.first(written), sealed, written),
                Error::none);
            return {sealed.begin(),
                sealed.begin() + static_cast<std::ptrdiff_t>(written)};
        }
        return {bytes.begin(),
            bytes.begin() + static_cast<std::ptrdiff_t>(written)};
    }
    void deliver(std::span<const std::byte> bytes)
    {
        const auto decoded = decode_packet(bytes);
        REQUIRE(decoded);
        runtime->process_packet(decoded.packet, peer);
    }
};
}
TEST(acp1_runtime_rejects_bare_tampered_ack_drop_shutdown_and_peer_error)
{
    AcpRuntimeFixture fixture;
    const std::array<std::byte, 4> payload {std::byte {'x'}};
    REQUIRE_EQ(
        fixture.runtime->queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    fixture.now += 1000;
    (void)fixture.runtime->poll();
    REQUIRE_EQ(fixture.runtime->buffer_packet_counts().unacknowledged_send, 1U);
    (void)take_datagrams(fixture.output);
    std::array<std::byte, 64> ack {};
    const auto encoded = encode_acknowledgement_payload(
        {.kind = AcknowledgementKind::lite,
            .next_sequence = SequenceNumber {901}},
        ack);
    REQUIRE(encoded);
    for (auto type :
        {ControlType::acknowledgement, ControlType::acknowledgement_of_ack,
            ControlType::negative_acknowledgement, ControlType::drop_request,
            ControlType::keepalive, ControlType::shutdown,
            ControlType::peer_error}) {
        std::array<std::byte, 8> body {};
        const auto bytes = type == ControlType::acknowledgement
            ? std::span<const std::byte> {ack}.first(encoded.bytes_written)
            : std::span<const std::byte> {body}.first(
                  type == ControlType::drop_request ? 8 : 4);
        fixture.deliver(fixture.wire(type, bytes, 0, false));
        auto tampered = fixture.wire(type, bytes);
        tampered.back() ^= std::byte {1};
        fixture.deliver(tampered);
        REQUIRE(!fixture.runtime->broken());
        REQUIRE_EQ(
            fixture.runtime->buffer_packet_counts().unacknowledged_send, 1U);
    }
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.received_acknowledgements,
        0U);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, true).total.received_loss_reports,
        0U);
    REQUIRE(take_datagrams(fixture.output).empty());
    const auto valid = fixture.wire(ControlType::acknowledgement,
        std::span {ack}.first(encoded.bytes_written));
    fixture.deliver(valid);
    REQUIRE_EQ(fixture.runtime->buffer_packet_counts().unacknowledged_send, 0U);
    const auto count = fixture.runtime->statistics(false, true)
                           .total.received_acknowledgements;
    fixture.deliver(valid);
    REQUIRE_EQ(fixture.runtime->statistics(false, true)
                   .total.received_acknowledgements,
        count);
    fixture.deliver(fixture.wire(ControlType::shutdown));
    REQUIRE(fixture.runtime->broken());
}
TEST(acp1_runtime_replay_and_bare_controls_cannot_extend_idle_timeout)
{
    AcpRuntimeFixture fixture {5};
    fixture.now += 3000;
    const auto keepalive = fixture.wire(ControlType::keepalive);
    fixture.deliver(keepalive);
    fixture.now += 4000;
    fixture.deliver(keepalive); // replayed valid control is not liveness
    fixture.deliver(fixture.wire(ControlType::keepalive, {}, 0, false));
    fixture.now += 5'106'001;
    (void)fixture.runtime->poll();
    REQUIRE(fixture.runtime->broken());
    const auto output = take_datagrams(fixture.output);
    bool shutdown = false;
    for (const auto& bytes : output) {
        const auto outer = decode_packet(bytes);
        REQUIRE(outer);
        REQUIRE_EQ(outer.packet.control.subtype, authenticated_control_subtype);
        PacketView inner;
        REQUIRE(fixture.caller.session_authentication()->open_control(
            outer.packet, inner));
        shutdown |= inner.control.type == ControlType::shutdown;
    }
    REQUIRE(shutdown);
}
TEST(acp1_runtime_km_retries_use_new_envelopes_and_idempotent_inner_counters)
{
    AcpRuntimeFixture fixture;
    const auto& material = fixture.initial_material;
    std::array<std::byte, 256> km {};
    std::size_t size = 0;
    REQUIRE_EQ(fixture.caller.session_authentication()->seal(
                   false, material, km, size),
        Error::none);
    const auto body = std::span {km}.first(size);
    const auto first = fixture.wire(
        ControlType::user_defined, body, authenticated_key_request_subtype);
    const auto retry = fixture.wire(
        ControlType::user_defined, body, authenticated_key_request_subtype);
    REQUIRE(first != retry);
    fixture.deliver(first);
    fixture.deliver(retry);
    fixture.deliver(first);
    const auto responses = take_datagrams(fixture.output);
    REQUIRE_EQ(responses.size(), 2U);
    for (const auto& bytes : responses) {
        const auto outer = decode_packet(bytes);
        REQUIRE(outer);
        PacketView inner;
        REQUIRE(fixture.caller.session_authentication()->open_control(
            outer.packet, inner));
        REQUIRE_EQ(inner.control.subtype, authenticated_key_response_subtype);
        std::span<const std::byte> opened;
        REQUIRE(fixture.caller.session_authentication()->open(
            true, inner.payload, opened));
    }
    REQUIRE(!fixture.runtime->broken());
}
TEST(acp1_runtime_deferred_control_preserves_exact_sealed_bytes)
{
    AcpRuntimeFixture fixture;
    struct Attempts {
        std::vector<std::vector<std::byte>> bytes;
        bool blocked = true;
    } attempts;
    fixture.channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, Ipv4Endpoint,
            void* context) noexcept -> UdpIoResult {
            auto& state = *static_cast<Attempts*>(context);
            state.bytes.emplace_back(bytes.begin(), bytes.end());
            return state.blocked
                ? UdpIoResult {.error = Error::would_block}
                : UdpIoResult {.bytes_transferred = bytes.size()};
        },
        &attempts);
    fixture.now += 1'300'000;
    (void)fixture.runtime->poll();
    REQUIRE(!attempts.bytes.empty());
    const auto first = attempts.bytes.front();
    attempts.blocked = false;
    fixture.now += 1000;
    (void)fixture.runtime->poll();
    REQUIRE(attempts.bytes.size() >= 2U);
    REQUIRE_EQ(attempts.bytes[1], first);
    REQUIRE_EQ(decode_packet(first).packet.control.subtype,
        authenticated_control_subtype);
    REQUIRE(!fixture.runtime->broken());
}
TEST(acp1_runtime_splits_sparse_naks_to_fit_small_mss)
{
    AcpRuntimeFixture fixture {5000, 256};
    for (unsigned i = 0; i < 100; ++i) {
        const SequenceNumber sequence {901 + 2 * i};
        const std::array payload {std::byte {'x'}};
        EncryptionKey key {};
        const auto encrypted =
            encrypt_fixture(fixture.caller, sequence, payload, key);
        fixture.runtime->process_packet(
            {.kind = PacketKind::data,
                .data = {.sequence = sequence,
                    .message_number = i + 1,
                    .boundary = MessageBoundary::solo,
                    .encryption_key = key},
                .payload = encrypted},
            fixture.peer);
    }
    fixture.now += 1'000'000;
    (void)fixture.runtime->poll();
    unsigned naks = 0;
    for (const auto& bytes : take_datagrams(fixture.output)) {
        REQUIRE(bytes.size() <= 256U - 48U);
        const auto outer = decode_packet(bytes);
        REQUIRE(outer);
        PacketView inner;
        // Very old reports may legitimately leave the 64-packet window.
        if (!fixture.caller.session_authentication()->open_control(
                outer.packet, inner))
            continue;
        if (inner.control.type == ControlType::negative_acknowledgement)
            ++naks;
    }
    REQUIRE(naks > 1U);
    REQUIRE(!fixture.runtime->broken());
}

TEST(
    acp1_runtime_superseded_controls_under_backpressure_keep_monotonic_counters)
{
    AcpRuntimeFixture fixture;
    struct BlockedWire {
        std::vector<std::vector<std::byte>> accepted;
        bool blocked = true;
    } wire_state;
    fixture.channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, Ipv4Endpoint,
            void* context) noexcept -> UdpIoResult {
            auto& state = *static_cast<BlockedWire*>(context);
            if (state.blocked)
                return UdpIoResult {.error = Error::would_block};
            state.accepted.emplace_back(bytes.begin(), bytes.end());
            return UdpIoResult {.bytes_transferred = bytes.size()};
        },
        &wire_state);

    auto deliver_full_ack = [&](std::uint32_t ack_seq, std::uint32_t next_seq) {
        std::array<std::byte, 64> ack_payload {};
        const auto encoded = encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::full,
                .acknowledgement_number = ack_seq,
                .next_sequence = SequenceNumber {next_seq},
                .round_trip_time_microseconds = 1000,
                .round_trip_time_variance_microseconds = 200,
                .available_receive_buffer_packets = 128},
            ack_payload);
        REQUIRE(encoded);
        std::array<std::byte, 256> raw {}, sealed {};
        const auto packet_encoded = encode_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement,
                    .type_specific = ack_seq,
                    .timestamp = PacketTimestamp {static_cast<std::uint32_t>(
                        fixture.now)},
                    .destination_socket_id = 200},
                .payload =
                    std::span {ack_payload}.first(encoded.bytes_written)},
            raw);
        REQUIRE(packet_encoded);
        std::size_t written = packet_encoded.bytes_written;
        REQUIRE_EQ(fixture.caller.session_authentication()->seal_control(
                       std::span {raw}.first(written), sealed, written),
            Error::none);
        fixture.deliver(std::span {sealed}.first(written));
    };

    // 1. Seed initial ACKACK at the head of pending_datagram_head_ under EAGAIN.
    deliver_full_ack(1, 900);

    // 2. Enqueue 65 KMRSP controls behind the queued ACKACK while still blocked.
    std::array<std::byte, 256> km {};
    std::size_t km_size = 0;
    REQUIRE_EQ(fixture.caller.session_authentication()->seal(
                   false, fixture.initial_material, km, km_size),
        Error::none);
    const auto km_body = std::span {km}.first(km_size);
    for (unsigned i = 0; i < 65; ++i) {
        fixture.now += 100;
        fixture.deliver(fixture.wire(ControlType::user_defined, km_body,
            authenticated_key_request_subtype));
    }

    // 3. Trigger a newer ACKACK that supersedes the head ACKACK with a counter
    // > 64 ahead of the earliest queued KMRSP.
    fixture.now += 100;
    deliver_full_ack(2, 900);
    REQUIRE(wire_state.accepted.empty());

    // 4. Unblock UDP and flush all pending controls. Every emitted control must
    // arrive in strictly increasing counter order and pass open_control().
    wire_state.blocked = false;
    for (unsigned step = 0; step < 4; ++step) {
        fixture.now += 2'000;
        (void)fixture.runtime->poll();
    }
    REQUIRE(wire_state.accepted.size() >= 66U);
    for (const auto& datagram : wire_state.accepted) {
        const auto outer = decode_packet(datagram);
        REQUIRE(outer);
        PacketView inner;
        REQUIRE(fixture.caller.session_authentication()->open_control(
            outer.packet, inner));
    }
    REQUIRE(!fixture.runtime->broken());
}
#endif

TEST(session_auth_ctr_fec_parity_does_not_extend_idle_timeout)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 91}, .port = 14'601};
    const CryptoConfiguration crypto_configuration {
        .passphrase = "session-auth-fec-idle-fixture",
        .mode = CryptoMode::aes_ctr,
        .key_length = 16,
    };
    CryptoSession sender_crypto {crypto_configuration};
    auto receiver_crypto =
        std::make_shared<CryptoSession>(crypto_configuration);
    REQUIRE_EQ(sender_crypto.start_initiator(), Error::none);
    REQUIRE_EQ(receiver_crypto->accept_key_material(
                   sender_crypto.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto.acknowledge_key_material(
                   receiver_crypto->key_material_response(), true),
        Error::none);
    REQUIRE_EQ(sender_crypto.start_session_authentication(
                   true, session_authentication_version),
        Error::none);
    REQUIRE_EQ(receiver_crypto->start_session_authentication(
                   false, session_authentication_version),
        Error::none);
    REQUIRE_EQ(
        receiver_crypto->establish_session_authentication(
            sender_crypto.session_authentication()->parameters(), 200, 100),
        Error::none);
    REQUIRE_EQ(
        sender_crypto.establish_session_authentication(
            receiver_crypto->session_authentication()->parameters(), 100, 200),
        Error::none);

    SocketOptions options;
    REQUIRE_EQ(
        options.set_passphrase("session-auth-fec-idle-fixture"), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::session_authentication, 1), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:1,arq:never"), Error::none);
    options.set_effective_packet_filter(options.packet_filter_configuration());

    std::uint64_t now = 1'000'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .local_socket_id = 200,
        .peer_socket_id = 100,
        .initial_sequence = SequenceNumber {900},
        .flow_window_packets = 256,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .handshake_arrival_microseconds = now,
        .peer_idle_timeout_milliseconds = 5,
        .crypto = receiver_crypto,
        .now_function = injected_now,
        .now_context = &now,
    }};

    // Deliver authenticated parity packets without reconstructing source DATA.
    for (unsigned step = 0; step < 3; ++step) {
        now += 2'000;
        std::array<std::byte, 8> raw_parity {};
        REQUIRE_EQ(
            encode_fec_control_header(
                {.group_index = -1, .flags_recovery = 0, .length_recovery = 4},
                raw_parity),
            Error::none);
        DataHeader header {
            .sequence = SequenceNumber {901U + step * 2U},
            .message_number = 0,
            .timestamp = PacketTimestamp {static_cast<std::uint32_t>(now)},
            .destination_socket_id = 200,
        };
        std::array<std::byte, 128> sealed_parity {};
        std::size_t written = 0;
        REQUIRE_EQ(sender_crypto.session_authentication()->seal_fec(
                       header, raw_parity, sealed_parity, written),
            Error::none);
        runtime.process_packet(
            {.kind = PacketKind::data,
                .data = header,
                .payload = std::span {sealed_parity}.first(written)},
            peer);
    }
    now = 6'110'001;
    (void)runtime.poll();
    REQUIRE(runtime.broken());
}

#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_ACP1) && defined(ENABLE_AEAD_API_PREVIEW)
TEST(acp1_runtime_gcm_fec_recovers_with_authenticated_parity_and_controls)
{
    constexpr std::array row_dropped {0U};
    exercise_gcm_fec_geometry("fec,cols:2,rows:1,arq:onreq", 2U, row_dropped,
        1U, 1U, false, true, true, true);
    constexpr std::array matrix_dropped {0U, 1U, 3U, 5U, 8U};
    exercise_gcm_fec_geometry("fec,cols:3,rows:3,layout:even,arq:onreq", 9U,
        matrix_dropped, 6U, 5U, false, true, true, true);
}
#endif

TEST(compat_runtime_rejects_ack_of_pending_udp_data_and_caps_credit)
{
    for (const auto kind : {AcknowledgementKind::lite,
             AcknowledgementKind::small, AcknowledgementKind::full}) {
        BackpressureFixture fixture;
        fixture.enqueue();
        (void)fixture.runtime->poll();
        REQUIRE(!fixture.output.attempts.empty());
        const auto original = fixture.output.attempts.front();
        auto deliver = [&](SequenceNumber next) {
            std::array<std::byte, 32> bytes {};
            const Acknowledgement ack {.kind = kind,
                .next_sequence = next,
                .available_receive_buffer_packets = 0x7fffffffU};
            const auto encoded = encode_acknowledgement_payload(ack, bytes);
            REQUIRE(encoded);
            fixture.runtime->process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::acknowledgement},
                    .payload = std::span {bytes}.first(encoded.bytes_written)},
                fixture.peer);
        };
        deliver(SequenceNumber {701});
        REQUIRE_EQ(fixture.runtime->statistics(false, true)
                       .instantaneous.flow_window_packets,
            64U);
        fixture.output.blocked = false;
        fixture.now += 10'000U;
        (void)fixture.runtime->poll();
        const auto sent = take_datagrams(fixture.output.accepted);
        REQUIRE(std::find(sent.begin(), sent.end(), original) != sent.end());
        deliver(SequenceNumber {701});
        REQUIRE(fixture.runtime->statistics(false, true)
                    .instantaneous.flow_window_packets
            <= 64U);
    }
}

TEST(
    compat_channel_optional_encryption_discards_full_ring_without_starving_peer)
{
    for (const bool local_secret : {false, true}) {
        FairnessFixture fixture;
        CapturedDatagrams captured;
        fixture.channel->set_send_hook_for_testing(capture_datagram, &captured);
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::enforced_encryption, 0), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::send_buffer_packets, 4), Error::none);
        REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets, 8192),
            Error::none);
        std::shared_ptr<CryptoSession> crypto;
        if (local_secret) {
            crypto = std::make_shared<CryptoSession>(CryptoConfiguration {
                .passphrase = "synthetic missing peer key", .key_length = 16});
        }
        const IpEndpoint peer {.address = {192, 0, 2, 94}, .port = 15'094};
        auto rejected = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = fixture.channel,
                .peer = peer,
                .peer_socket_id = 1,
                .initial_sequence = SequenceNumber {700},
                .flow_window_packets = 8192,
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = crypto,
                .now_function = injected_now,
                .now_context = &fixture.now});
        REQUIRE(fixture.channel->register_connection(1, rejected));
        auto healthy = fixture.add(2);
        std::uint32_t discarded = 0;
        std::uint32_t turns = 0;
        const std::array payload {std::byte {'h'}};
        while (discarded < 8192) {
            unsigned received = 0;
            bool delivered_healthy = false;
            auto input =
                [&](std::span<std::byte> storage) noexcept -> UdpIoResult {
                if (delivered_healthy)
                    return {.error = Error::would_block};
                MutablePacketView packet;
                packet.kind = PacketKind::data;
                auto& header = packet.data;
                header.boundary = MessageBoundary::solo;
                if (received < 63 && discarded < 8192) {
                    header.sequence = SequenceNumber {700}.advanced(discarded);
                    header.message_number = ++discarded;
                    header.encryption_key = EncryptionKey::even;
                    header.destination_socket_id = 1;
                    packet.payload = payload;
                    ++received;
                    const auto encoded = encode_packet(packet, storage);
                    return {.bytes_transferred = encoded.bytes_written,
                        .peer = peer};
                }
                delivered_healthy = true;
                header.sequence = SequenceNumber {700}.advanced(turns);
                header.message_number = turns + 1;
                header.destination_socket_id = 2;
                packet.payload = payload;
                const auto encoded = encode_packet(packet, storage);
                return {
                    .bytes_transferred = encoded.bytes_written, .peer = peer};
            };
            (void)fixture.channel->run_once_for_testing(input);
            fixture.now += 11'000;
            (void)fixture.poll();
            std::array<std::byte, 1> output {};
            REQUIRE_EQ(healthy->receive_message(output, false, 0).status,
                MessageIoStatus::success);
            REQUIRE_EQ(output, payload);
            REQUIRE_EQ(rejected->receive_message(output, false, 0).status,
                MessageIoStatus::would_block);
            REQUIRE(!healthy->broken());
            REQUIRE(!rejected->broken());
            ++turns;
        }
        REQUIRE_EQ(rejected->statistics(false, true)
                       .total.receiver_undecryptable.packets,
            8192U);
        bool acknowledged_cycle = false;
        for (const auto& datagram : take_datagrams(captured)) {
            const auto packet = decode_packet(datagram);
            REQUIRE(packet);
            if (packet.packet.kind == PacketKind::control
                && packet.packet.control.destination_socket_id == 1
                && packet.packet.control.type == ControlType::acknowledgement) {
                const auto ack = decode_acknowledgement(packet.packet);
                REQUIRE(ack);
                acknowledged_cycle |=
                    ack.acknowledgement.next_sequence == SequenceNumber {8892};
            }
        }
        REQUIRE(acknowledged_cycle);
    }
}

namespace {

struct MulticastIngressFixture {
    static constexpr std::uint32_t dispatch_id = 0x40000001U;
    static constexpr std::uint32_t member_id = 101U;
    std::uint64_t now = 0;
    CapturedDatagrams output;
    std::shared_ptr<DatagramChannel> control =
        std::make_shared<DatagramChannel>();
    DatagramChannel multicast;
    std::shared_ptr<ConnectionRuntime> runtime;

    MulticastIngressFixture()
    {
        control->set_send_hook_for_testing(capture_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 0), Error::none);
        runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = control,
                .peer = IpEndpoint::loopback(9000),
                .peer_socket_id = 77,
                .initial_sequence = SequenceNumber {42},
                .options = options,
                .peer_idle_timeout_milliseconds = 5,
                .now_function = injected_now,
                .now_context = &now,
            });
        REQUIRE(multicast.register_ingress_route(
            dispatch_id, runtime, PacketIngress::multicast_data));
        REQUIRE(control->register_ingress_route(
            dispatch_id, runtime, PacketIngress::unicast_session));
        REQUIRE(control->register_ingress_route(
            member_id, runtime, PacketIngress::unicast_session));
    }

    void deliver(DatagramChannel& channel, const MutablePacketView& packet,
        IpEndpoint peer = IpEndpoint::loopback(9000))
    {
        std::array<std::byte, 1500> bytes {};
        const auto encoded = encode_packet(packet, bytes);
        REQUIRE(encoded);
        bool consumed = false;
        auto input = [&](std::span<std::byte> destination) -> UdpIoResult {
            if (consumed)
                return {.error = Error::would_block};
            consumed = true;
            std::copy_n(
                bytes.begin(), encoded.bytes_written, destination.begin());
            return {.bytes_transferred = encoded.bytes_written, .peer = peer};
        };
        (void)channel.run_once_for_testing(input);
    }
};

} // namespace

TEST(compat_multicast_ingress_rejects_shutdown_but_unicast_keeps_control)
{
    for (const auto destination : {MulticastIngressFixture::dispatch_id,
             MulticastIngressFixture::member_id}) {
        MulticastIngressFixture fixture;
        const std::array<std::byte, 4> payload {};
        MutablePacketView packet;
        packet.kind = PacketKind::control;
        packet.control.type = ControlType::shutdown;
        packet.control.destination_socket_id =
            MulticastIngressFixture::dispatch_id;
        packet.payload = payload;
        fixture.deliver(fixture.multicast, packet);
        REQUIRE(!fixture.runtime->peer_closed());
        REQUIRE(!fixture.runtime->broken());
        packet.control.destination_socket_id = destination;
        fixture.deliver(*fixture.control, packet);
        REQUIRE(fixture.runtime->peer_closed());
    }
}

TEST(compat_multicast_ingress_rejects_acknowledgements_before_statistics)
{
    MulticastIngressFixture fixture;
    std::array<std::byte, 4> payload {};
    REQUIRE(encode_acknowledgement_payload(
        {.kind = AcknowledgementKind::lite,
            .next_sequence = SequenceNumber {42}},
        payload));
    MutablePacketView packet;
    packet.kind = PacketKind::control;
    packet.control.type = ControlType::acknowledgement;
    packet.control.destination_socket_id = MulticastIngressFixture::dispatch_id;
    packet.payload = payload;
    fixture.deliver(fixture.multicast, packet);
    REQUIRE_EQ(fixture.runtime->statistics(false, false)
                   .total.received_acknowledgements,
        0U);
    fixture.deliver(*fixture.control, packet);
    REQUIRE_EQ(fixture.runtime->statistics(false, false)
                   .total.received_acknowledgements,
        1U);
}

TEST(compat_multicast_ingress_rejected_keepalive_does_not_extend_liveness)
{
    MulticastIngressFixture fixture;
    const std::array<std::byte, 4> payload {};
    MutablePacketView packet;
    packet.kind = PacketKind::control;
    packet.control.type = ControlType::keepalive;
    packet.control.destination_socket_id = MulticastIngressFixture::dispatch_id;
    packet.payload = payload;
    fixture.now = 4000;
    fixture.deliver(fixture.multicast, packet);
    fixture.now = 5'110'001;
    (void)fixture.runtime->poll();
    REQUIRE(fixture.runtime->broken());
}

TEST(compat_multicast_ingress_source_destination_and_merge_admission)
{
    MulticastIngressFixture fixture;
    const std::array payload {std::byte {'a'}};
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = MulticastIngressFixture::dispatch_id;
    packet.data.sequence = SequenceNumber {42};
    packet.data.message_number = 1;
    packet.data.boundary = MessageBoundary::solo;
    packet.data.in_order = true;
    packet.payload = payload;
    for (const auto source : {IpEndpoint::loopback(9001),
             IpEndpoint {.address = {127, 0, 0, 2}, .port = 9000},
             IpEndpoint::ipv6_loopback(9000)})
        fixture.deliver(fixture.multicast, packet, source);
    REQUIRE_EQ(fixture.runtime->foreign_peer_packets(), 3U);
    packet.data.destination_socket_id = MulticastIngressFixture::member_id;
    fixture.deliver(fixture.multicast, packet);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received.packets, 0U);
    REQUIRE_EQ(fixture.multicast.unrouted_datagrams(), 1U);
    packet.data.destination_socket_id = MulticastIngressFixture::dispatch_id;
    fixture.deliver(fixture.multicast, packet);
    fixture.deliver(*fixture.control, packet);
    std::array<std::byte, 1> output {};
    REQUIRE_EQ(fixture.runtime->receive_message(output, false, 0).status,
        MessageIoStatus::success);
    REQUIRE_EQ(output, payload);
    REQUIRE_EQ(fixture.runtime->receive_message(output, false, 0).status,
        MessageIoStatus::would_block);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
}

namespace robotweax::srt::compat {
struct MulticastIngressTestAccess {
    static std::shared_ptr<const MulticastIngressBinding> snapshot(
        DatagramChannel& channel, std::uint32_t id)
    {
        std::lock_guard lock(channel.routes_mutex_);
        return channel.routes_.at(id).multicast_binding;
    }
    static std::uint64_t generation(
        const std::shared_ptr<const MulticastIngressBinding>& binding)
    {
        return binding->generation_;
    }
    static void prepare_last_generation(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        runtime.multicast_ingress_generation_ =
            std::numeric_limits<std::uint64_t>::max() - 1U;
    }
};
} // namespace robotweax::srt::compat

namespace {

MutablePacketView multicast_binding_packet(std::span<const std::byte> payload)
{
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data.destination_socket_id = MulticastIngressFixture::dispatch_id;
    packet.data.sequence = SequenceNumber {42};
    packet.data.message_number = 1;
    packet.data.boundary = MessageBoundary::solo;
    packet.data.in_order = true;
    packet.payload = payload;
    return packet;
}

PacketView binding_view(const MutablePacketView& packet)
{
    PacketView view;
    view.kind = packet.kind;
    view.data = packet.data;
    view.control = packet.control;
    view.payload = packet.payload;
    return view;
}

void require_no_binding_data(ConnectionRuntime& runtime)
{
    REQUIRE_EQ(runtime.statistics(false, false).total.received.packets, 0U);
    REQUIRE_EQ(runtime.foreign_peer_packets(), 0U);
    std::array<std::byte, 1> output {};
    REQUIRE_EQ(runtime.receive_message(output, false, 0).status,
        MessageIoStatus::would_block);
}

MulticastIngressConfiguration binding_source(
    IpEndpoint endpoint, std::uint32_t local_scope = 0)
{
    return {.source = {.kind = MulticastSourceKind::announcement,
                .group_id = MulticastIngressFixture::dispatch_id,
                .endpoint = endpoint},
        .interface_scope_id = local_scope};
}

} // namespace

TEST(compat_multicast_binding_rejects_missing_foreign_and_mismatched_tokens)
{
    MulticastIngressFixture fixture;
    MulticastIngressFixture other;
    const std::array payload {std::byte {'a'}};
    auto packet = multicast_binding_packet(payload);
    const auto token = MulticastIngressTestAccess::snapshot(
        fixture.multicast, fixture.dispatch_id);
    const auto foreign = MulticastIngressTestAccess::snapshot(
        other.multicast, other.dispatch_id);
    fixture.runtime->process_packet(binding_view(packet),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data);
    fixture.runtime->process_packet(binding_view(packet),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data, foreign);
    fixture.runtime->process_packet(binding_view(packet),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data,
        std::make_shared<MulticastIngressBinding>());
    ++packet.data.destination_socket_id;
    fixture.runtime->process_packet(binding_view(packet),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data, token);
    require_no_binding_data(*fixture.runtime);
}

TEST(compat_multicast_binding_fences_captured_work_after_unregister_and_rebind)
{
    MulticastIngressFixture fixture;
    const std::array payload {std::byte {'a'}};
    const auto packet = multicast_binding_packet(payload);
    // Capture exactly the identity dispatch copies before dropping routes_mutex_.
    const auto old = MulticastIngressTestAccess::snapshot(
        fixture.multicast, fixture.dispatch_id);
    fixture.multicast.unregister_connection(fixture.dispatch_id);
    fixture.runtime->process_packet(binding_view(packet),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data, old);
    require_no_binding_data(*fixture.runtime);
    REQUIRE(fixture.multicast.register_ingress_route(
        fixture.dispatch_id, fixture.runtime, PacketIngress::multicast_data));
    const auto current = MulticastIngressTestAccess::snapshot(
        fixture.multicast, fixture.dispatch_id);
    REQUIRE(current != old);
    REQUIRE_EQ(MulticastIngressTestAccess::generation(current),
        MulticastIngressTestAccess::generation(old) + 1U);
    fixture.runtime->process_packet(binding_view(packet),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data, old);
    require_no_binding_data(*fixture.runtime);
    fixture.deliver(fixture.multicast, packet);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
}

TEST(compat_multicast_binding_replacement_survives_old_channel_teardown)
{
    MulticastIngressFixture fixture;
    const std::array payload {std::byte {'a'}};
    const auto packet = multicast_binding_packet(payload);
    DatagramChannel replacement;
    REQUIRE(replacement.register_ingress_route(
        fixture.dispatch_id, fixture.runtime, PacketIngress::multicast_data));
    fixture.deliver(fixture.multicast, packet);
    require_no_binding_data(*fixture.runtime);
    fixture.multicast.unregister_connection(fixture.dispatch_id);
    fixture.deliver(replacement, packet);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
}

// A replacement on another channel supersedes the identity; the route that
// carried the old identity leaves its channel with it, instead of lingering
// there until that channel's teardown and dropping routed datagrams.
TEST(
    compat_multicast_binding_replacement_retires_the_route_on_the_former_channel)
{
    MulticastIngressFixture fixture;
    const std::array payload {std::byte {'a'}};
    const auto packet = multicast_binding_packet(payload);
    const auto former = std::make_shared<DatagramChannel>();
    const auto current = std::make_shared<DatagramChannel>();
    REQUIRE(former->register_ingress_route(
        fixture.dispatch_id, fixture.runtime, PacketIngress::multicast_data));
    REQUIRE(former->has_ingress_route(fixture.dispatch_id,
        fixture.runtime.get(), PacketIngress::multicast_data));
    REQUIRE(current->register_ingress_route(
        fixture.dispatch_id, fixture.runtime, PacketIngress::multicast_data));
    REQUIRE(!former->has_ingress_route(fixture.dispatch_id,
        fixture.runtime.get(), PacketIngress::multicast_data));
    fixture.deliver(*former, packet);
    REQUIRE_EQ(former->unrouted_datagrams(), 1U);
    REQUIRE_EQ(fixture.runtime->rejected_multicast_packets(), 0U);
    require_no_binding_data(*fixture.runtime);
    fixture.deliver(*current, packet);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
    // The fixture's own channel is not shared, so it carries no publisher;
    // its stale route stays until its teardown, as before.
    REQUIRE(fixture.multicast.has_ingress_route(fixture.dispatch_id,
        fixture.runtime.get(), PacketIngress::multicast_data));
}

TEST(compat_multicast_binding_channel_destruction_revokes_captured_identity)
{
    MulticastIngressFixture fixture;
    const std::array payload {std::byte {'a'}};
    auto channel = std::make_unique<DatagramChannel>();
    REQUIRE(channel->register_ingress_route(
        fixture.dispatch_id, fixture.runtime, PacketIngress::multicast_data));
    const auto captured =
        MulticastIngressTestAccess::snapshot(*channel, fixture.dispatch_id);
    channel.reset();
    fixture.runtime->process_packet(
        binding_view(multicast_binding_packet(payload)),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data,
        captured);
    require_no_binding_data(*fixture.runtime);
}

TEST(
    compat_multicast_binding_duplicate_or_exhausted_registration_preserves_active_route)
{
    for (const bool exhaust : {false, true}) {
        MulticastIngressFixture fixture;
        const std::array payload {std::byte {'a'}};
        if (exhaust) {
            fixture.multicast.unregister_connection(fixture.dispatch_id);
            MulticastIngressTestAccess::prepare_last_generation(
                *fixture.runtime);
            REQUIRE(
                fixture.multicast.register_ingress_route(fixture.dispatch_id,
                    fixture.runtime, PacketIngress::multicast_data));
        }
        const auto before = MulticastIngressTestAccess::snapshot(
            fixture.multicast, fixture.dispatch_id);
        if (exhaust) {
            REQUIRE_EQ(MulticastIngressTestAccess::generation(before),
                std::numeric_limits<std::uint64_t>::max());
            DatagramChannel replacement;
            REQUIRE(!replacement.register_ingress_route(fixture.dispatch_id,
                fixture.runtime, PacketIngress::multicast_data));
            fixture.deliver(replacement, multicast_binding_packet(payload));
            REQUIRE_EQ(replacement.unrouted_datagrams(), 1U);
        } else {
            REQUIRE(
                !fixture.multicast.register_ingress_route(fixture.dispatch_id,
                    fixture.runtime, PacketIngress::multicast_data));
        }
        REQUIRE(MulticastIngressTestAccess::snapshot(
                    fixture.multicast, fixture.dispatch_id)
            == before);
        fixture.deliver(fixture.multicast, multicast_binding_packet(payload));
        REQUIRE_EQ(fixture.runtime->statistics(false, false)
                       .total.received_unique.packets,
            1U);
    }
}

TEST(
    compat_multicast_binding_independent_source_keeps_unicast_peer_validation_and_merge)
{
    MulticastIngressFixture fixture;
    const IpEndpoint source {.address = {127, 0, 0, 2}, .port = 6000};
    const std::array payload {std::byte {'a'}};
    const auto packet = multicast_binding_packet(payload);
    fixture.multicast.unregister_connection(fixture.dispatch_id);
    REQUIRE(fixture.multicast.register_ingress_route(fixture.dispatch_id,
        fixture.runtime, PacketIngress::multicast_data,
        binding_source(source)));
    for (const auto wrong :
        {IpEndpoint::loopback(9000), IpEndpoint::loopback(6000),
            IpEndpoint {.address = source.address, .port = 6001}})
        fixture.deliver(fixture.multicast, packet, wrong);
    fixture.deliver(*fixture.control, packet, source);
    REQUIRE_EQ(fixture.runtime->foreign_peer_packets(), 4U);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received.packets, 0U);
    fixture.deliver(fixture.multicast, packet, source);
    fixture.deliver(*fixture.control, packet);
    std::array<std::byte, 1> output {};
    REQUIRE_EQ(fixture.runtime->receive_message(output, false, 0).status,
        MessageIoStatus::success);
    REQUIRE_EQ(output, payload);
    REQUIRE_EQ(fixture.runtime->receive_message(output, false, 0).status,
        MessageIoStatus::would_block);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
    MutablePacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id = fixture.dispatch_id;
    const std::array<std::byte, 4> zero {};
    shutdown.payload = zero;
    fixture.deliver(fixture.multicast, shutdown, source);
    fixture.deliver(*fixture.control, shutdown, source);
    REQUIRE(!fixture.runtime->peer_closed());
    fixture.deliver(*fixture.control, shutdown);
    REQUIRE(fixture.runtime->peer_closed());
}

TEST(compat_multicast_binding_invalid_configuration_does_not_replace_live_route)
{
    MulticastIngressFixture fixture;
    for (unsigned invalid = 0; invalid < 6; ++invalid) {
        DatagramChannel candidate;
        auto config = binding_source(IpEndpoint::loopback(6000));
        auto provenance = PacketIngress::multicast_data;
        switch (invalid) {
        case 0:
            ++config.source.group_id;
            break;
        case 1:
            config.source.kind = MulticastSourceKind::offer;
            break;
        case 2:
            config.source.endpoint.port = 0;
            break;
        case 3:
            provenance = PacketIngress::unicast_session;
            break;
        case 4:
            config.interface_scope_id = 4;
            break;
        case 5:
            provenance = static_cast<PacketIngress>(99);
            break;
        }
        REQUIRE(!candidate.register_ingress_route(
            fixture.dispatch_id, fixture.runtime, provenance, config));
    }
    const std::array payload {std::byte {'a'}};
    fixture.deliver(fixture.multicast, multicast_binding_packet(payload));
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
}

TEST(compat_multicast_binding_local_ipv6_scope_is_not_learned_from_wire)
{
    MulticastIngressFixture fixture;
    IpEndpoint source = IpEndpoint::ipv6_loopback(6000);
    source.address[0] = 0xfe;
    source.address[1] = 0x80;
    DatagramChannel scoped;
    REQUIRE(!scoped.register_ingress_route(fixture.dispatch_id, fixture.runtime,
        PacketIngress::multicast_data, binding_source(source)));
    REQUIRE(scoped.register_ingress_route(fixture.dispatch_id, fixture.runtime,
        PacketIngress::multicast_data, binding_source(source, 3)));
    const std::array payload {std::byte {'a'}};
    const auto packet = multicast_binding_packet(payload);
    source.scope_id = 4;
    fixture.deliver(scoped, packet, source);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received.packets, 0U);
    source.scope_id = 3;
    fixture.deliver(scoped, packet, source);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
}

TEST(compat_multicast_binding_stale_snapshot_cannot_extend_liveness)
{
    MulticastIngressFixture fixture;
    const auto old = MulticastIngressTestAccess::snapshot(
        fixture.multicast, fixture.dispatch_id);
    fixture.multicast.unregister_connection(fixture.dispatch_id);
    const std::array payload {std::byte {'a'}};
    fixture.now = 4000;
    fixture.runtime->process_packet(
        binding_view(multicast_binding_packet(payload)),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data, old);
    require_no_binding_data(*fixture.runtime);
    fixture.now = 5'110'001;
    (void)fixture.runtime->poll();
    REQUIRE(fixture.runtime->broken());
}

TEST(compat_multicast_binding_runtime_close_rejects_late_work_and_registration)
{
    MulticastIngressFixture fixture;
    const auto old = MulticastIngressTestAccess::snapshot(
        fixture.multicast, fixture.dispatch_id);
    fixture.runtime->close();
    const std::array payload {std::byte {'a'}};
    fixture.runtime->process_packet(
        binding_view(multicast_binding_packet(payload)),
        IpEndpoint::loopback(9000), {}, PacketIngress::multicast_data, old);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received.packets, 0U);
    DatagramChannel replacement;
    REQUIRE(!replacement.register_ingress_route(
        fixture.dispatch_id, fixture.runtime, PacketIngress::multicast_data));
}

TEST(
    compat_runtime_multicast_binding_native_udp_preserves_independent_source_port)
{
    MulticastIngressFixture fixture;
    DatagramChannel channel;
    UdpSocket sender;
    REQUIRE_EQ(channel.socket.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE_EQ(sender.bind(IpEndpoint::loopback()), Error::none);
    const auto destination = channel.socket.local_endpoint();
    const auto source = sender.local_endpoint();
    REQUIRE(destination);
    REQUIRE(source);
    REQUIRE(source.endpoint != IpEndpoint::loopback(9000));
    REQUIRE(channel.register_ingress_route(fixture.dispatch_id, fixture.runtime,
        PacketIngress::multicast_data, binding_source(source.endpoint)));
    const std::array payload {std::byte {'a'}};
    const auto packet = multicast_binding_packet(payload);
    std::array<std::byte, 64> bytes {};
    const auto encoded = encode_packet(packet, bytes);
    REQUIRE(encoded);
    REQUIRE(sender.send_to(
        std::span {bytes}.first(encoded.bytes_written), destination.endpoint));
    const auto ready = channel.socket.wait_readable(2000);
    REQUIRE(ready);
    REQUIRE(ready.ready);
    (void)channel.run_once_for_testing();
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
    std::array<std::byte, 1> received {};
    REQUIRE_EQ(fixture.runtime->receive_message(received, false, 0).status,
        MessageIoStatus::success);
    REQUIRE_EQ(received, payload);
}

TEST(compat_multicast_binding_global_ipv6_source_keeps_scope_zero)
{
    MulticastIngressFixture fixture;
    DatagramChannel channel;
    const auto source = IpEndpoint::ipv6_loopback(6000);
    REQUIRE(
        !channel.register_ingress_route(fixture.dispatch_id, fixture.runtime,
            PacketIngress::multicast_data, binding_source(source, 3)));
    auto scoped_wire = source;
    scoped_wire.scope_id = 3;
    REQUIRE(
        !channel.register_ingress_route(fixture.dispatch_id, fixture.runtime,
            PacketIngress::multicast_data, binding_source(scoped_wire)));
    REQUIRE(channel.register_ingress_route(fixture.dispatch_id, fixture.runtime,
        PacketIngress::multicast_data, binding_source(source)));
    const std::array payload {std::byte {'a'}};
    fixture.deliver(channel, multicast_binding_packet(payload), source);
    REQUIRE_EQ(
        fixture.runtime->statistics(false, false).total.received_unique.packets,
        1U);
}

TEST(compat_multicast_binding_expected_runtime_fences_ingress_retirement)
{
    auto first = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.peer = IpEndpoint::loopback(1),
            .local_socket_id = 107,
            .peer_socket_id = 108});
    auto next = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.peer = IpEndpoint::loopback(1),
            .local_socket_id = 207,
            .peer_socket_id = 208});
    DatagramChannel channel;
    constexpr auto id = group_handle_mask | 1U;
    REQUIRE(channel.register_ingress_route(
        id, first, PacketIngress::unicast_session));
    channel.unregister_connection(id, next.get());
    REQUIRE(channel.has_ingress_route(
        id, first.get(), PacketIngress::unicast_session));
    channel.unregister_connection(id, first.get());
    REQUIRE(!channel.has_ingress_route(
        id, first.get(), PacketIngress::unicast_session));
    REQUIRE(channel.register_ingress_route(
        id, next, PacketIngress::unicast_session));
    channel.unregister_connection(id, first.get());
    REQUIRE(channel.has_ingress_route(
        id, next.get(), PacketIngress::unicast_session));
    channel.unregister_connection(id, next.get());
}

namespace {
void dispatch_repair_nak(BackpressureFixture& f)
{
    std::array<std::byte, 8> loss_bytes {};
    const std::array losses {
        SequenceRange {SequenceNumber {700}, SequenceNumber {700}}};
    const auto encoded = encode_loss_ranges(losses, loss_bytes);
    REQUIRE(encoded);
    f.runtime->process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::negative_acknowledgement},
            .payload = std::span {loss_bytes}.first(encoded.bytes_written)},
        f.peer);
}
void dispatch_repair_egress(BackpressureFixture& f,
    const std::shared_ptr<DispatchTransmitState>& state, unsigned threshold)
{
    f.runtime->set_group_data_egress(
        {.mode = ConnectionRuntime::GroupDataEgress::Mode::redirect,
            .destination = IpEndpoint {Ipv4Endpoint {
                .address = {239, 255, 1, 1}, .port = 25999}},
            .destination_socket_id = 0x40000001,
            .transmit = state,
            .repeat_threshold = threshold,
            .member_id = 1});
}
}
TEST(multicast_dispatch_repair_multicast_repair_does_not_need_unicast_credit)
{
    for (bool limited : {false, true}) {
        BackpressureFixture f;
        f.output.blocked = false;
        auto state = std::make_shared<DispatchTransmitState>();
        dispatch_repair_egress(f, state, 1);
        f.enqueue();
        (void)f.runtime->poll();
        REQUIRE_EQ(state->multicast_packets(), 1U);
        if (limited)
            state->configure_unicast_repeat_limit(
                1, DispatchTransmitState::unicast_repeat_clock());
        dispatch_repair_nak(f);
        f.now += 1000;
        (void)f.runtime->poll();
        REQUIRE_EQ(state->multicast_repeats(), 1U);
    }
}
TEST(multicast_dispatch_repair_pending_repair_rechecks_changed_group_limit)
{
    BackpressureFixture f;
    f.output.blocked = false;
    auto state = std::make_shared<DispatchTransmitState>();
    dispatch_repair_egress(f, state, 0);
    f.enqueue();
    (void)f.runtime->poll();
    state->configure_unicast_repeat_limit(
        1000, DispatchTransmitState::unicast_repeat_clock() - 1000000);
    dispatch_repair_nak(f);
    f.output.blocked = true;
    f.now += 1000;
    (void)f.runtime->poll();
    REQUIRE_EQ(state->unicast_repeat_bytes(), 0U);
    REQUIRE_EQ(
        f.runtime->statistics(false, true).total.sent_retransmitted.packets,
        0U);
    state->configure_unicast_repeat_limit(
        1, DispatchTransmitState::unicast_repeat_clock());
    REQUIRE(!state->unicast_repeat_ready(
        17, DispatchTransmitState::unicast_repeat_clock()));
    f.output.blocked = false;
    f.now += 1000;
    (void)f.runtime->poll();
    REQUIRE_EQ(
        f.runtime->statistics(false, true).total.sent_retransmitted.packets,
        0U);
    // Originals must still run while the repair lacks credit.
    f.enqueue();
    f.now += 10'000;
    (void)f.runtime->poll();
    REQUIRE_EQ(state->multicast_packets(), 2U);
    REQUIRE_EQ(
        f.runtime->statistics(false, true).total.sent_retransmitted.packets,
        0U);
    REQUIRE(!f.runtime->broken());
    state->configure_unicast_repeat_limit(
        -1, DispatchTransmitState::unicast_repeat_clock());
    f.now += 1000;
    (void)f.runtime->poll();
    REQUIRE_EQ(
        f.runtime->statistics(false, true).total.sent_retransmitted.packets,
        1U);
}

TEST(multicast_dispatch_repair_backpressure_recovery_obeys_shared_burst)
{
    auto state = std::make_shared<DispatchTransmitState>();
    // 100 B/s fills the 1500-byte burst in 15 s and needs 5 s for the second
    // 1000-byte repair. The steady clock counts from boot on CI hosts, so the
    // backdated start must stay well below the host's uptime; a larger value
    // wraps and leaves the bucket empty.
    const auto clock = DispatchTransmitState::unicast_repeat_clock();
    REQUIRE(clock > 20'000'000U);
    state->configure_unicast_repeat_limit(25, clock - 20'000'000U);
    std::array<BackpressureFixture, 3> members;
    const std::array<std::byte, 984> payload {};
    for (auto& member : members) {
        dispatch_repair_egress(member, state, 0);
        member.output.blocked = false;
        REQUIRE_EQ(
            member.runtime->queue_message(payload, 0, true, false, -1, -1)
                .status,
            MessageIoStatus::success);
        (void)member.runtime->poll();
        dispatch_repair_nak(member);
        member.output.blocked = true;
        member.now += 20'000;
        (void)member.runtime->poll();
        REQUIRE_EQ(member.runtime->statistics(false, true)
                       .total.sent_retransmitted.packets,
            0U);
    }
    REQUIRE_EQ(state->unicast_repeat_bytes(), 0U);
    std::uint64_t sent = 0;
    for (auto& member : members) {
        member.output.blocked = false;
        member.now += 20'000;
        (void)member.runtime->poll();
        sent += member.runtime->statistics(false, true)
                    .total.sent_retransmitted.packets;
    }
    // Three members waited through backpressure, but they share one 1500B
    // burst. Previously all three could prepay and burst on recovery.
    REQUIRE_EQ(sent, 1U);
    REQUIRE_EQ(state->unicast_repeat_bytes(), 1'000U);
}

TEST(multicast_dispatch_repair_several_repairs_without_credit_do_not_spin)
{
    BackpressureFixture f;
    f.output.blocked = false;
    auto state = std::make_shared<DispatchTransmitState>();
    dispatch_repair_egress(f, state, 0);
    f.enqueue();
    f.enqueue();
    (void)f.runtime->poll();
    f.now += 10'000;
    (void)f.runtime->poll();
    REQUIRE_EQ(state->multicast_packets(), 2U);
    // One byte per second: neither repair gets credit during this test.
    state->configure_unicast_repeat_limit(
        1, DispatchTransmitState::unicast_repeat_clock());
    std::array<std::byte, 8> loss_bytes {};
    const std::array losses {
        SequenceRange {SequenceNumber {700}, SequenceNumber {701}}};
    const auto encoded = encode_loss_ranges(losses, loss_bytes);
    REQUIRE(encoded);
    f.runtime->process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::negative_acknowledgement},
            .payload = std::span {loss_bytes}.first(encoded.bytes_written)},
        f.peer);
    for (int round = 0; round < 3; ++round) {
        f.now += 1'000;
        const auto result = f.runtime->poll();
        // The member sleeps until credit exists instead of offering each
        // waiting repair to the budget again.
        REQUIRE(!result.immediate_work);
        REQUIRE(result.next_work_delay.has_value());
        REQUIRE(result.next_work_delay->count() > 0);
    }
    REQUIRE_EQ(
        f.runtime->statistics(false, true).total.sent_retransmitted.packets,
        0U);
    // Each queued repair was examined once, not once per poll or batch slot.
    REQUIRE_EQ(state->unicast_repeat_waits(), 2U);
    // With credit, both repairs leave.
    state->configure_unicast_repeat_limit(
        -1, DispatchTransmitState::unicast_repeat_clock());
    for (int round = 0; round < 2; ++round) {
        f.now += 10'000;
        (void)f.runtime->poll();
    }
    REQUIRE_EQ(
        f.runtime->statistics(false, true).total.sent_retransmitted.packets,
        2U);
    REQUIRE(!f.runtime->broken());
}

TEST(multicast_dispatch_repair_wait_allows_multicast_and_suppressed_repairs)
{
    for (bool arrive_while_waiting : {false, true}) {
        for (bool already_repaired : {false, true}) {
            BackpressureFixture f;
            f.output.blocked = false;
            auto state = std::make_shared<DispatchTransmitState>();
            dispatch_repair_egress(f, state, 2);
            f.enqueue();
            f.enqueue();
            (void)f.runtime->poll();
            f.now += 10'000;
            (void)f.runtime->poll();
            REQUIRE_EQ(state->multicast_packets(), 2U);
            state->configure_unicast_repeat_limit(
                1, DispatchTransmitState::unicast_repeat_clock());
            if (arrive_while_waiting) {
                dispatch_repair_nak(f);
                f.now += 1'000;
                const auto result = f.runtime->poll();
                REQUIRE(!result.immediate_work);
                REQUIRE_EQ(state->unicast_repeat_waits(), 1U);
            }
            const auto decision = state->note_repeat(SequenceNumber {701}, 2,
                f.now, already_repaired ? 1 : 2, 100'000);
            if (already_repaired)
                state->complete_repeat(
                    SequenceNumber {701}, decision.attempt, true);
            std::array<std::byte, 8> loss_bytes {};
            const std::array losses {SequenceRange {
                SequenceNumber {arrive_while_waiting ? 701U : 700U},
                SequenceNumber {701}}};
            const auto encoded = encode_loss_ranges(losses, loss_bytes);
            REQUIRE(encoded);
            f.runtime->process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::negative_acknowledgement},
                    .payload =
                        std::span {loss_bytes}.first(encoded.bytes_written)},
                f.peer);
            for (int round = 0; round < 3; ++round) {
                f.now += 1'000;
                (void)f.runtime->poll();
            }
            REQUIRE_EQ(state->multicast_repeats(), already_repaired ? 0U : 1U);
            REQUIRE_EQ(state->skipped_repeats(), already_repaired ? 1U : 0U);
            REQUIRE_EQ(state->unicast_repeat_bytes(), 0U);
            REQUIRE(!f.runtime->poll().immediate_work);
            REQUIRE(!f.runtime->broken());
        }
    }
}

TEST(multicast_dispatch_repair_scan_spans_batches_then_sleeps)
{
    BackpressureFixture f {false, 5'000, false, 128, false, 128};
    f.output.blocked = false;
    auto state = std::make_shared<DispatchTransmitState>();
    dispatch_repair_egress(f, state, 0);
    constexpr unsigned count = 65;
    for (unsigned index = 0; index < count; ++index) {
        f.enqueue();
        f.now += 1'000;
        (void)f.runtime->poll();
    }
    REQUIRE_EQ(state->multicast_packets(), count);
    state->configure_unicast_repeat_limit(
        1, DispatchTransmitState::unicast_repeat_clock());
    std::array<std::byte, 8> loss_bytes {};
    const std::array losses {
        SequenceRange {SequenceNumber {700}, SequenceNumber {764}}};
    const auto encoded = encode_loss_ranges(losses, loss_bytes);
    REQUIRE(encoded);
    f.runtime->process_packet(
        {.kind = PacketKind::control,
            .control = {.type = ControlType::negative_acknowledgement},
            .payload = std::span {loss_bytes}.first(encoded.bytes_written)},
        f.peer);
    f.now += 1'000;
    REQUIRE(f.runtime->poll().immediate_work);
    REQUIRE_EQ(state->unicast_repeat_waits(), 64U);
    for (int round = 0; round < 3; ++round) {
        f.now += 1'000;
        const auto result = f.runtime->poll();
        REQUIRE(!result.immediate_work);
        REQUIRE(result.next_work_delay.has_value());
        REQUIRE(result.next_work_delay->count() > 0);
    }
    REQUIRE_EQ(state->unicast_repeat_waits(), count);
    REQUIRE_EQ(state->unicast_repeat_bytes(), 0U);
}

TEST(npd_malformed_data_does_not_refresh_fec_liveness)
{
    for (const char* filter :
        {"", "fec,cols:2,rows:1", "fec,cols:2,rows:-2", "fec,cols:2,rows:2"}) {
        for (const bool valid_retry : {false, true}) {
            const auto channel = std::make_shared<DatagramChannel>();
            CapturedDatagrams output;
            channel->set_send_hook_for_testing(capture_datagram, &output);
            const Ipv4Endpoint peer {
                .address = {198, 51, 100, 42}, .port = 12002};
            SocketOptions options;
            REQUIRE_EQ(options.reserve_npd_prefix(true), Error::none);
            if (*filter)
                REQUIRE_EQ(options.set_packet_filter(filter), Error::none);
            std::uint64_t now = 0;
            ConnectionRuntime runtime {{
                .channel = channel,
                .peer = peer,
                .peer_socket_id = 902,
                .initial_sequence = SequenceNumber {3200},
                .npd_enabled = true,
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .peer_idle_timeout_milliseconds = 5,
                .now_function = injected_now,
                .now_context = &now,
            }};
            // A reserved NPD prefix bit is invalid even on a valid FEC source.
            const std::array<std::byte, 1> malformed {std::byte {0x80}};
            PacketView packet;
            packet.kind = PacketKind::data;
            packet.data.sequence = SequenceNumber {3200};
            packet.data.message_number = 1;
            packet.data.boundary = MessageBoundary::solo;
            packet.payload = malformed;
            now = 4000;
            runtime.process_packet(packet, peer);
            REQUIRE_EQ(runtime.npd_statistics().malformed_payloads, 1U);
            REQUIRE_EQ(
                runtime.response_health().last_response_microseconds, 0U);
            std::array<std::byte, 1500> received {};
            REQUIRE_EQ(runtime.receive_message(received, false, -1).status,
                MessageIoStatus::would_block);
            if (valid_retry) {
                // A corrected retransmission must still refresh liveness.
                const std::array<std::byte, 2> valid {
                    std::byte {0}, std::byte {42}};
                packet.payload = valid;
                packet.data.retransmitted = true;
                now = 4500;
                runtime.process_packet(packet, peer);
                REQUIRE_EQ(runtime.response_health().last_response_microseconds,
                    4500U);
            }
            now = 5'110'001;
            (void)runtime.poll();
            REQUIRE_EQ(runtime.broken(), !valid_retry);
            if (valid_retry) {
                now = 5'114'501;
                (void)runtime.poll();
                REQUIRE(runtime.broken());
            }
        }
    }
}

TEST(compat_runtime_rejects_empty_plaintext_ctr_and_gcm_data_without_eof)
{
    const Ipv4Endpoint peer {{192, 0, 2, 91}, 15'091};
    for (const int variant : {0, 1, 2}) {
        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::transmission_type, 1), Error::none);
        std::shared_ptr<CryptoSession> sender_crypto;
        std::shared_ptr<CryptoSession> receiver_crypto;
        if (variant != 0) {
            const CryptoMode mode =
                variant == 2 ? CryptoMode::aes_gcm : CryptoMode::aes_ctr;
            const CryptoConfiguration crypto_cfg {
                .passphrase = "empty-data-eof-guard-passphrase",
                .mode = mode,
                .enable_aes_gcm = mode == CryptoMode::aes_gcm,
                .key_length = 16,
            };
            sender_crypto = std::make_shared<CryptoSession>(crypto_cfg);
            receiver_crypto = std::make_shared<CryptoSession>(crypto_cfg);
            REQUIRE_EQ(sender_crypto->start_initiator(), Error::none);
            REQUIRE_EQ(receiver_crypto->accept_key_material(
                           sender_crypto->pending_key_material(), true),
                Error::none);
            REQUIRE_EQ(sender_crypto->acknowledge_key_material(
                           receiver_crypto->key_material_response(), true),
                Error::none);
            confirm_directional_test_keys(*sender_crypto, *receiver_crypto);
        }

        std::uint64_t now = 1'000;
        ConnectionRuntime receiver {{
            .peer = peer,
            .peer_socket_id = 910,
            .initial_sequence = SequenceNumber {400},
            .options = options,
            .crypto = receiver_crypto,
            .now_function = injected_now,
            .now_context = &now,
        }};

        PacketView zero_packet;
        zero_packet.kind = PacketKind::data;
        zero_packet.data.sequence = SequenceNumber {400};
        zero_packet.data.message_number = 1;
        zero_packet.data.boundary = MessageBoundary::solo;
        zero_packet.data.in_order = true;
        zero_packet.data.destination_socket_id = 910;
        std::array<std::byte, srt_gcm_authentication_tag_size> tag_only {};
        if (variant == 1) {
            zero_packet.data.encryption_key =
                sender_crypto->active_sender_key();
        } else if (variant == 2) {
            REQUIRE_EQ(
                sender_crypto->prepare_data_sequence(zero_packet.data.sequence),
                Error::none);
            zero_packet.data.encryption_key =
                sender_crypto->active_sender_key();
            EncryptionKey key = EncryptionKey::none;
            REQUIRE_EQ(
                sender_crypto->seal(zero_packet.data, {}, {}, tag_only, key),
                Error::none);
            zero_packet.data.encryption_key = key;
            zero_packet.payload = tag_only;
        }
        receiver.process_packet(zero_packet, peer);

        std::array<std::byte, 16> output {};
        const auto after_zero = receiver.receive_stream(output, false, -1);
        REQUIRE_EQ(after_zero.status, MessageIoStatus::would_block);

        // A subsequent valid 2-byte stream packet at sequence 400 succeeds.
        const std::array<std::byte, 2> valid_plain {
            std::byte {'o'}, std::byte {'k'}};
        std::array<std::byte, 2 + srt_gcm_authentication_tag_size> wire {};
        PacketView valid_packet = zero_packet;
        if (variant == 0) {
            valid_packet.payload = valid_plain;
        } else if (variant == 1) {
            EncryptionKey key = EncryptionKey::none;
            REQUIRE_EQ(sender_crypto->encrypt(valid_packet.data.sequence,
                           valid_plain, std::span {wire}.first(2), key),
                Error::none);
            valid_packet.data.encryption_key = key;
            valid_packet.payload = std::span {wire}.first(2);
        } else {
            REQUIRE_EQ(sender_crypto->prepare_data_sequence(
                           valid_packet.data.sequence),
                Error::none);
            valid_packet.data.encryption_key =
                sender_crypto->active_sender_key();
            EncryptionKey key = EncryptionKey::none;
            REQUIRE_EQ(sender_crypto->seal(valid_packet.data, valid_plain,
                           std::span {wire}.first(2),
                           std::span {wire}.subspan(2), key),
                Error::none);
            valid_packet.data.encryption_key = key;
            valid_packet.payload = wire;
        }
        now = 1'500;
        receiver.process_packet(valid_packet, peer);
        const auto delivered = receiver.receive_stream(output, false, -1);
        REQUIRE_EQ(delivered.status, MessageIoStatus::success);
        REQUIRE_EQ(delivered.bytes, 2U);
        REQUIRE_EQ(output[0], std::byte {'o'});
        REQUIRE_EQ(output[1], std::byte {'k'});
    }
}

TEST(compat_runtime_recovers_when_the_full_ack_after_a_lite_ack_is_lost)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_out;
    CapturedDatagrams receiver_out;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_out);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_out);

    const Ipv4Endpoint sender_ep {{192, 0, 2, 92}, 15'092};
    const Ipv4Endpoint receiver_ep {{192, 0, 2, 93}, 15'093};
    SocketOptions receiver_opts;
    REQUIRE_EQ(receiver_opts.set(SocketOption::receive_buffer_packets, 128),
        Error::none);
    SocketOptions sender_opts;
    REQUIRE_EQ(
        sender_opts.set(SocketOption::send_buffer_packets, 256), Error::none);
    REQUIRE_EQ(sender_opts.set(SocketOption::maximum_bandwidth_bytes_per_second,
                   1'000'000'000),
        Error::none);

    std::uint64_t now = 1'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_ep,
        .peer_socket_id = 920,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 128,
        .options = sender_opts,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_ep,
        .peer_socket_id = 921,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 128,
        .options = receiver_opts,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    const auto to_receiver = [&](const std::vector<std::byte>& datagram) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        receiver.process_packet(decoded.packet, sender_ep);
    };
    const auto to_sender = [&](const std::vector<std::byte>& datagram) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        sender.process_packet(decoded.packet, receiver_ep);
    };
    // Deliver one receiver poll's controls and the sender's answers.
    const auto exchange_controls = [&] {
        now += 500;
        (void)receiver.poll();
        for (const auto& datagram : take_datagrams(receiver_out))
            to_sender(datagram);
        now += 500;
        for (const auto& datagram : take_datagrams(sender_out))
            to_receiver(datagram);
    };
    const auto flow_window = [&] {
        return sender.statistics(false, true).instantaneous.flow_window_packets;
    };

    // 128 packets leave under the handshake window.
    const std::array<std::byte, 4> payload {
        std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
    for (unsigned index = 0; index < 128; ++index) {
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    std::vector<std::vector<std::byte>> flight;
    for (unsigned step = 0; step < 4'000 && flight.size() < 128U; ++step) {
        now += 50;
        (void)sender.poll();
        for (auto& datagram : take_datagrams(sender_out))
            flight.push_back(std::move(datagram));
    }
    REQUIRE_EQ(flight.size(), 128U);

    // The first two arrive and a Full ACK confirms a window of 126.
    to_receiver(flight[0]);
    to_receiver(flight[1]);
    now += 15'000;
    exchange_controls();
    REQUIRE_EQ(flow_window(), 126U);

    // The other 126 arrive within the same ACK period: a lite ACK covers
    // them, and the sender's window reaches zero with nothing in flight.
    for (std::size_t index = 2; index < flight.size(); ++index)
        to_receiver(flight[index]);
    exchange_controls();
    REQUIRE_EQ(flow_window(), 0U);

    // The application reads, so this side never advertises a closed window.
    // The Full ACK that reports the space is lost.
    std::array<std::byte, 8> output {};
    for (unsigned index = 0; index < 10; ++index) {
        REQUIRE_EQ(receiver.receive_message(output, false, -1).status,
            MessageIoStatus::success);
    }
    now += 10'000;
    (void)receiver.poll();
    const auto lost = take_datagrams(receiver_out);
    REQUIRE_EQ(lost.size(), 1U);
    const auto lost_ack = decode_packet(lost.front());
    REQUIRE(lost_ack);
    REQUIRE_EQ(lost_ack.packet.control.type, ControlType::acknowledgement);
    REQUIRE_EQ(flow_window(), 0U);

    // More DATA waits at the sender. From here every datagram is delivered.
    REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
        MessageIoStatus::success);
    bool saw_new_data = false;
    for (unsigned step = 0; step < 100 && !saw_new_data; ++step) {
        now += 5'000;
        (void)receiver.poll();
        for (const auto& datagram : take_datagrams(receiver_out))
            to_sender(datagram);
        (void)sender.poll();
        for (const auto& datagram : take_datagrams(sender_out)) {
            const auto decoded = decode_packet(datagram);
            REQUIRE(decoded);
            saw_new_data |= decoded.packet.kind == PacketKind::data
                && decoded.packet.data.sequence == SequenceNumber {628};
            receiver.process_packet(decoded.packet, sender_ep);
        }
    }
    REQUIRE(saw_new_data);
    REQUIRE(!sender.broken());
    REQUIRE(!receiver.broken());
}

TEST(compat_runtime_recovers_from_lost_zero_window_reopen_full_ack)
{
    const auto sender_channel = std::make_shared<DatagramChannel>();
    const auto receiver_channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_out;
    CapturedDatagrams receiver_out;
    sender_channel->set_send_hook_for_testing(capture_datagram, &sender_out);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_out);

    const Ipv4Endpoint sender_ep {{192, 0, 2, 92}, 15'092};
    const Ipv4Endpoint receiver_ep {{192, 0, 2, 93}, 15'093};
    SocketOptions receiver_opts;
    REQUIRE_EQ(receiver_opts.set(SocketOption::receive_buffer_packets, 2),
        Error::none);
    SocketOptions sender_opts;
    REQUIRE_EQ(
        sender_opts.set(SocketOption::send_buffer_packets, 8), Error::none);

    std::uint64_t now = 1'000;
    ConnectionRuntime sender {{
        .channel = sender_channel,
        .peer = receiver_ep,
        .peer_socket_id = 920,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 2,
        .options = sender_opts,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_ep,
        .peer_socket_id = 921,
        .initial_sequence = SequenceNumber {500},
        .flow_window_packets = 2,
        .options = receiver_opts,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 4> payload {
        std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
    for (unsigned i = 0; i < 3; ++i) {
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    for (unsigned step = 0; step < 4; ++step) {
        now += 2'000;
        (void)sender.poll();
    }
    const auto initial_flight = take_datagrams(sender_out);
    REQUIRE_EQ(initial_flight.size(), 2U);
    for (const auto& datagram : initial_flight) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        receiver.process_packet(decoded.packet, sender_ep);
    }

    // Emit the 10 ms Full ACK advertising available == 0 and deliver to sender.
    now += 15'000;
    (void)receiver.poll();
    for (const auto& datagram : take_datagrams(receiver_out)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        sender.process_packet(decoded.packet, receiver_ep);
    }
    for (const auto& datagram : take_datagrams(sender_out)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        receiver.process_packet(decoded.packet, sender_ep);
    }
    REQUIRE_EQ(
        sender.statistics(false, true).instantaneous.flow_window_packets, 0U);

    // Drain both messages on the receiver, then DROP the expedited reopen ACK!
    std::array<std::byte, 8> output {};
    now += 1'000;
    REQUIRE_EQ(receiver.receive_message(output, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(receiver.receive_message(output, false, -1).status,
        MessageIoStatus::success);
    const auto after_drop_poll = receiver.poll();
    REQUIRE_EQ(take_datagrams(receiver_out).size(), 1U); // Lost on the wire!
    REQUIRE(after_drop_poll.next_work_delay.has_value());
    REQUIRE_EQ(
        *after_drop_poll.next_work_delay, std::chrono::microseconds {10'000});

    // 10 ms later, receiver automatically re-emits the window-opening Full ACK!
    now += 10'000;
    (void)receiver.poll();
    const auto retried_acks = take_datagrams(receiver_out);
    REQUIRE_EQ(retried_acks.size(), 1U);
    const auto retried_decoded = decode_packet(retried_acks.front());
    REQUIRE(retried_decoded);
    sender.process_packet(retried_decoded.packet, receiver_ep);

    // Sender unlocks and sends ACKACK + the 3rd queued DATA packet!
    (void)sender.poll();
    bool saw_third_data = false;
    for (const auto& datagram : take_datagrams(sender_out)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        saw_third_data |= decoded.packet.kind == PacketKind::data
            && decoded.packet.data.sequence == SequenceNumber {502};
        receiver.process_packet(decoded.packet, sender_ep);
    }
    REQUIRE(saw_third_data);

    // Second round: fill the 2-packet receive window again (502 already held,
    // queue 503 and 504), capture the zero-window Full ACK and the immediate
    // reopen Full ACK at the same cumulative sequence (504), and deliver them
    // to the sender in REVERSE order before the sender's next poll().
    for (unsigned i = 0; i < 2; ++i) {
        REQUIRE_EQ(sender.queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
    }
    for (unsigned step = 0; step < 4; ++step) {
        now += 2'000;
        (void)sender.poll();
    }
    for (const auto& datagram : take_datagrams(sender_out)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        receiver.process_packet(decoded.packet, sender_ep);
    }
    now += 15'000;
    (void)receiver.poll();
    const auto zero_ack_datagrams = take_datagrams(receiver_out);
    REQUIRE_EQ(zero_ack_datagrams.size(), 1U);

    now += 500;
    REQUIRE_EQ(receiver.receive_message(output, false, -1).status,
        MessageIoStatus::success);
    REQUIRE_EQ(receiver.receive_message(output, false, -1).status,
        MessageIoStatus::success);
    (void)receiver.poll();
    const auto reopen_ack_datagrams = take_datagrams(receiver_out);
    REQUIRE_EQ(reopen_ack_datagrams.size(), 1U);

    // Deliver reopen Full ACK FIRST, then older zero-window Full ACK SECOND,
    // before calling sender.poll().
    const auto reopen_pkt = decode_packet(reopen_ack_datagrams.front());
    const auto zero_pkt = decode_packet(zero_ack_datagrams.front());
    REQUIRE(reopen_pkt);
    REQUIRE(zero_pkt);
    sender.process_packet(reopen_pkt.packet, receiver_ep);
    sender.process_packet(zero_pkt.packet, receiver_ep);
    REQUIRE_EQ(
        sender.statistics(false, true).instantaneous.flow_window_packets, 2U);

    // Deliver ACKACKs back to receiver (stopping reopen retries) and verify
    // sender immediately transmits queued DATA(504) on poll().
    now += 2'000;
    (void)sender.poll();
    bool saw_reordered_resume_data = false;
    for (const auto& datagram : take_datagrams(sender_out)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        saw_reordered_resume_data |= decoded.packet.kind == PacketKind::data
            && decoded.packet.data.sequence == SequenceNumber {504};
        receiver.process_packet(decoded.packet, sender_ep);
    }
    REQUIRE(saw_reordered_resume_data);
}

TEST(compat_runtime_file_congestion_window_limit_blocks_without_busy_spin)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {{192, 0, 2, 94}, 15'094};
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type, 1), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_payload_size, 16), Error::none);
    REQUIRE_EQ(options.set(SocketOption::send_buffer_packets, 64), Error::none);

    std::uint64_t now = 1'000;
    ConnectionRuntime sender {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 940,
        .initial_sequence = SequenceNumber {800},
        .flow_window_packets = 25'600,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    std::array<std::byte, 32 * 16> stream_bytes {};
    stream_bytes.fill(std::byte {'z'});
    REQUIRE_EQ(sender.queue_stream(stream_bytes, false, -1).status,
        MessageIoStatus::success);

    RuntimePollResult poll_result {};
    for (unsigned step = 0; step < 32; ++step) {
        now += 2'000;
        poll_result = sender.poll();
        if (!poll_result.immediate_work && !poll_result.next_work_delay) {
            break;
        }
    }
    const auto sent = take_datagrams(output);
    REQUIRE_EQ(sent.size(), 16U);
    // With 16 packets in flight == initial FileCC cwnd (16) < flow_window
    // (25600), poll() must block on incoming ACK/RTO instead of spinning with
    // immediate_work == true.
    now += 10'000;
    const auto blocked_poll = sender.poll();
    REQUIRE(!blocked_poll.immediate_work);
    REQUIRE(take_datagrams(output).empty());
}

TEST(
    compat_runtime_file_stream_drop_request_breaks_only_on_missing_in_window_bytes)
{
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {{192, 0, 2, 95}, 15'095};
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type, 1), Error::none);
    REQUIRE_EQ(options.set(SocketOption::message_api, 0), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::receive_buffer_packets, 8), Error::none);

    std::uint64_t now = 1'000;
    ConnectionRuntime receiver {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 950,
        .initial_sequence = SequenceNumber {300},
        .flow_window_packets = 8,
        .options = options,
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 4> chunk_a {
        std::byte {'a'}, std::byte {'b'}, std::byte {'c'}, std::byte {'d'}};
    const std::array<std::byte, 4> chunk_c {
        std::byte {'w'}, std::byte {'x'}, std::byte {'y'}, std::byte {'z'}};

    PacketView pkt300;
    pkt300.kind = PacketKind::data;
    pkt300.data.sequence = SequenceNumber {300};
    pkt300.data.message_number = 1;
    pkt300.data.boundary = MessageBoundary::solo;
    pkt300.data.in_order = true;
    pkt300.payload = chunk_a;
    receiver.process_packet(pkt300, peer);

    std::array<std::byte, 4> read_out {};
    const auto first_read = receiver.receive_stream(read_out, false, -1);
    REQUIRE_EQ(first_read.status, MessageIoStatus::success);
    REQUIRE_EQ(first_read.bytes, 4U);

    // Deliver 302 so 301 is a missing in-window gap and 302 is already held.
    PacketView pkt302 = pkt300;
    pkt302.data.sequence = SequenceNumber {302};
    pkt302.data.message_number = 3;
    pkt302.payload = chunk_c;
    now += 1'000;
    receiver.process_packet(pkt302, peer);
    (void)take_datagrams(output);

    auto send_drop_request = [&](SequenceRange range) {
        std::array<std::byte, 8> drop_payload {};
        REQUIRE(encode_drop_request_payload({1U, range}, drop_payload));
        PacketView drop;
        drop.kind = PacketKind::control;
        drop.control.type = ControlType::drop_request;
        drop.payload = drop_payload;
        receiver.process_packet(drop, peer);
    };

    // Malformed, stale (< 301), far-ahead (>= 301 + 8), and already-received
    // (302) DROPREQ controls must not break a File stream connection.
    std::array<std::byte, 7> short_payload {};
    receiver.process_packet({.kind = PacketKind::control,
                                .control = {.type = ControlType::drop_request},
                                .payload = short_payload},
        peer);
    REQUIRE(!receiver.broken());

    send_drop_request({SequenceNumber {300}, SequenceNumber {300}});
    REQUIRE(!receiver.broken());

    send_drop_request({SequenceNumber {309}, SequenceNumber {310}});
    REQUIRE(!receiver.broken());

    send_drop_request({SequenceNumber {302}, SequenceNumber {302}});
    REQUIRE(!receiver.broken());

    // In-window DROPREQ covering missing sequence 301 breaks the File stream
    // immediately instead of stalling forever in NAK retries.
    now += 1'000;
    send_drop_request({SequenceNumber {301}, SequenceNumber {301}});
    REQUIRE(receiver.broken());
    // The peer learns of the break from one SHUTDOWN.
    const auto notices = take_datagrams(output);
    REQUIRE(!notices.empty());
    const auto notice = decode_packet(notices.back());
    REQUIRE(notice);
    REQUIRE_EQ(notice.packet.kind, PacketKind::control);
    REQUIRE_EQ(notice.packet.control.type, ControlType::shutdown);
    REQUIRE_EQ(receiver.receive_stream(read_out, false, -1).status,
        MessageIoStatus::broken);
    now += 50'000;
    (void)receiver.poll();
    REQUIRE(take_datagrams(output).empty());
}

TEST(compat_runtime_splits_naks_to_fit_the_negotiated_segment_size)
{
    // 60 two-packet gaps need 480 bytes of loss list. With an MSS of 300
    // (272 bytes of UDP payload over IPv4) they must go out in several NAKs.
    constexpr std::size_t segment_size = 300;
    const auto channel = std::make_shared<DatagramChannel>();
    CapturedDatagrams output;
    channel->set_send_hook_for_testing(capture_datagram, &output);
    const Ipv4Endpoint peer {
        .address = {192, 0, 2, 27},
        .port = 12'027,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::maximum_segment_size,
                   static_cast<std::int64_t>(segment_size)),
        Error::none);
    std::uint64_t now = 1'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 261,
        .initial_sequence = SequenceNumber {10},
        .flow_window_packets = 256,
        .options = options,
        .negotiated_options =
            {
                .periodic_nak = true,
                .retransmit_flag = true,
            },
        .origin = ConnectionRuntime::Clock::now(),
        .now_function = injected_now,
        .now_context = &now,
    }};

    const std::array<std::byte, 1> payload {std::byte {'m'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;
    for (std::uint32_t gap = 0; gap < 60U; ++gap) {
        packet.data.sequence = SequenceNumber {12U + gap * 3U};
        packet.data.message_number = gap + 1U;
        runtime.process_packet(packet, peer);
        now += 10;
    }
    (void)take_datagrams(output);

    now = 400'000;
    (void)runtime.poll();
    std::size_t nak_datagrams = 0;
    std::size_t reported_packets = 0;
    for (const auto& datagram : take_datagrams(output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control
            || decoded.packet.control.type
                != ControlType::negative_acknowledgement) {
            continue;
        }
        ++nak_datagrams;
        REQUIRE(datagram.size() <= segment_size - 28U);
        auto loss_payload = decoded.packet.payload;
        while (!loss_payload.empty()) {
            const auto loss = decode_loss_range(loss_payload);
            REQUIRE(loss);
            reported_packets +=
                static_cast<std::size_t>(
                    loss.range.last.distance_from(loss.range.first))
                + 1U;
            loss_payload = loss_payload.subspan(loss.bytes_consumed);
        }
    }
    REQUIRE(nak_datagrams >= 2U);
    REQUIRE_EQ(reported_packets, 120U);
}

TEST(compat_caller_rejects_conclusion_response_with_zero_socket_id)
{
    REQUIRE_EQ(srt_startup(), 0);
    UdpSocket responder {IpAddressFamily::ipv4};
    REQUIRE_EQ(responder.bind(IpEndpoint::loopback()), Error::none);
    const auto responder_endpoint = responder.local_endpoint();
    REQUIRE(responder_endpoint);

    std::atomic_bool stop = false;
    std::atomic_int answered = 0;
    std::thread server {[&] {
        constexpr std::uint32_t cookie = 0x2468'ace0U;
        std::array<std::byte, 1500> rx {};
        std::array<std::byte, 1500> tx {};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {5};
        while (!stop.load(std::memory_order_acquire)
            && std::chrono::steady_clock::now() < deadline) {
            if (!responder.wait_readable(20).ready) {
                continue;
            }
            const auto received = responder.receive_from(rx);
            if (!received) {
                continue;
            }
            const auto decoded = decode_handshake_datagram(
                std::span {rx}.first(received.bytes_transferred));
            if (!decoded) {
                continue;
            }
            HandshakeAction reply {};
            reply.kind = HandshakeActionKind::send;
            reply.packet = decoded.message.packet;
            reply.packet.version = handshake_version_5;
            reply.packet.syn_cookie = cookie;
            if (decoded.message.packet.request == HandshakeRequest::induction) {
                reply.packet.extension_field = handshake_srt_magic;
                reply.packet.socket_id = 0x1111'2222U;
            } else if (decoded.message.packet.request
                == HandshakeRequest::conclusion) {
                reply.packet.extension_field = 1U;
                reply.packet.socket_id = 0U;
                reply.has_handshake_extension = true;
                reply.extension_type =
                    HandshakeExtensionType::handshake_response;
                reply.extension_parameters =
                    decoded.message.extension_parameters;
                answered.fetch_add(1, std::memory_order_relaxed);
            } else {
                continue;
            }
            const auto encoded = encode_handshake_datagram(reply,
                PacketTimestamp {1'000U}, decoded.message.packet.socket_id, tx);
            if (encoded) {
                (void)responder.send_to(
                    std::span {tx}.first(encoded.bytes_written), received.peer);
            }
        }
    }};
    struct ServerJoinGuard {
        std::atomic_bool& stop;
        std::thread& thread;
        ~ServerJoinGuard()
        {
            stop.store(true, std::memory_order_release);
            if (thread.joinable()) {
                thread.join();
            }
        }
    } server_guard {stop, server};

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    const int timeout_ms = 2'000;
    REQUIRE_EQ(srt_setsockflag(
                   caller, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
        0);
    sockaddr_in peer_addr {};
    peer_addr.sin_family = AF_INET;
    peer_addr.sin_port = htons(responder_endpoint.endpoint.port);
    peer_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&peer_addr), sizeof(peer_addr));
    const int connect_error = srt_getlasterror(nullptr);
    const int reject_reason = srt_getrejectreason(caller);
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(connect_result, SRT_ERROR);
    REQUIRE_EQ(connect_error, SRT_ECONNREJ);
    REQUIRE_EQ(reject_reason, SRT_REJ_ROGUE);
    REQUIRE(answered.load(std::memory_order_relaxed) >= 1);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_closed_listener_accepted_socket_replays_dropped_conclusion)
{
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    sockaddr_in listen_addr {};
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    listen_addr.sin_port = 0;
    REQUIRE_EQ(
        srt_bind(listener, reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr)),
        0);
    int listen_len = static_cast<int>(sizeof(listen_addr));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listen_addr), &listen_len),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);

    const IpEndpoint listener_endpoint =
        Ipv4Endpoint::loopback(ntohs(listen_addr.sin_port));

    UdpSocket relay_front {IpAddressFamily::ipv4};
    UdpSocket relay_back {IpAddressFamily::ipv4};
    REQUIRE_EQ(relay_front.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE_EQ(relay_back.bind(IpEndpoint::loopback()), Error::none);
    const auto front_endpoint = relay_front.local_endpoint();
    REQUIRE(front_endpoint);

    std::atomic_bool stop = false;
    std::atomic_bool listener_closed = false;
    bool first_response_dropped = false;
    bool replay_forwarded = false;
    std::thread relay {[&] {
        IpEndpoint caller_peer {};
        bool have_caller = false;
        bool initial_conclusion_forwarded = false;
        bool retry_forwarded = false;
        std::array<std::byte, 2048> buf {};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {8};
        while (!stop.load(std::memory_order_acquire)
            && std::chrono::steady_clock::now() < deadline) {
            bool progress = false;
            const auto from_caller = relay_front.receive_from(buf);
            if (from_caller) {
                progress = true;
                caller_peer = from_caller.peer;
                have_caller = true;
                const auto datagram =
                    std::span {buf}.first(from_caller.bytes_transferred);
                const auto decoded = decode_handshake_datagram(datagram);
                if (decoded
                    && decoded.message.packet.request
                        == HandshakeRequest::conclusion) {
                    if (!initial_conclusion_forwarded) {
                        initial_conclusion_forwarded = static_cast<bool>(
                            relay_back.send_to(datagram, listener_endpoint));
                    } else if (listener_closed.load(
                                   std::memory_order_acquire)) {
                        retry_forwarded = static_cast<bool>(
                            relay_back.send_to(datagram, listener_endpoint));
                    }
                } else {
                    (void)relay_back.send_to(datagram, listener_endpoint);
                }
            }
            const auto from_listener = relay_back.receive_from(buf);
            if (from_listener && have_caller) {
                progress = true;
                const auto datagram =
                    std::span {buf}.first(from_listener.bytes_transferred);
                const auto decoded = decode_handshake_datagram(datagram);
                if (decoded
                    && decoded.message.packet.request
                        == HandshakeRequest::conclusion) {
                    if (!first_response_dropped) {
                        first_response_dropped = true;
                    } else if (retry_forwarded) {
                        replay_forwarded = static_cast<bool>(
                            relay_front.send_to(datagram, caller_peer));
                    }
                } else {
                    (void)relay_front.send_to(datagram, caller_peer);
                }
            }
            if (!progress) {
                std::this_thread::sleep_for(std::chrono::milliseconds {1});
            }
        }
    }};
    struct RelayJoinGuard {
        std::atomic_bool& stop;
        std::thread& thread;
        ~RelayJoinGuard()
        {
            stop.store(true, std::memory_order_release);
            if (thread.joinable()) {
                thread.join();
            }
        }
    } relay_guard {stop, relay};

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    const int timeout_ms = 3'000;
    REQUIRE_EQ(srt_setsockflag(
                   caller, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(caller, SRTO_RCVTIMEO, &timeout_ms, sizeof(timeout_ms)),
        0);
    sockaddr_in relay_addr {};
    relay_addr.sin_family = AF_INET;
    relay_addr.sin_port = htons(front_endpoint.endpoint.port);
    relay_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    auto connect_future = std::async(std::launch::async, [&] {
        return srt_connect(caller,
            reinterpret_cast<const sockaddr*>(&relay_addr), sizeof(relay_addr));
    });

    const SRTSOCKET accepted = srt_accept_bond(&listener, 1, timeout_ms);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    // Close the listening socket immediately after accept; the accepted socket
    // must still answer the caller's retried CONCLUSION.
    REQUIRE_EQ(srt_close(listener), 0);
    listener_closed.store(true, std::memory_order_release);
    REQUIRE_EQ(srt_setsockflag(
                   accepted, SRTO_RCVTIMEO, &timeout_ms, sizeof(timeout_ms)),
        0);

    REQUIRE_EQ(connect_future.get(), 0);

    const char c2l[] = "caller-to-accepted";
    char received[2'048] {};
    REQUIRE_EQ(
        srt_sendmsg(caller, c2l, static_cast<int>(sizeof(c2l)), -1, true),
        static_cast<int>(sizeof(c2l)));
    REQUIRE_EQ(
        srt_recvmsg(accepted, received, static_cast<int>(sizeof(received))),
        static_cast<int>(sizeof(c2l)));
    REQUIRE_EQ(std::memcmp(received, c2l, sizeof(c2l)), 0);

    const char l2c[] = "accepted-to-caller";
    REQUIRE_EQ(
        srt_sendmsg(accepted, l2c, static_cast<int>(sizeof(l2c)), -1, true),
        static_cast<int>(sizeof(l2c)));
    REQUIRE_EQ(
        srt_recvmsg(caller, received, static_cast<int>(sizeof(received))),
        static_cast<int>(sizeof(l2c)));
    REQUIRE_EQ(std::memcmp(received, l2c, sizeof(l2c)), 0);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted), 0);
    stop.store(true, std::memory_order_release);
    if (relay.joinable()) {
        relay.join();
    }
    REQUIRE(first_response_dropped);
    REQUIRE(replay_forwarded);
    REQUIRE_EQ(srt_cleanup(), 0);
}
