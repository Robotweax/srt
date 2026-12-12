// SPDX-License-Identifier: MIT
#include "test.hpp"

#include "compat/group_registry.hpp"
#include "compat/group_replay_buffer.hpp"
#include "compat/message_io.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "peer_authentication.hpp"
#include "peer_authentication_test_hooks.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/control.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/session.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string_view>
#include <thread>
#include <vector>

namespace robotweax::srt::compat {
struct M2Gate1RuntimeTestAccess {
    static void expire_submitted_prefix(ConnectionRuntime& runtime,
        std::uint64_t now_us = 1'000U, std::uint32_t threshold_us = 500U)
    {
        std::lock_guard lock(runtime.mutex_);
        const auto actions =
            runtime.session_.drop_too_late_sender(now_us, threshold_us);
        REQUIRE(actions.size != 0U);
    }

    static void submit_group_data(
        ConnectionRuntime& runtime, SequenceNumber boundary)
    {
        std::lock_guard lock(runtime.mutex_);
        while (const auto next =
                   runtime.session_.send_buffer().peek_new_packet()) {
            if (next->header.sequence.distance_from(boundary) >= 0) {
                break;
            }
            const auto packet = runtime.session_.next_data_packet();
            REQUIRE(packet.has_value());
            runtime.session_.note_packet_submitted(packet->header.sequence);
        }
    }

    static void record_sender_drop(ConnectionRuntime& runtime,
        std::uint64_t start_pos, std::uint64_t end_pos)
    {
        std::lock_guard lock(runtime.mutex_);
        runtime.session_.record_sender_dropped_range(start_pos, end_pos);
    }

    static void force_interval_overflow(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        for (std::uint64_t i = 0;
            i <= CoalescedPositionIntervals::max_intervals; ++i) {
            runtime.session_.record_sender_dropped_range(
                10'000U + i * 2U, 10'000U + i * 2U + 1U);
        }
        REQUIRE(runtime.session_.ack_interval_overflow());
    }
};
} // namespace robotweax::srt::compat

namespace {

using robotweax::srt::Acknowledgement;
using robotweax::srt::AcknowledgementKind;
using robotweax::srt::CoalescedPositionIntervals;
using robotweax::srt::ControlHeader;
using robotweax::srt::ControlType;
using robotweax::srt::CryptoConfiguration;
using robotweax::srt::CryptoMode;
using robotweax::srt::CryptoProvider;
using robotweax::srt::CryptoSession;
using robotweax::srt::DataHeader;
using robotweax::srt::EncryptionKey;
using robotweax::srt::Error;
using robotweax::srt::GroupFloorAckRequest;
using robotweax::srt::IpEndpoint;
using robotweax::srt::KeyMaterialAuthentication;
using robotweax::srt::KeyMaterialCipher;
using robotweax::srt::KeyMaterialView;
using robotweax::srt::PacketKind;
using robotweax::srt::PacketTimestamp;
using robotweax::srt::PacketView;
using robotweax::srt::PeerAuthenticationMode;
using robotweax::srt::ReliabilitySession;
using robotweax::srt::SequenceNumber;
using robotweax::srt::SocketOption;
using robotweax::srt::SocketOptions;
using robotweax::srt::StreamEncapsulation;
using robotweax::srt::compat::ConnectionRuntime;
using robotweax::srt::compat::DatagramChannel;
using robotweax::srt::compat::GroupRecord;
using robotweax::srt::compat::GroupRegistry;
using robotweax::srt::compat::M2Gate1RuntimeTestAccess;
using robotweax::srt::compat::SocketRegistry;
using robotweax::srt::peer_auth_test::ScopedMaximumGcmFailedOpensOverride;
using robotweax::srt::peer_auth_test::ScopedMinimumRefreshRateOverride;

constexpr std::string_view test_passphrase =
    "m2-gate1-crypto-replay-passphrase";

robotweax::srt::UdpIoResult accept_datagram(
    std::span<const std::byte> bytes, IpEndpoint, void*) noexcept
{
    return {.bytes_transferred = bytes.size()};
}

struct CapturedDatagrams {
    std::mutex mutex;
    std::vector<std::vector<std::byte>> packets;
};

robotweax::srt::UdpIoResult capture_datagram(
    std::span<const std::byte> bytes, IpEndpoint, void* context) noexcept
{
    auto& captured = *static_cast<CapturedDatagrams*>(context);
    std::lock_guard lock(captured.mutex);
    captured.packets.emplace_back(bytes.begin(), bytes.end());
    return {.bytes_transferred = bytes.size()};
}

// Build a raw wrapped KMREQ for AES-GCM using the passphrase KEK for `salt`.
std::vector<std::byte> make_gcm_kmreq(std::string_view passphrase,
    std::span<const std::byte, robotweax::srt::srt_salt_size> salt,
    EncryptionKey selector, std::span<const std::byte> even_key,
    std::span<const std::byte> odd_key)
{
    auto& provider = robotweax::srt::default_crypto_provider();
    const std::size_t key_len =
        !even_key.empty() ? even_key.size() : odd_key.size();
    std::array<std::byte, 32> kek {};
    const auto pbkdf_salt = salt.last<robotweax::srt::pbkdf2_salt_size>();
    const auto passphrase_bytes = std::as_bytes(std::span {passphrase});
    REQUIRE_EQ(provider.pbkdf2_hmac_sha1(passphrase_bytes, pbkdf_salt,
                   robotweax::srt::srt_pbkdf2_iterations,
                   std::span {kek}.first(key_len)),
        Error::none);

    std::array<std::byte, 64> plain {};
    std::size_t plain_size = 0;
    if (selector == EncryptionKey::even) {
        std::copy(even_key.begin(), even_key.end(), plain.begin());
        plain_size = key_len;
    } else if (selector == EncryptionKey::odd) {
        std::copy(odd_key.begin(), odd_key.end(), plain.begin());
        plain_size = key_len;
    } else {
        REQUIRE_EQ(selector, EncryptionKey::reserved);
        std::copy(even_key.begin(), even_key.end(), plain.begin());
        std::copy(odd_key.begin(), odd_key.end(), plain.begin() + key_len);
        plain_size = 2U * key_len;
    }

    std::array<std::byte, robotweax::srt::maximum_wrapped_key_size> wrapped {};
    std::size_t wrapped_size = 0;
    REQUIRE_EQ(provider.wrap_key(std::span {kek}.first(key_len),
                   std::span {plain}.first(plain_size), wrapped, wrapped_size),
        Error::none);

    KeyMaterialView view {};
    view.keys = selector;
    view.cipher = KeyMaterialCipher::aes_gcm;
    view.authentication = KeyMaterialAuthentication::aes_gcm;
    view.stream_encapsulation = StreamEncapsulation::mpeg_ts_srt;
    view.salt = salt;
    view.key_length = key_len;
    view.wrapped_keys = std::span {wrapped}.first(wrapped_size);

    std::array<std::byte, robotweax::srt::maximum_key_material_size> encoded {};
    const auto res = robotweax::srt::encode_key_material(view, encoded);
    REQUIRE(res);
    return {encoded.begin(), encoded.begin() + res.bytes_written};
}

std::array<std::byte, 16> make_key_bytes(std::uint32_t id)
{
    std::array<std::byte, 16> key {};
    for (std::size_t i = 0; i < key.size(); ++i) {
        key[i] = static_cast<std::byte>(((id * 31U) + i * 17U + 7U) & 0xFFU);
    }
    key[0] = static_cast<std::byte>(id & 0xFFU);
    key[1] = static_cast<std::byte>((id >> 8U) & 0xFFU);
    key[2] = static_cast<std::byte>((id >> 16U) & 0xFFU);
    key[3] = static_cast<std::byte>((id >> 24U) & 0xFFU);
    return key;
}

struct Acp1CryptoPair {
    std::shared_ptr<CryptoSession> caller;
    std::shared_ptr<CryptoSession> listener;
};

Acp1CryptoPair make_acp1_crypto_pair(std::uint32_t caller_id,
    std::uint32_t listener_id,
    std::uint32_t refresh_rate = robotweax::srt::default_key_refresh_rate,
    std::uint32_t preannounce = robotweax::srt::default_key_preannouncement)
{
    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;
    cfg.refresh_rate_packets = refresh_rate;
    cfg.preannouncement_packets = preannounce;

    auto caller = std::make_shared<CryptoSession>(cfg);
    auto listener = std::make_shared<CryptoSession>(cfg);
    REQUIRE_EQ(caller->start_session_authentication(true, 5), Error::none);
    REQUIRE_EQ(listener->start_session_authentication(false, 5), Error::none);
    std::array<std::byte, robotweax::srt::acp1_group_context_size> group_ctx {};
    group_ctx[0] = std::byte {1};
    REQUIRE_EQ(listener->establish_session_authentication(
                   caller->session_authentication()->parameters(), listener_id,
                   caller_id, 0, 0, group_ctx),
        Error::none);
    REQUIRE_EQ(caller->establish_session_authentication(
                   listener->session_authentication()->parameters(), caller_id,
                   listener_id, 0, 0, group_ctx),
        Error::none);
    REQUIRE_EQ(caller->start_initiator(), Error::none);
    REQUIRE_EQ(
        listener->accept_key_material(caller->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(caller->acknowledge_key_material(
                   listener->key_material_response(), false),
        Error::none);
    REQUIRE_EQ(
        caller->accept_key_material(listener->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(listener->acknowledge_key_material(
                   caller->key_material_response(), false),
        Error::none);
    return {std::move(caller), std::move(listener)};
}

void deliver_authenticated_full_ack(
    const std::shared_ptr<ConnectionRuntime>& runtime,
    CryptoSession& peer_listener_crypto, SequenceNumber next_sequence,
    std::uint32_t ack_number, std::uint32_t local_socket_id = 66,
    std::uint32_t available_window = 256)
{
    Acknowledgement ack {};
    ack.kind = AcknowledgementKind::full;
    ack.acknowledgement_number = ack_number;
    ack.next_sequence = next_sequence;
    ack.round_trip_time_microseconds = 10'000;
    ack.round_trip_time_variance_microseconds = 2'000;
    ack.available_receive_buffer_packets = available_window;

    std::array<std::byte, 64> ack_payload {};
    const auto encoded_payload =
        robotweax::srt::encode_acknowledgement_payload(ack, ack_payload);
    REQUIRE(encoded_payload);

    robotweax::srt::MutablePacketView bare_packet {};
    bare_packet.kind = PacketKind::control;
    bare_packet.control.type = ControlType::acknowledgement;
    bare_packet.control.type_specific = ack_number;
    bare_packet.control.timestamp = PacketTimestamp {100};
    bare_packet.control.destination_socket_id = local_socket_id;
    bare_packet.payload =
        std::span {ack_payload}.first(encoded_payload.bytes_written);

    std::array<std::byte, 128> bare {};
    const auto encoded_bare = robotweax::srt::encode_packet(bare_packet, bare);
    REQUIRE(encoded_bare);

    std::array<std::byte, 256> sealed {};
    std::size_t sealed_size = 0;
    REQUIRE_EQ(peer_listener_crypto.session_authentication()->seal_control(
                   std::span {bare}.first(encoded_bare.bytes_written), sealed,
                   sealed_size),
        Error::none);
    const auto decoded =
        robotweax::srt::decode_packet(std::span {sealed}.first(sealed_size));
    REQUIRE(decoded);
    runtime->process_packet(decoded.packet, IpEndpoint::loopback(9'000));
}

void deliver_authenticated_keepalive(
    const std::shared_ptr<ConnectionRuntime>& runtime,
    CryptoSession& peer_listener_crypto, std::uint32_t local_socket_id = 66)
{
    std::array<std::byte, 4> padding {};
    robotweax::srt::MutablePacketView bare_packet {};
    bare_packet.kind = PacketKind::control;
    bare_packet.control.type = ControlType::keepalive;
    bare_packet.control.timestamp = PacketTimestamp {200};
    bare_packet.control.destination_socket_id = local_socket_id;
    bare_packet.payload = padding;

    std::array<std::byte, 64> bare {};
    const auto encoded_bare = robotweax::srt::encode_packet(bare_packet, bare);
    REQUIRE(encoded_bare);

    std::array<std::byte, 128> sealed {};
    std::size_t sealed_size = 0;
    REQUIRE_EQ(peer_listener_crypto.session_authentication()->seal_control(
                   std::span {bare}.first(encoded_bare.bytes_written), sealed,
                   sealed_size),
        Error::none);
    const auto decoded =
        robotweax::srt::decode_packet(std::span {sealed}.first(sealed_size));
    REQUIRE(decoded);
    runtime->process_packet(decoded.packet, IpEndpoint::loopback(9'000));
}

struct GroupBoundBackupMember {
    SRTSOCKET socket = SRT_INVALID_SOCK;
    std::uint64_t member_generation = 0;
    std::shared_ptr<ConnectionRuntime> runtime;
    Acp1CryptoPair crypto;
};

struct GroupBoundBackupFixture {
    SRTSOCKET group = SRT_INVALID_SOCK;
    std::shared_ptr<GroupRecord> record;
    std::shared_ptr<DatagramChannel> channel;
    std::atomic<std::uint64_t> clock_us {1'000};
    bool use_wall_clock = false;
    std::uint32_t initial_seq = 100;
    std::uint32_t next_ack_number = 1;
    std::deque<GroupBoundBackupMember> owned_members;

    static std::uint64_t read_atomic_clock(void* ctx) noexcept
    {
        return static_cast<std::atomic<std::uint64_t>*>(ctx)->load(
            std::memory_order_acquire);
    }

    explicit GroupBoundBackupFixture(std::uint32_t initial = 100,
        std::int32_t group_min_stable_ms = 60, std::size_t replay_capacity = 64,
        bool wall_clock = false)
        : use_wall_clock(wall_clock)
        , initial_seq(initial)
    {
        group = srt_create_group(SRT_GTYPE_BACKUP);
        REQUIRE(group != SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_setsockflag(group, SRTO_GROUPMINSTABLETIMEO,
                       &group_min_stable_ms, sizeof(group_min_stable_ms)),
            0);
        record = GroupRegistry::instance().find(group);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            record->group_bound_peer_auth = true;
            record->initial_sequence = initial;
            record->next_send_sequence = initial;
            record->atomic_next_send_sequence.store(
                initial, std::memory_order_release);
            record->next_send_position = 0;
            record->replay_acknowledged_sequence = initial;
            record->replay_confirmed_position = 0;
            record->replay_abandoned_position = 0;
            record->next_receive_sequence = initial;
            record->replay_history = robotweax::srt::compat::GroupReplayBuffer {
                replay_capacity * robotweax::srt::maximum_data_payload_size,
                replay_capacity};
        }
        channel = std::make_shared<DatagramChannel>();
        channel->set_send_hook_for_testing(accept_datagram, nullptr);
    }

    ~GroupBoundBackupFixture()
    {
        for (auto& member : owned_members) {
            if (member.socket != SRT_INVALID_SOCK) {
                const auto sr = SocketRegistry::instance().find(member.socket);
                bool matches = false;
                if (sr != nullptr) {
                    std::lock_guard lock(sr->mutex);
                    matches = (sr->runtime == member.runtime);
                }
                if (matches) {
                    (void)srt_close(member.socket);
                }
            }
        }
        if (group != SRT_INVALID_SOCK) {
            (void)srt_close(group);
        }
        owned_members.clear();
        record.reset();
        channel.reset();
    }

    GroupBoundBackupMember& attach_member(std::uint32_t member_isn,
        std::uint16_t weight, bool caller_committed = true,
        std::int32_t member_min_stable_ms = 0,
        std::uint16_t peer_receive_delay_ms = 0)
    {
        const SRTSOCKET sock = srt_create_socket();
        REQUIRE(sock != SRT_INVALID_SOCK);
        auto crypto =
            make_acp1_crypto_pair(static_cast<std::uint32_t>(sock), 77U);

        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::experimental_acp1, 1), Error::none);

        const IpEndpoint peer = IpEndpoint::loopback(9'000);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .group = record,
                .peer = peer,
                .local_socket_id = static_cast<std::uint32_t>(sock),
                .peer_socket_id = 77U,
                .initial_sequence = SequenceNumber {member_isn},
                .peer_initial_sequence = SequenceNumber {member_isn},
                .has_distinct_peer_initial_sequence = true,
                .options = options,
                .negotiated_options =
                    {
                        .receive_tsbpd = true,
                        .too_late_packet_drop = true,
                        .receive_delay_milliseconds = peer_receive_delay_ms,
                        .peer_receive_delay_milliseconds =
                            peer_receive_delay_ms,
                    },
                .origin = ConnectionRuntime::Clock::now(),
                .handshake_arrival_microseconds =
                    use_wall_clock ? 0U : clock_us.load(),
                .crypto = crypto.caller,
                .now_function = use_wall_clock ? nullptr : read_atomic_clock,
                .now_context = use_wall_clock ? nullptr : &clock_us,
            });

        sockaddr_storage peer_storage {};
        auto& peer4 = reinterpret_cast<sockaddr_in&>(peer_storage);
        peer4.sin_family = AF_INET;
        peer4.sin_port = htons(peer.port);
        peer4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        std::uint64_t group_gen = 0;
        std::uint64_t member_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(
            group, sock, peer_storage, weight, sock, group_gen, member_gen));
        runtime->configure_group_bound_backup_member(
            record, sock, member_gen, caller_committed);

        const auto sock_record = SocketRegistry::instance().find(sock);
        REQUIRE(sock_record != nullptr);
        {
            std::lock_guard lock(sock_record->mutex);
            sock_record->state = SRTS_CONNECTED;
            sock_record->runtime = runtime;
            sock_record->group_id = group;
            sock_record->group_generation = group_gen;
            sock_record->member_generation = member_gen;
            sock_record->group_type = SRT_GTYPE_BACKUP;
            sock_record->group_weight = weight;
            sock_record->group_minimum_stability_timeout_milliseconds =
                member_min_stable_ms;
        }
        GroupRegistry::instance().update_member(
            group, group_gen, sock, member_gen, SRTS_CONNECTED, SRT_SUCCESS);
        GroupRegistry::instance().mark_opened(group, group_gen);

        owned_members.push_back({
            .socket = sock,
            .member_generation = member_gen,
            .runtime = std::move(runtime),
            .crypto = std::move(crypto),
        });
        return owned_members.back();
    }

    void send_one(const char* payload = "m2-pkt")
    {
        const int len = static_cast<int>(std::strlen(payload));
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(group, payload, len, &ctrl), len);
    }

    void ack(GroupBoundBackupMember& member, std::uint32_t next_seq)
    {
        deliver_authenticated_full_ack(member.runtime, *member.crypto.listener,
            SequenceNumber {next_seq}, next_ack_number++,
            static_cast<std::uint32_t>(member.socket));
    }

    void keepalive(GroupBoundBackupMember& member)
    {
        deliver_authenticated_keepalive(member.runtime, *member.crypto.listener,
            static_cast<std::uint32_t>(member.socket));
    }
};

} // namespace

// ============================================================================
// Part 1: Crypto Layer — GROUP_BOUND refresh bounds, 128-pos pre-ACK ceiling,
//         GCM failed-open counter preservation/restoration, tombstones & cap.
// ============================================================================

TEST(m2_gate1_group_bound_refresh_bounds_and_setup_validation)
{
    auto& provider = robotweax::srt::default_crypto_provider();
    std::array<std::byte, 32> priv {};
    priv[31] = std::byte {0x07};
    std::unique_ptr<robotweax::srt::P256Key> peer;
    REQUIRE_EQ(provider.generate_p256_key(peer), Error::none);
    std::array<std::byte, 64> peer_pub {};
    REQUIRE_EQ(peer->public_key(peer_pub), Error::none);

    const auto make_opts = [&](std::uint32_t refresh_rate,
                               bool compat_no_acp1) {
        SocketOptions opts;
        REQUIRE_EQ(opts.set_passphrase(test_passphrase), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::enforced_encryption, 1), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::crypto_mode,
                       static_cast<std::int64_t>(CryptoMode::aes_gcm)),
            Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::session_authentication, 1), Error::none);
        REQUIRE_EQ(
            opts.set(SocketOption::peer_authentication_policy, 1), Error::none);
        REQUIRE_EQ(opts.set_peer_authentication_key(priv), Error::none);
        REQUIRE_EQ(opts.set_peer_authentication_trusted(peer_pub), Error::none);
        REQUIRE_EQ(opts.set(SocketOption::key_refresh_rate_packets,
                       static_cast<std::int64_t>(refresh_rate)),
            Error::none);
        REQUIRE_EQ(opts.set(SocketOption::key_preannouncement_packets, 4'096),
            Error::none);
        if (compat_no_acp1) {
            REQUIRE_EQ(
                opts.set(SocketOption::peer_authentication_compat_no_acp1, 1),
                Error::none);
        }
        return opts;
    };

    // Unicast M1 keeps its 2^16 floor; GROUP_BOUND rejects 2^16 and 2^20 - 1.
    const auto unicast_floor = make_opts(1U << 16U, false);
    REQUIRE_EQ(
        unicast_floor.validate_peer_authentication_setup(false, false, false),
        Error::none);
    REQUIRE_EQ(
        unicast_floor.validate_peer_authentication_setup(false, false, true),
        Error::invalid_state);

    const auto below_group_floor = make_opts((1U << 20U) - 1U, false);
    REQUIRE_EQ(below_group_floor.validate_peer_authentication_setup(
                   false, false, true),
        Error::invalid_state);

    // GROUP_BOUND accepts [2^20, 2^24] and rejects > 2^24.
    const auto at_group_floor = make_opts(1U << 20U, false);
    REQUIRE_EQ(
        at_group_floor.validate_peer_authentication_setup(false, false, true),
        Error::none);

    const auto at_group_cap = make_opts(1U << 24U, false);
    REQUIRE_EQ(
        at_group_cap.validate_peer_authentication_setup(false, false, true),
        Error::none);

    const auto above_group_cap = make_opts((1U << 24U) + 1U, false);
    REQUIRE_EQ(
        above_group_cap.validate_peer_authentication_setup(false, false, true),
        Error::invalid_state);

    // GROUP_BOUND mandates ACP1_CONTROLS; compat_no_acp1 is refused.
    const auto compat_off = make_opts(1U << 20U, true);
    REQUIRE_EQ(
        compat_off.validate_peer_authentication_setup(false, false, true),
        Error::invalid_state);

    // CryptoConfiguration defense-in-depth enforces [2^20, 2^24] directly.
    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.peer_authentication_group_bound = true;
    cfg.refresh_rate_packets = 1U << 16U;
    cfg.preannouncement_packets = 4'096;
    {
        CryptoSession s {cfg};
        REQUIRE_EQ(s.start_initiator(), Error::invalid_state);
    }
    cfg.refresh_rate_packets = (1U << 24U) + 1U;
    {
        CryptoSession s {cfg};
        REQUIRE_EQ(s.start_initiator(), Error::invalid_state);
    }
    cfg.refresh_rate_packets = 1U << 20U;
    {
        CryptoSession s {cfg};
        REQUIRE_EQ(s.start_initiator(), Error::none);
    }
}

TEST(m2_gate1_pre_ack_128_position_ceiling_and_whole_jump_boundaries)
{
    ScopedMinimumRefreshRateOverride override_floor {64U};

    const auto make_anchored_pair = [](std::uint64_t initial_pos) {
        CryptoConfiguration cfg {};
        cfg.passphrase = test_passphrase;
        cfg.mode = CryptoMode::aes_gcm;
        cfg.enable_aes_gcm = true;
        cfg.key_length = 16;
        cfg.refresh_rate_packets = 64;
        cfg.preannouncement_packets = 8;
        cfg.peer_authentication_group_bound = true;

        auto sender = std::make_unique<CryptoSession>(cfg);
        auto receiver = std::make_unique<CryptoSession>(cfg);
        REQUIRE_EQ(sender->start_initiator(), Error::none);
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE_EQ(
            sender->anchor_group_bound_pre_ack(initial_pos), Error::none);
        REQUIRE(sender->pre_ack_deferral_active());
        REQUIRE_EQ(sender->pre_ack_ceiling(), 128U);
        REQUIRE_EQ(sender->consumed_sequence_end(), initial_pos);
        REQUIRE_EQ(sender->packets_on_active_key(), 0U);
        return std::pair {std::move(sender), std::move(receiver)};
    };

    // (a) Contiguous DATA ceiling: 1..127 seal with zero send pause past R=64;
    //     position 128 fails closed before sealing with zero KMREQ emitted.
    {
        auto [sender, receiver] = make_anchored_pair(0U);
        const std::array<std::byte, 16> plain {};
        std::array<std::byte, 16> cipher {};
        std::array<std::byte, 16> tag {};
        for (std::uint64_t pos = 0; pos < 127U; ++pos) {
            REQUIRE(sender->ready_to_send_data());
            REQUIRE_EQ(sender->prepare_data_packet(pos), Error::none);
            REQUIRE(sender->pending_key_material().empty());
            DataHeader hdr {};
            hdr.sequence = SequenceNumber {static_cast<std::uint32_t>(pos)};
            hdr.encryption_key = sender->active_sender_key();
            EncryptionKey used = EncryptionKey::none;
            REQUIRE_EQ(
                sender->seal(hdr, plain, cipher, tag, used), Error::none);
            REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
            REQUIRE_EQ(sender->packets_on_active_key(), pos + 1U);
        }
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE(!sender->ready_to_send_data());
        REQUIRE(sender->pending_key_material().empty());
        // Position 128 (pos = 127, prospective_total = 128) fails closed
        // before mutating state or sealing.
        REQUIRE_EQ(
            sender->prepare_data_packet(127U), Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 127U);
        REQUIRE(sender->pending_key_material().empty());

        // (b) Whole-jump crossing ceiling (127 -> 129) fails closed without
        //     mutating state or initiating rotation.
        REQUIRE(!sender->can_skip_to_position(129U));
        REQUIRE_EQ(sender->note_idle_sequence_skip(129U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 127U);
        REQUIRE_EQ(
            sender->prepare_data_packet(128U), Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE(sender->pending_key_material().empty());
    }

    // (c) Pre-first-DATA skip: 0 -> 128 and 0 -> 130 fail closed immediately
    //     before mutating state; 0 -> 60 charges 60 once, leaving 67 packets.
    {
        auto [sender, receiver] = make_anchored_pair(0U);
        REQUIRE(!sender->can_skip_to_position(128U));
        REQUIRE_EQ(sender->note_idle_sequence_skip(128U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 0U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 0U);

        REQUIRE_EQ(sender->note_idle_sequence_skip(130U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 0U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 0U);

        REQUIRE_EQ(sender->note_idle_sequence_skip(60U), Error::none);
        REQUIRE_EQ(sender->packets_on_active_key(), 60U);
        REQUIRE_EQ(sender->consumed_sequence_end(), 60U);
        for (std::uint64_t pos = 60U; pos < 127U; ++pos) {
            REQUIRE(sender->ready_to_send_data());
            REQUIRE_EQ(sender->prepare_data_packet(pos), Error::none);
            REQUIRE_EQ(sender->note_data_packet_sent(), Error::none);
        }
        REQUIRE_EQ(sender->packets_on_active_key(), 127U);
        REQUIRE(!sender->ready_to_send_data());
        REQUIRE_EQ(
            sender->prepare_data_packet(127U), Error::cryptographic_failure);
    }

    // (d) Post-commit transition triggers immediate rotation when past
    //     preannouncement, enforces post-commit overrun guard on skips while
    //     unacknowledged, and activates #610 exemption only after rotation.
    {
        auto [sender, receiver] = make_anchored_pair(0U);
        REQUIRE_EQ(sender->note_idle_sequence_skip(60U), Error::none);
        REQUIRE(sender->pending_key_material().empty());
        REQUIRE_EQ(sender->complete_group_bound_pre_ack(), Error::none);
        REQUIRE(!sender->pre_ack_deferral_active());
        REQUIRE(sender->prepared_sequence_position_known());
        REQUIRE(!sender->pending_key_material().empty());

        // While successor KMRSP is pending, jumping past overrun limit (128)
        // fails closed before mutating state.
        REQUIRE(!sender->can_skip_to_position(128U));
        REQUIRE_EQ(sender->note_idle_sequence_skip(128U),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender->packets_on_active_key(), 60U);

        // Once KMRSP confirms the successor, crossing refresh (64) switches to
        // the fresh zero-sealed odd key and clears the anchor (#610 exemption).
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE_EQ(sender->note_idle_sequence_skip(64U), Error::none);
        REQUIRE_EQ(sender->active_sender_key(), EncryptionKey::odd);
        REQUIRE(!sender->prepared_sequence_position_known());
        REQUIRE_EQ(sender->note_idle_sequence_skip(10'000U), Error::none);
        REQUIRE(sender->pending_key_material().empty());
    }
}

TEST(m2_gate1_gcm_failed_opens_preserved_across_history_and_restoration)
{
    ScopedMaximumGcmFailedOpensOverride limit_override {5U};

    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;

    CryptoSession receiver {cfg};
    std::array<std::byte, robotweax::srt::srt_salt_size> salt {};
    salt.fill(std::byte {0x42});
    const auto key_e1 = make_key_bytes(1U);
    const auto key_e2 = make_key_bytes(2U);
    const auto key_o1 = make_key_bytes(3U);

    // Install E1 as active even receive key.
    const auto km_e1 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e1, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e1, false), Error::none);

    // Trigger k = 3 failed GCM opens on E1 (no valid payload received yet).
    const std::array<std::byte, 16> bad_ct {};
    std::array<std::byte, 16> bad_tag {};
    bad_tag.fill(std::byte {0xEE});
    std::array<std::byte, 16> out {};
    DataHeader hdr {};
    hdr.encryption_key = EncryptionKey::even;
    for (std::uint32_t i = 0; i < 3U; ++i) {
        hdr.sequence = SequenceNumber {10U + i};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::authentication_failure);
    }
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 3U);
    REQUIRE(!receiver.receive_key_exhausted());

    // Displace E1 into receive_even_history_ with unused provisional E2.
    const auto km_e2 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e2, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e2, false), Error::none);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 0U);

    // Permitted restoration: re-announce E1 alongside fresh companion O1.
    const auto km_restore_e1 = make_gcm_kmreq(
        test_passphrase, salt, EncryptionKey::reserved, key_e1, key_o1);
    REQUIRE_EQ(receiver.accept_key_material(km_restore_e1, false), Error::none);

    // Counter k = 3 MUST be preserved verbatim across history + restoration.
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 3U);
    REQUIRE(!receiver.receive_key_exhausted());

    // 4th failed open leaves E1 alive; 5th (MAX - k = 2nd post-restore)
    // exhausts and erases active E1 fail-closed with a recorded tombstone.
    hdr.sequence = SequenceNumber {20U};
    REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
        Error::authentication_failure);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 4U);
    REQUIRE(!receiver.receive_key_exhausted());

    hdr.sequence = SequenceNumber {21U};
    REQUIRE_EQ(
        receiver.open(hdr, bad_ct, bad_tag, out), Error::cryptographic_failure);
    REQUIRE(receiver.receive_key_exhausted());
    REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(), 1U);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 0U);
}

TEST(
    m2_gate1_gcm_retired_slot_exhaustion_evicts_and_tombstone_refuses_reinstall)
{
    ScopedMaximumGcmFailedOpensOverride limit_override {3U};

    CryptoConfiguration cfg {};
    cfg.passphrase = test_passphrase;
    cfg.mode = CryptoMode::aes_gcm;
    cfg.enable_aes_gcm = true;
    cfg.key_length = 16;

    CryptoSession receiver {cfg};
    std::array<std::byte, robotweax::srt::srt_salt_size> salt {};
    salt.fill(std::byte {0x55});
    const auto key_e1 = make_key_bytes(10U);
    const auto key_e2 = make_key_bytes(11U);
    const auto key_o1 = make_key_bytes(12U);

    const auto km_e1 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e1, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e1, false), Error::none);

    // Accumulate 2/3 failed opens on E1 before moving it into history.
    const std::array<std::byte, 16> bad_ct {};
    std::array<std::byte, 16> bad_tag {};
    bad_tag.fill(std::byte {0xAA});
    std::array<std::byte, 16> out {};
    DataHeader hdr {};
    hdr.encryption_key = EncryptionKey::even;
    for (std::uint32_t i = 0; i < 2U; ++i) {
        hdr.sequence = SequenceNumber {100U + i};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::authentication_failure);
    }

    // Install fresh active E2 (moves E1 into receive_even_history_ with 2/3).
    const auto km_e2 =
        make_gcm_kmreq(test_passphrase, salt, EncryptionKey::even, key_e2, {});
    REQUIRE_EQ(receiver.accept_key_material(km_e2, false), Error::none);

    // 1 tampered even packet tries E2 (0 -> 1/3, alive) then retired E1
    // (2 -> 3/3, exhausted -> erased, tombstoned, evicted from history).
    hdr.sequence = SequenceNumber {102U};
    REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
        Error::authentication_failure);
    REQUIRE(!receiver.receive_key_exhausted());
    REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(), 1U);
    REQUIRE_EQ(receiver.receive_key_failed_gcm_opens(EncryptionKey::even), 1U);

    // Genuine packet encrypted under active E2 still decrypts cleanly.
    std::unique_ptr<robotweax::srt::AuthenticatedPayloadCipher> e2_cipher;
    REQUIRE_EQ(robotweax::srt::default_crypto_provider().make_aes_gcm_cipher(
                   key_e2, e2_cipher),
        Error::none);
    const std::array<std::byte, 12> clear {
        std::byte {'g'},
        std::byte {'e'},
        std::byte {'n'},
        std::byte {'u'},
        std::byte {'i'},
        std::byte {'n'},
        std::byte {'e'},
        std::byte {'-'},
        std::byte {'e'},
        std::byte {'2'},
        std::byte {'!'},
        std::byte {'!'},
    };
    hdr.sequence = SequenceNumber {103U};
    const auto iv =
        robotweax::srt::make_srt_gcm_initialization_vector(hdr.sequence, salt);
    const auto aad =
        robotweax::srt::make_srt_gcm_additional_authenticated_data(hdr);
    std::array<std::byte, 12> ct {};
    std::array<std::byte, 16> tag {};
    REQUIRE_EQ(e2_cipher->seal(iv, aad, clear, ct, tag), Error::none);
    std::array<std::byte, 12> opened {};
    REQUIRE_EQ(receiver.open(hdr, ct, tag, opened), Error::none);
    REQUIRE(std::ranges::equal(clear, opened));

    // Attempting to restore/re-install exhausted E1 with a fresh companion O1
    // fails closed with Error::cryptographic_failure (tombstone check).
    const auto km_reinstall_e1 = make_gcm_kmreq(
        test_passphrase, salt, EncryptionKey::reserved, key_e1, key_o1);
    REQUIRE_EQ(receiver.accept_key_material(km_reinstall_e1, false),
        Error::cryptographic_failure);

    // Byte-identical retry of the original KMREQ hits received history without
    // re-installing the erased slot: a packet sealed with E1 still fails.
    REQUIRE_EQ(receiver.accept_key_material(km_e1, false), Error::none);
    std::unique_ptr<robotweax::srt::AuthenticatedPayloadCipher> e1_cipher;
    REQUIRE_EQ(robotweax::srt::default_crypto_provider().make_aes_gcm_cipher(
                   key_e1, e1_cipher),
        Error::none);
    hdr.sequence = SequenceNumber {104U};
    const auto iv1 =
        robotweax::srt::make_srt_gcm_initialization_vector(hdr.sequence, salt);
    const auto aad1 =
        robotweax::srt::make_srt_gcm_additional_authenticated_data(hdr);
    REQUIRE_EQ(e1_cipher->seal(iv1, aad1, clear, ct, tag), Error::none);
    REQUIRE_EQ(
        receiver.open(hdr, ct, tag, opened), Error::authentication_failure);
}

TEST(m2_gate1_gcm_tombstone_table_cap_1024_and_runtime_fail_closed)
{
    // 1. Exhaust 1,024 distinct retired receive keys cleanly, then verify the
    //    1,025th retired key exceeds the 1,024-entry tombstone cap fail-closed.
    {
        ScopedMaximumGcmFailedOpensOverride limit_override {2U};
        CryptoConfiguration cfg {};
        cfg.passphrase = test_passphrase;
        cfg.mode = CryptoMode::aes_gcm;
        cfg.enable_aes_gcm = true;
        cfg.key_length = 16;

        CryptoSession receiver {cfg};
        std::array<std::byte, robotweax::srt::srt_salt_size> salt {};
        salt.fill(std::byte {0x77});
        const std::array<std::byte, 16> bad_ct {};
        std::array<std::byte, 16> bad_tag {};
        bad_tag.fill(std::byte {0xBB});
        std::array<std::byte, 16> out {};
        DataHeader hdr {};
        hdr.encryption_key = EncryptionKey::even;

        // Prime key 0 with 1/2 failed opens.
        const auto km0 = make_gcm_kmreq(test_passphrase, salt,
            EncryptionKey::even, make_key_bytes(1'000U), {});
        REQUIRE_EQ(receiver.accept_key_material(km0, false), Error::none);
        hdr.sequence = SequenceNumber {1U};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::authentication_failure);

        for (std::uint32_t i = 1U;
            i <= robotweax::srt::maximum_exhausted_receive_key_digests; ++i) {
            const auto km = make_gcm_kmreq(test_passphrase, salt,
                EncryptionKey::even, make_key_bytes(1'000U + i), {});
            REQUIRE_EQ(receiver.accept_key_material(km, false), Error::none);
            hdr.sequence = SequenceNumber {1U + i};
            // Current key gets 1/2 (stays alive); retired key hits 2/2 ->
            // tombstoned and evicted.
            REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
                Error::authentication_failure);
            REQUIRE(!receiver.receive_key_exhausted());
            REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(), i);
        }

        // 1,025th retired key exhaustion overflows the 1,024-entry tombstone
        // table and terminates the session fail-closed.
        const auto km_overflow = make_gcm_kmreq(test_passphrase, salt,
            EncryptionKey::even, make_key_bytes(5'000U), {});
        REQUIRE_EQ(
            receiver.accept_key_material(km_overflow, false), Error::none);
        hdr.sequence = SequenceNumber {2'000U};
        REQUIRE_EQ(receiver.open(hdr, bad_ct, bad_tag, out),
            Error::cryptographic_failure);
        REQUIRE(receiver.receive_key_exhausted());
        REQUIRE_EQ(receiver.exhausted_receive_key_digest_count(),
            robotweax::srt::maximum_exhausted_receive_key_digests);
    }

    // 2. Runtime fail-closed teardown on active receive-key exhaustion:
    //    ConnectionRuntime breaks immediately and emits best-effort 0x7f05 SHUTDOWN.
    {
        ScopedMaximumGcmFailedOpensOverride limit_override {2U};
        auto pair = make_acp1_crypto_pair(66U, 77U);
        auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams captured;
        channel->set_send_hook_for_testing(capture_datagram, &captured);

        SocketOptions options;
        REQUIRE_EQ(
            options.set(SocketOption::experimental_acp1, 1), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::enforced_encryption, 1), Error::none);
        REQUIRE_EQ(options.set(SocketOption::crypto_mode,
                       static_cast<std::int64_t>(CryptoMode::aes_gcm)),
            Error::none);

        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = IpEndpoint::loopback(9'000),
                .local_socket_id = 66U,
                .peer_socket_id = 77U,
                .initial_sequence = SequenceNumber {100U},
                .peer_initial_sequence = SequenceNumber {100U},
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = pair.caller,
            });

        // Feed 2 tampered AES-GCM DATA packets under the active receive key.
        std::array<std::byte, 32> tampered_payload {};
        tampered_payload.fill(std::byte {0x99});
        PacketView forged {};
        forged.kind = PacketKind::data;
        forged.data.sequence = SequenceNumber {100U};
        forged.data.message_number = 1U;
        forged.data.encryption_key = pair.listener->active_sender_key();
        forged.data.destination_socket_id = 66U;
        forged.payload = tampered_payload;

        runtime->process_packet(forged, IpEndpoint::loopback(9'000));
        REQUIRE(!runtime->broken());
        forged.data.sequence = SequenceNumber {101U};
        runtime->process_packet(forged, IpEndpoint::loopback(9'000));
        REQUIRE(runtime->broken());
        REQUIRE(pair.caller->receive_key_exhausted());

        // Verify a 0x7f05-sealed SHUTDOWN was emitted best-effort.
        bool saw_authenticated_shutdown = false;
        std::lock_guard lock(captured.mutex);
        for (const auto& bytes : captured.packets) {
            const auto wire = robotweax::srt::decode_packet(bytes);
            if (!wire || wire.packet.kind != PacketKind::control) {
                continue;
            }
            PacketView opened;
            if (pair.listener->session_authentication()->open_control(
                    wire.packet, opened)
                && opened.kind == PacketKind::control
                && opened.control.type == ControlType::shutdown) {
                saw_authenticated_shutdown = true;
            }
        }
        REQUIRE(saw_authenticated_shutdown);
    }
}

// ============================================================================
// Part 2: Session Layer — Coalesced intervals (256 cap) & acknowledge_group_floor
// ============================================================================

TEST(m2_gate1_coalesced_intervals_and_256_overflow_fail_closed)
{
    ReliabilitySession::Configuration cfg {};
    cfg.local_initial_sequence = SequenceNumber {100U};
    cfg.peer_initial_sequence = SequenceNumber {100U};
    cfg.send_capacity_packets = 64U;
    cfg.receive_capacity_packets = 64U;
    ReliabilitySession session {cfg};
    session.enable_group_ack_tracking();

    // Adjacent and overlapping drops coalesce to a single entry.
    session.record_sender_dropped_range(0U, 5U);
    session.record_sender_dropped_range(5U, 10U);
    session.record_sender_dropped_range(3U, 12U);
    REQUIRE_EQ(session.sender_dropped_ranges().size(), 1U);
    REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].start, 0U);
    REQUIRE_EQ(session.sender_dropped_ranges().entries()[0].end, 12U);

    // Fill to exact 256 non-adjacent intervals: zero overflow.
    for (std::uint64_t i = 1U; i < CoalescedPositionIntervals::max_intervals;
        ++i) {
        session.record_sender_dropped_range(20U + i * 2U, 20U + i * 2U + 1U);
    }
    REQUIRE_EQ(session.sender_dropped_ranges().size(),
        CoalescedPositionIntervals::max_intervals);
    REQUIRE(!session.ack_interval_overflow());
    REQUIRE_EQ(session.ack_interval_overflow_events(), 0U);

    // 257th non-adjacent interval latches overflow permanently, emits one
    // diagnostic event, and drops zero stored intervals.
    session.record_sender_dropped_range(10'000U, 10'001U);
    REQUIRE(session.ack_interval_overflow());
    REQUIRE_EQ(session.ack_interval_overflow_events(), 1U);
    REQUIRE_EQ(session.sender_dropped_ranges().size(),
        CoalescedPositionIntervals::max_intervals);

    // Subsequent inserts do not double-emit the overflow event.
    session.record_sender_dropped_range(10'010U, 10'011U);
    REQUIRE_EQ(session.ack_interval_overflow_events(), 1U);

    // Pruning clears old intervals but NEVER clears ack_interval_overflow_.
    session.prune_group_ack_tracking_before(20'000U);
    REQUIRE(session.sender_dropped_ranges().empty());
    REQUIRE(session.ack_interval_overflow());
}

TEST(m2_gate1_acknowledge_group_floor_a1_a2_a3_b1_b2_and_rollover)
{
    ScopedMinimumRefreshRateOverride override_floor {64U};

    const auto make_anchored_crypto = [](std::uint64_t initial_pos) {
        CryptoConfiguration cfg {};
        cfg.passphrase = test_passphrase;
        cfg.mode = CryptoMode::aes_gcm;
        cfg.enable_aes_gcm = true;
        cfg.key_length = 16;
        cfg.refresh_rate_packets = 64;
        cfg.preannouncement_packets = 8;
        cfg.peer_authentication_group_bound = true;
        auto sender = std::make_unique<CryptoSession>(cfg);
        auto receiver = std::make_unique<CryptoSession>(cfg);
        REQUIRE_EQ(sender->start_initiator(), Error::none);
        REQUIRE_EQ(receiver->accept_key_material(
                       sender->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender->acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        REQUIRE_EQ(
            sender->anchor_group_bound_pre_ack(initial_pos), Error::none);
        return sender;
    };

    // 1. Sub-case A1 (stale valid first floor after local TTL drop) + B1 retry
    //    + invalid first floor (< ISN, > group_next, outside +-2^29).
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {100U};
        cfg.peer_initial_sequence = SequenceNumber {100U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();
        auto crypto = make_anchored_crypto(0U);

        const std::array<std::byte, 8> payload {};
        for (std::uint32_t i = 0; i < 5U; ++i) {
            REQUIRE_EQ(session.queue_message(
                           payload, PacketTimestamp {i + 1U}, true, 100U, 0U),
                Error::none);
            const auto pkt = session.next_data_packet();
            REQUIRE(pkt.has_value());
            REQUIRE_EQ(crypto->prepare_data_packet(i), Error::none);
            REQUIRE_EQ(crypto->note_data_packet_sent(), Error::none);
            session.note_packet_submitted(pkt->header.sequence);
        }
        // Locally expire 100..104 so member_first = 105 > member_isn = 100.
        const auto dropped = session.drop_too_late_sender(1'000U, 500U);
        REQUIRE(dropped.size != 0U);
        REQUIRE_EQ(
            session.send_buffer().first_sequence(), SequenceNumber {105U});
        REQUIRE_EQ(crypto->packets_on_active_key(), 5U);

        // Invalid first floor < ISN (99): no mutation, no commit, NO ACKACK.
        {
            Acknowledgement bad {};
            bad.kind = AcknowledgementKind::full;
            bad.acknowledgement_number = 1U;
            bad.next_sequence = SequenceNumber {99U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = bad,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'100U,
                .caller_committed = false,
                .crypto = crypto.get(),
            });
            REQUIRE(!r);
            REQUIRE(!r.committed_now);
            REQUIRE(!r.emit_ackack);
            REQUIRE(crypto->pre_ack_deferral_active());
            REQUIRE(!session.authenticated_peer_ack_known());
        }

        // Invalid floor > group_next (106): no mutation, NO ACKACK.
        {
            Acknowledgement ahead {};
            ahead.kind = AcknowledgementKind::full;
            ahead.acknowledgement_number = 2U;
            ahead.next_sequence = SequenceNumber {106U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = ahead,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'100U,
                .caller_committed = false,
                .crypto = crypto.get(),
            });
            REQUIRE(!r);
            REQUIRE(!r.emit_ackack);
        }

        // Valid stale first floor == member_isn (100 < member_first 105):
        // commits cleanly, no rewind, no double skip, emits ACKACK(#10).
        {
            Acknowledgement a1 {};
            a1.kind = AcknowledgementKind::full;
            a1.acknowledgement_number = 10U;
            a1.next_sequence = SequenceNumber {100U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = a1,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'200U,
                .caller_committed = false,
                .crypto = crypto.get(),
            });
            REQUIRE(r);
            REQUIRE(r.committed_now);
            REQUIRE(r.emit_ackack);
            REQUIRE_EQ(r.acknowledgement_number, 10U);
            REQUIRE(!crypto->pre_ack_deferral_active());
            REQUIRE_EQ(crypto->packets_on_active_key(), 5U);
            REQUIRE_EQ(
                session.send_buffer().first_sequence(), SequenceNumber {105U});
            REQUIRE(session.authenticated_peer_ack_known());
            REQUIRE_EQ(session.authenticated_peer_ack_watermark(), 0U);
        }

        // Retry B1 after lost first ACKACK: idempotent ACKACK(#11), no rewind.
        {
            Acknowledgement b1 {};
            b1.kind = AcknowledgementKind::full;
            b1.acknowledgement_number = 11U;
            b1.next_sequence = SequenceNumber {100U};
            const auto r = session.acknowledge_group_floor({
                .acknowledgement = b1,
                .group_next_sequence = SequenceNumber {105U},
                .now_microseconds = 1'300U,
                .caller_committed = true,
                .crypto = crypto.get(),
            });
            REQUIRE(r);
            REQUIRE(!r.committed_now);
            REQUIRE(r.emit_ackack);
            REQUIRE_EQ(r.acknowledgement_number, 11U);
            REQUIRE_EQ(crypto->packets_on_active_key(), 5U);
            REQUIRE_EQ(
                session.send_buffer().first_sequence(), SequenceNumber {105U});
        }
    }

    // 2. Sub-case A2 (sibling-delivered unsubmitted slots in local buffer).
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {200U};
        cfg.peer_initial_sequence = SequenceNumber {200U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();
        auto crypto = make_anchored_crypto(0U);

        const std::array<std::byte, 8> payload {};
        for (std::uint32_t i = 0; i < 4U; ++i) {
            REQUIRE_EQ(session.queue_message(
                           payload, PacketTimestamp {i + 1U}, true, 100U, 0U),
                Error::none);
        }
        // None of 200..203 were submitted on UDP locally, yet sibling
        // delivered 200..201 -> A2 retires [200, 202) cleanly and charges 2 once.
        Acknowledgement a2 {};
        a2.kind = AcknowledgementKind::full;
        a2.acknowledgement_number = 20U;
        a2.next_sequence = SequenceNumber {202U};
        const auto r = session.acknowledge_group_floor({
            .acknowledgement = a2,
            .group_next_sequence = SequenceNumber {204U},
            .now_microseconds = 2'000U,
            .caller_committed = false,
            .crypto = crypto.get(),
        });
        REQUIRE(r);
        REQUIRE(r.committed_now);
        REQUIRE(r.emit_ackack);
        REQUIRE_EQ(
            session.send_buffer().first_sequence(), SequenceNumber {202U});
        REQUIRE_EQ(crypto->packets_on_active_key(), 2U);
        REQUIRE_EQ(session.clean_ack_ranges().size(), 1U);
        REQUIRE_EQ(session.clean_ack_ranges().entries()[0].end, 2U);
    }

    // 3. Sub-case A3 across 31-bit sequence rollover (0x7FFFFFF0 -> 0x00000020)
    //    AND A3 whole-jump ceiling enforcement before mutating SendBuffer.
    {
        ReliabilitySession::Configuration cfg {};
        cfg.local_initial_sequence = SequenceNumber {0x7FFF'FFF0U};
        cfg.peer_initial_sequence = SequenceNumber {0x7FFF'FFF0U};
        cfg.send_capacity_packets = 64U;
        cfg.receive_capacity_packets = 64U;
        ReliabilitySession session {cfg};
        session.enable_group_ack_tracking();
        auto crypto = make_anchored_crypto(0U);

        // First try an A3 jump >= 128 (pre-ACK ceiling): MUST fail closed
        // BEFORE mutating SendBuffer and withhold ACKACK.
        Acknowledgement too_far {};
        too_far.kind = AcknowledgementKind::full;
        too_far.acknowledgement_number = 30U;
        too_far.next_sequence = SequenceNumber {0x7FFF'FFF0U}.advanced(128U);
        const auto fail_r = session.acknowledge_group_floor({
            .acknowledgement = too_far,
            .group_next_sequence = SequenceNumber {0x7FFF'FFF0U}.advanced(140U),
            .now_microseconds = 3'000U,
            .caller_committed = false,
            .crypto = crypto.get(),
        });
        REQUIRE(!fail_r);
        REQUIRE(fail_r.crypto_ceiling_failed);
        REQUIRE(!fail_r.committed_now);
        REQUIRE(!fail_r.emit_ackack);
        REQUIRE_EQ(session.send_buffer().first_sequence(),
            SequenceNumber {0x7FFF'FFF0U});
        REQUIRE_EQ(session.send_buffer().next_sequence_position(), 0U);
        REQUIRE_EQ(crypto->packets_on_active_key(), 0U);

        // Now deliver valid rollover floor 0x00000020 (48 positions ahead).
        Acknowledgement rollover {};
        rollover.kind = AcknowledgementKind::full;
        rollover.acknowledgement_number = 31U;
        rollover.next_sequence = SequenceNumber {0x0000'0020U};
        const auto ok_r = session.acknowledge_group_floor({
            .acknowledgement = rollover,
            .group_next_sequence = SequenceNumber {0x0000'0030U},
            .now_microseconds = 3'100U,
            .caller_committed = false,
            .crypto = crypto.get(),
        });
        REQUIRE(ok_r);
        REQUIRE(ok_r.committed_now);
        REQUIRE(ok_r.emit_ackack);
        REQUIRE_EQ(session.send_buffer().first_sequence(),
            SequenceNumber {0x0000'0020U});
        REQUIRE_EQ(session.send_buffer().next_sequence(),
            SequenceNumber {0x0000'0020U});
        REQUIRE_EQ(session.send_buffer().next_sequence_position(), 48U);
        REQUIRE_EQ(crypto->packets_on_active_key(), 48U);
        REQUIRE_EQ(session.clean_ack_ranges().size(), 1U);
        REQUIRE_EQ(session.clean_ack_ranges().entries()[0].start, 0U);
        REQUIRE_EQ(session.clean_ack_ranges().entries()[0].end, 48U);
    }
}

// ============================================================================
// Part 3: GROUP_BOUND Backup Replay, Probe Latch, Freshness & Scheduler Tests
// ============================================================================

TEST(m2_gate1_backup_member_ahead_100_110_120_preserves_replay)
{
    GroupBoundBackupFixture f {100U, 60, 64, false};
    auto& active = f.attach_member(100U, 20, true);
    auto& standby = f.attach_member(100U, 10, true);
    for (int i = 0; i < 20; ++i) {
        f.send_one();
    }
    // Joining member attaches at ISN = 110 (ahead of replay_confirmed = 100)
    // and commits with floor = 110.
    auto& joiner = f.attach_member(110U, 15, false);
    f.ack(joiner, 110U);
    REQUIRE(joiner.runtime->caller_committed());

    // Shared replay_confirmed_sequence MUST stay 100 with 100..119 retained.
    robotweax::srt::compat::recheck_backup_group(f.record);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
        REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
    }
    // Covering standby (cursor 100) can recover all 20 packets zero-loss.
    REQUIRE_EQ(srt_close(active.socket), 0);
    f.send_one();
    REQUIRE_EQ(standby.runtime->sender_buffer_status().packets, 21U);
}

TEST(m2_gate1_backup_acceptance_case_1_local_drop_and_outcome_a_b)
{
    // (a) Local TTL drop on lone active + covering standby zero-loss rescue.
    {
        GroupBoundBackupFixture f {100U, 60, 64, false};
        auto& active = f.attach_member(100U, 20, true);
        auto& standby = f.attach_member(100U, 10, true);
        for (int i = 0; i < 20; ++i) {
            f.send_one();
        }
        M2Gate1RuntimeTestAccess::submit_group_data(
            *active.runtime, SequenceNumber {110U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *active.runtime, 1'000U, 500U);
        robotweax::srt::compat::recheck_backup_group(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        }
        REQUIRE_EQ(srt_close(active.socket), 0);
        f.send_one();
        REQUIRE_EQ(standby.runtime->sender_buffer_status().packets, 21U);
    }

    // (b) Active drops [100, 110) then receives authenticated 0x7f05 Full ACK(110)
    //     on BOTH Outcome A (uncommitted first ACK) AND Outcome B (post-commit).
    for (const bool initially_committed : {false, true}) {
        GroupBoundBackupFixture f {100U, 60, 64, false};
        auto& active = f.attach_member(100U, 20, initially_committed);
        for (int i = 0; i < 20; ++i) {
            f.send_one();
        }
        M2Gate1RuntimeTestAccess::submit_group_data(
            *active.runtime, SequenceNumber {110U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *active.runtime, 1'000U, 500U);
        // Authenticated Full ACK(110) passes self-dropped [100, 110).
        f.ack(active, 110U);
        REQUIRE(active.runtime->caller_committed());
        const auto tracking = active.runtime->group_ack_tracking();
        REQUIRE(tracking.authenticated_peer_ack_known);
        REQUIRE_EQ(tracking.authenticated_peer_ack_watermark, 10U);
        REQUIRE(tracking.clean_ack_ranges.empty());

        robotweax::srt::compat::recheck_backup_group(f.record);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
        REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
    }
}

TEST(m2_gate1_backup_acceptance_case_2_probe_and_active_both_orderings)
{
    for (const bool probe_first : {false, true}) {
        GroupBoundBackupFixture f {100U, 200, 64, false};
        auto& active = f.attach_member(100U, 10, true, 200);
        f.send_one(); // active establishes authority at 100
        auto& probe = f.attach_member(100U, 20, true, 200);
        for (int i = 1; i < 20; ++i) {
            f.send_one();
        }
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        }

        // Active cleanly confirms [100, 110).
        f.ack(active, 110U);
        robotweax::srt::compat::recheck_backup_group(f.record);
        // Probe is still at 100 -> [100, 110) MUST stay retained.
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
            REQUIRE_EQ(f.record->replay_first_sequence, std::optional {100U});
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        }

        if (!probe_first) {
            // Ordering (i): active drops [110, 115) & receives Full ACK(115)
            // BEFORE probe supplies clean Full ACK(110) and Full ACK(115).
            M2Gate1RuntimeTestAccess::submit_group_data(
                *active.runtime, SequenceNumber {115U});
            M2Gate1RuntimeTestAccess::expire_submitted_prefix(
                *active.runtime, 1'000U, 500U);
            f.ack(active, 115U);
            robotweax::srt::compat::recheck_backup_group(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
                REQUIRE_EQ(
                    f.record->replay_first_sequence, std::optional {100U});
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
            }
            f.ack(probe, 110U);
            robotweax::srt::compat::recheck_backup_group(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 110U);
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
            }
            f.ack(probe, 115U);
            robotweax::srt::compat::recheck_backup_group(f.record);
        } else {
            // Ordering (ii): probe supplies clean Full ACK(115) BEFORE active
            // drops [110, 115).
            f.ack(probe, 115U);
            robotweax::srt::compat::recheck_backup_group(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 110U);
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
            }
            M2Gate1RuntimeTestAccess::submit_group_data(
                *active.runtime, SequenceNumber {115U});
            M2Gate1RuntimeTestAccess::expire_submitted_prefix(
                *active.runtime, 1'000U, 500U);
            f.ack(active, 115U);
            robotweax::srt::compat::recheck_backup_group(f.record);
        }

        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 115U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 15U);
        REQUIRE_EQ(f.record->replay_first_sequence, std::optional {115U});
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, 0U);
        REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 0U);
    }
}

TEST(m2_gate1_backup_acceptance_case_3_authorized_abandonment_and_clean_suffix)
{
    // (a) Ring-capacity eviction abandons [100, 110); subsequent clean ACK(120)
    //     resumes advancing replay_confirmed_sequence while preserving exact
    //     sender discard telemetry.
    {
        GroupBoundBackupFixture f {100U, 60, 10U, false};
        auto& active = f.attach_member(100U, 20, true);
        // Send 20 messages into a 10-message ring -> evicts 100..109 (10 pkts).
        for (int i = 0; i < 20; ++i) {
            f.send_one();
        }
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
            REQUIRE_EQ(f.record->replay_abandoned_position, 10U);
            REQUIRE(!f.record->backup_zero_loss_failover_covered());
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 10U);
        }
        f.ack(active, 120U);
        robotweax::srt::compat::recheck_backup_group(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 120U);
            REQUIRE_EQ(f.record->replay_confirmed_position, 20U);
            REQUIRE_EQ(f.record->replay_abandoned_position, 10U);
            REQUIRE_EQ(f.record->replay_copies_discarded_packets, 10U);
            REQUIRE(!f.record->replay_first_sequence.has_value());
        }
    }

    // (b) Sole-survivor ahead-joiner fallback with join_group_position = 10
    //     (tested both with clean ACK(120) arriving AFTER and ALREADY pending
    //     in clean_ack_ranges_ BEFORE abandonment).
    for (const bool ack_before_abandon : {false, true}) {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& first = f.attach_member(100U, 20, true);
        for (int i = 0; i < 10; ++i) {
            f.send_one();
        }
        auto& joiner = f.attach_member(110U, 10, true);
        REQUIRE_EQ(srt_close(first.socket), 0);
        // Send 10 more messages (110..119) on the sole surviving ahead joiner.
        for (int i = 0; i < 10; ++i) {
            f.send_one();
        }
        if (ack_before_abandon) {
            // Queue clean ACK(120) before sole-survivor abandonment runs.
            // (First send already triggered sole-survivor check once active
            // switched, so verify invariant cleanly when joiner is active.)
            f.ack(joiner, 120U);
            robotweax::srt::compat::recheck_backup_group(f.record);
        } else {
            // First check state immediately after sole-survivor abandonment.
            robotweax::srt::compat::recheck_backup_group(f.record);
            {
                std::lock_guard lock(f.record->mutex);
                REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
                REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
                REQUIRE_EQ(f.record->replay_abandoned_position, 10U);
                REQUIRE(!f.record->backup_zero_loss_failover_covered());
                REQUIRE_EQ(f.record->replay_copies_discarded_packets, 10U);
                REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 1U);
                REQUIRE_EQ(f.record->last_discarded_range_start, 0U);
                REQUIRE_EQ(f.record->last_discarded_range_end, 10U);
            }
            f.ack(joiner, 120U);
            robotweax::srt::compat::recheck_backup_group(f.record);
        }
        // A scheduled recheck may own send_mutex when the explicit
        // try-lock returns. Wait for that writer before reading its result.
        std::lock_guard send_lock(f.record->send_mutex);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->replay_acknowledged_sequence, 120U);
        REQUIRE_EQ(f.record->replay_confirmed_position, 20U);
        REQUIRE_EQ(f.record->replay_abandoned_position, 10U);
        REQUIRE_EQ(f.record->replay_copies_discarded_packets, 10U);
        REQUIRE_EQ(f.record->replay_copies_discarded_ranges, 1U);
        REQUIRE(!f.record->replay_first_sequence.has_value());
    }
}

TEST(m2_gate1_backup_interval_overflow_freezes_retirement_and_probe)
{
    GroupBoundBackupFixture f {100U, 60, 64U, false};
    auto& active = f.attach_member(100U, 10, true, 60);
    f.send_one();
    auto& probe = f.attach_member(100U, 20, true, 60);
    f.send_one();
    f.send_one();

    // Probe cleanly ACKs 100..102 and latches probe_clean_ack_observed.
    f.ack(probe, 103U);
    robotweax::srt::compat::recheck_backup_group(f.record);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE(f.record->probe_clean_ack_observed);
    }

    // Now latch ack_interval_overflow_ on the probe AFTER latching clean ACK.
    M2Gate1RuntimeTestAccess::force_interval_overflow(*probe.runtime);

    // Active also cleanly ACKs 103, and probe stability timeout elapses with
    // fresh authenticated control -> BOTH shared retirement AND probe promotion
    // MUST remain frozen fail-closed because probe overflowed.
    f.ack(active, 103U);
    f.clock_us.store(100'000U, std::memory_order_release);
    f.keepalive(probe);
    robotweax::srt::compat::recheck_backup_group(f.record);

    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->replay_acknowledged_sequence, 100U);
    REQUIRE_EQ(f.record->replay_confirmed_position, 0U);
    REQUIRE_EQ(f.record->active_send_member, active.socket);
    REQUIRE_EQ(f.record->probe_send_member, probe.socket);
}

TEST(m2_gate1_backup_idle_probe_scheduler_wakeup_and_negatives)
{
    // Strictly through the normal production scheduler (ZERO direct calls to
    // recheck_backup_group()): active stability timeout (60 ms) expires BEFORE
    // probe stability timeout (140 ms); both paths cleanly ACK and drain, early
    // callback fires before 140 ms, DATA stops completely, and probe receives
    // verified 0x7f05 KEEPALIVE within 140 ms -> promotes once automatically.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, true};
        auto& active = f.attach_member(100U, 10, true, 60, 60);
        f.send_one();
        auto& probe = f.attach_member(100U, 20, true, 140, 140);
        for (int i = 0; i < 5; ++i) {
            f.send_one();
        }
        std::uint64_t rev_before = 0;
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, probe.socket);
            rev_before = f.record->send_authority_revision;
        }
        // Both paths cleanly ACK and drain their send buffers; DATA stops now!
        f.ack(active, 106U);
        f.ack(probe, 106U);
        REQUIRE(active.runtime->response_health().send_buffer_empty);
        REQUIRE(probe.runtime->response_health().send_buffer_empty);

        // Wait past active's 60 ms early callback (still < 140 ms probe
        // deadline), delivering fresh authenticated KEEPALIVE on probe.
        std::this_thread::sleep_for(std::chrono::milliseconds {80});
        f.keepalive(probe);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, active.socket);
            REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        }

        // Wait strictly for the production scheduler's 140 ms probe wakeup.
        const auto wait_limit =
            std::chrono::steady_clock::now() + std::chrono::seconds {2};
        bool promoted = false;
        while (std::chrono::steady_clock::now() < wait_limit) {
            {
                std::lock_guard lock(f.record->mutex);
                if (f.record->active_send_member == probe.socket) {
                    promoted = true;
                    break;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        REQUIRE(promoted);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->active_send_member, probe.socket);
            REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
            REQUIRE(!f.record->probe_clean_ack_observed);
            REQUIRE_EQ(f.record->send_authority_revision, rev_before + 1U);
            REQUIRE_EQ(f.record->replay_acknowledged_sequence, 106U);
        }
    }

    // Negative variant (i): replaced/cancelled probe resets latch and an
    // already-queued wakeup cannot promote a replacement without new clean ACK.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, 60);
        f.send_one();
        auto& probe_a = f.attach_member(100U, 20, true, 100);
        f.send_one();
        f.ack(probe_a, 102U);
        robotweax::srt::compat::recheck_backup_group(f.record);
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE(f.record->probe_clean_ack_observed);
        }
        // Replace probe_a with a new probe_b at higher weight after closing A.
        REQUIRE_EQ(srt_close(probe_a.socket), 0);
        auto& probe_b = f.attach_member(100U, 30, true, 100);
        f.send_one();
        {
            std::lock_guard lock(f.record->mutex);
            REQUIRE_EQ(f.record->probe_send_member, probe_b.socket);
            REQUIRE(!f.record->probe_clean_ack_observed);
        }
        f.clock_us.store(250'000U, std::memory_order_release);
        f.keepalive(probe_b);
        robotweax::srt::compat::recheck_backup_group(f.record);
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
    }

    // Negative variant (ii): drop-only ACK on probe never latches clean ACK
    // and never qualifies promotion.
    {
        GroupBoundBackupFixture f {100U, 60, 64U, false};
        auto& active = f.attach_member(100U, 10, true, 60);
        f.send_one();
        auto& probe = f.attach_member(100U, 20, true, 100);
        f.send_one();
        f.send_one();
        M2Gate1RuntimeTestAccess::submit_group_data(
            *probe.runtime, SequenceNumber {103U});
        M2Gate1RuntimeTestAccess::expire_submitted_prefix(
            *probe.runtime, 1'000U, 500U);
        f.ack(probe, 103U);
        f.clock_us.store(250'000U, std::memory_order_release);
        f.keepalive(probe);
        robotweax::srt::compat::recheck_backup_group(f.record);
        std::lock_guard lock(f.record->mutex);
        REQUIRE(!f.record->probe_clean_ack_observed);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
    }
}

TEST(m2_gate1_backup_stale_callback_idle_freshness_and_keepalive_recovery)
{
    // Production scheduler test (r5f §5.2.4 #9): probe cleanly ACKs and drains,
    // then peer goes silent past 100 ms. Delayed/scheduled callback with empty
    // probe buffer MUST NOT promote (authenticated_fresh == false). One
    // verified 0x7f05 KEEPALIVE then updates freshness and triggers the
    // scheduled wakeup, promoting exactly once.
    GroupBoundBackupFixture f {100U, 60, 64U, true};
    auto& active = f.attach_member(100U, 10, true, 60, 60);
    f.send_one();
    auto& probe = f.attach_member(100U, 20, true, 90, 90);
    for (int i = 0; i < 4; ++i) {
        f.send_one();
    }
    std::uint64_t rev_before = 0;
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        rev_before = f.record->send_authority_revision;
    }

    // Both paths cleanly ACK immediately (t ~ 0 ms) and drain.
    f.ack(active, 105U);
    f.ack(probe, 105U);
    REQUIRE(probe.runtime->response_health().send_buffer_empty);

    // Stay silent past 90 ms stability timeout + slack (~150 ms).
    // Empty buffer alone MUST NOT allow promotion because last_authenticated_peer_control
    // is > 90 ms old.
    std::this_thread::sleep_for(std::chrono::milliseconds {150});
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        REQUIRE(f.record->probe_clean_ack_observed);
    }

    // Deliver one verified 0x7f05 KEEPALIVE on the probe: updates freshness
    // and triggers event-driven scheduled wakeup (1 ms) -> promotes once!
    f.keepalive(probe);
    REQUIRE(
        probe.runtime->response_health().last_authenticated_peer_control_known);

    const auto wait_limit =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    bool promoted = false;
    while (std::chrono::steady_clock::now() < wait_limit) {
        {
            std::lock_guard lock(f.record->mutex);
            if (f.record->active_send_member == probe.socket) {
                promoted = true;
                break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {2});
    }
    REQUIRE(promoted);
    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->active_send_member, probe.socket);
    REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
    REQUIRE(!f.record->probe_clean_ack_observed);
    REQUIRE_EQ(f.record->send_authority_revision, rev_before + 1U);
}

TEST(m2_gate1_backup_direct_registry_removal_resets_probe_latch)
{
    GroupBoundBackupFixture f {100U, 60, 64U, false};
    auto& active = f.attach_member(100U, 10, true, 60);
    f.send_one();
    auto& probe_a = f.attach_member(100U, 20, true, 100);
    f.send_one();
    f.ack(probe_a, 102U);
    robotweax::srt::compat::recheck_backup_group(f.record);
    std::uint64_t group_gen = 0;
    {
        std::lock_guard lock(f.record->mutex);
        group_gen = f.record->generation;
        REQUIRE_EQ(f.record->probe_send_member, probe_a.socket);
        REQUIRE(f.record->probe_clean_ack_observed);
    }

    // Remove probe A directly through GroupRegistry::remove_member().
    GroupRegistry::instance().remove_member(
        f.group, group_gen, probe_a.socket, probe_a.member_generation);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
        REQUIRE_EQ(f.record->probe_send_start_position, 0U);
        REQUIRE(!f.record->probe_clean_ack_observed);
    }

    // Start a new probe B with no clean ACK since B started -> cannot qualify.
    auto& probe_b = f.attach_member(100U, 25, true, 100);
    f.send_one();
    f.clock_us.store(250'000U, std::memory_order_release);
    f.keepalive(probe_b);
    robotweax::srt::compat::recheck_backup_group(f.record);
    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->active_send_member, active.socket);
    REQUIRE_EQ(f.record->probe_send_member, probe_b.socket);
    REQUIRE(!f.record->probe_clean_ack_observed);
}

TEST(m2_gate1_backup_probe_deadline_send_mutex_contention_never_loses_wakeup)
{
    // Mandatory Stage A-2 implementation qualification condition:
    // Hold group->send_mutex right across the production scheduler's probe-
    // deadline callback so try_to_lock fails after clearing the pending flag.
    // Release group->send_mutex without sending DATA or calling recheck
    // directly, and verify the re-armed wakeup fires and promotes the probe.
    GroupBoundBackupFixture f {100U, 60, 64U, true};
    auto& active = f.attach_member(100U, 10, true, 60, 60);
    f.send_one();
    auto& probe = f.attach_member(100U, 20, true, 120, 120);
    for (int i = 0; i < 4; ++i) {
        f.send_one();
    }
    std::uint64_t rev_before = 0;
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
        rev_before = f.record->send_authority_revision;
    }

    // Cleanly ACK and drain both paths; DATA stops completely.
    f.ack(active, 105U);
    f.ack(probe, 105U);

    // Wait ~90 ms, refresh authenticated KEEPALIVE on probe, then acquire and
    // hold group->send_mutex across the 120 ms stability deadline (until ~150 ms).
    std::this_thread::sleep_for(std::chrono::milliseconds {90});
    f.keepalive(probe);
    {
        std::unique_lock contend_send_lock(f.record->send_mutex);
        std::this_thread::sleep_for(std::chrono::milliseconds {60});
        // While send_mutex was held across the deadline, probe did not promote
        // yet, and the contending callback re-armed a retry wakeup.
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->active_send_member, active.socket);
        REQUIRE_EQ(f.record->probe_send_member, probe.socket);
    }

    // Release send_mutex with ZERO further sends and ZERO direct recheck calls.
    // The re-armed wakeup MUST fire and promote the probe cleanly.
    const auto wait_limit =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    bool promoted = false;
    while (std::chrono::steady_clock::now() < wait_limit) {
        {
            std::lock_guard lock(f.record->mutex);
            if (f.record->active_send_member == probe.socket) {
                promoted = true;
                break;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {2});
    }
    REQUIRE(promoted);
    std::lock_guard lock(f.record->mutex);
    REQUIRE_EQ(f.record->active_send_member, probe.socket);
    REQUIRE_EQ(f.record->probe_send_member, SRT_INVALID_SOCK);
    REQUIRE(!f.record->probe_clean_ack_observed);
    REQUIRE_EQ(f.record->send_authority_revision, rev_before + 1U);
}
