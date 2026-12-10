// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "crypto_test_helpers.hpp"

#include "compat/group_registry.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/session_authentication.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace robotweax::srt::compat {

struct KeyRotationTestAccess {
    static bool awaiting_response(ConnectionRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        REQUIRE(runtime.crypto_ != nullptr);
        return !runtime.crypto_->pending_key_material().empty();
    }
};

} // namespace robotweax::srt::compat

namespace {

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

constexpr std::uint16_t kLegacyKmreqSubtype = 3;
constexpr std::uint16_t kLegacyKmrspSubtype = 4;

struct Sockets {
    std::vector<SRTSOCKET> handles;
    Sockets()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~Sockets()
    {
        for (auto it = handles.rbegin(); it != handles.rend(); ++it) {
            (void)srt_close(*it);
        }
        (void)srt_cleanup();
    }
    SRTSOCKET own(SRTSOCKET socket)
    {
        REQUIRE(socket != SRT_INVALID_SOCK);
        handles.push_back(socket);
        return socket;
    }
    SRTSOCKET create()
    {
        return own(srt_create_socket());
    }
};

void set_int(SRTSOCKET socket, SRT_SOCKOPT option, std::int32_t value)
{
    REQUIRE_EQ(srt_setsockflag(socket, option, &value, sizeof(value)), 0);
}

void set_bool(SRTSOCKET socket, SRT_SOCKOPT option, bool value)
{
    REQUIRE_EQ(srt_setsockflag(socket, option, &value, sizeof(value)), 0);
}

std::int32_t get_int(SRTSOCKET socket, SRT_SOCKOPT option)
{
    std::int32_t value = -1;
    int size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, option, &value, &size), 0);
    return value;
}

bool get_bool(SRTSOCKET socket, SRT_SOCKOPT option)
{
    bool value = false;
    int size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, option, &value, &size), 0);
    return value;
}

std::shared_ptr<DatagramChannel> socket_channel(SRTSOCKET socket)
{
    const auto record = SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    std::lock_guard lock(record->mutex);
    REQUIRE(record->channel != nullptr);
    return record->channel;
}

void wait_socket_connected(SRTSOCKET socket)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {3};
    while (std::chrono::steady_clock::now() < deadline) {
        if (srt_getsockstate(socket) == SRTS_CONNECTED) {
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    REQUIRE_EQ(srt_getsockstate(socket), SRTS_CONNECTED);
}

struct WireControlClassification {
    bool is_kmreq = false;
    bool is_kmrsp = false;
    bool is_acp1 = false;
    std::uint32_t destination_socket_id = 0;
};

WireControlClassification classify_wire_datagram(
    std::span<const std::byte> datagram)
{
    WireControlClassification result;
    const auto decoded = decode_packet(datagram);
    if (!decoded || decoded.packet.kind != PacketKind::control
        || decoded.packet.control.type != ControlType::user_defined) {
        return result;
    }
    result.destination_socket_id = decoded.packet.control.destination_socket_id;
    const auto subtype = decoded.packet.control.subtype;
    if (subtype == kLegacyKmreqSubtype
        || subtype == authenticated_key_request_subtype) {
        result.is_kmreq = true;
        return result;
    }
    if (subtype == kLegacyKmrspSubtype
        || subtype == authenticated_key_response_subtype) {
        result.is_kmrsp = true;
        return result;
    }
    if (subtype == authenticated_control_subtype
        && datagram.size() > authenticated_control_overhead) {
        const auto inner_bytes =
            datagram.subspan(authenticated_control_inner_offset,
                datagram.size() - authenticated_control_overhead);
        const auto inner = decode_packet(inner_bytes);
        if (inner && inner.packet.kind == PacketKind::control
            && inner.packet.control.type == ControlType::user_defined) {
            result.is_acp1 = true;
            result.is_kmreq = inner.packet.control.subtype
                == authenticated_key_request_subtype;
            result.is_kmrsp = inner.packet.control.subtype
                == authenticated_key_response_subtype;
        }
    }
    return result;
}

struct CapturedDatagram {
    std::vector<std::byte> bytes;
    IpEndpoint peer {};
};

struct KmWireObserver {
    std::shared_ptr<DatagramChannel> channel;
    mutable std::mutex mutex;
    std::vector<CapturedDatagram> kmreqs;
    std::vector<CapturedDatagram> kmrsps;
    std::uint32_t drop_kmrsp_on_index = 0; // 1-based; 0 disables drop
    bool dropped_target_kmrsp = false;
    std::uint32_t duplicate_kmreq_on_index = 0; // 1-based; 0 disables dup
    bool duplicated_target_kmreq = false;
    std::uint32_t duplicate_kmrsp_on_index = 0; // 1-based; 0 disables dup
    bool duplicated_target_kmrsp = false;
    std::uint32_t total_kmreq_sends = 0;
    std::uint32_t total_kmrsp_sends = 0;

    static UdpIoResult on_send(std::span<const std::byte> datagram,
        IpEndpoint destination, void* context) noexcept
    {
        auto* self = static_cast<KmWireObserver*>(context);
        const auto cls = classify_wire_datagram(datagram);
        bool drop_this = false;
        bool duplicate_this = false;
        if (cls.is_kmreq || cls.is_kmrsp) {
            std::lock_guard lock(self->mutex);
            if (cls.is_kmreq) {
                ++self->total_kmreq_sends;
                if (self->kmreqs.empty()
                    || self->kmreqs.back().bytes
                        != std::vector<std::byte>(
                            datagram.begin(), datagram.end())) {
                    self->kmreqs.push_back(CapturedDatagram {
                        .bytes = {datagram.begin(), datagram.end()},
                        .peer = destination,
                    });
                }
                if (self->duplicate_kmreq_on_index != 0
                    && self->kmreqs.size() == self->duplicate_kmreq_on_index
                    && !self->duplicated_target_kmreq) {
                    self->duplicated_target_kmreq = true;
                    duplicate_this = true;
                }
            }
            if (cls.is_kmrsp) {
                ++self->total_kmrsp_sends;
                if (self->kmrsps.empty()
                    || self->kmrsps.back().bytes
                        != std::vector<std::byte>(
                            datagram.begin(), datagram.end())) {
                    self->kmrsps.push_back(CapturedDatagram {
                        .bytes = {datagram.begin(), datagram.end()},
                        .peer = destination,
                    });
                }
                if (self->drop_kmrsp_on_index != 0
                    && self->kmrsps.size() == self->drop_kmrsp_on_index
                    && !self->dropped_target_kmrsp) {
                    self->dropped_target_kmrsp = true;
                    drop_this = true;
                } else if (self->duplicate_kmrsp_on_index != 0
                    && self->kmrsps.size() == self->duplicate_kmrsp_on_index
                    && !self->duplicated_target_kmrsp) {
                    self->duplicated_target_kmrsp = true;
                    duplicate_this = true;
                }
            }
        }
        if (drop_this) {
            return UdpIoResult {
                .error = Error::none, .bytes_transferred = datagram.size()};
        }
        const auto first = self->channel->socket.send_to(datagram, destination);
        if (duplicate_this && first.error == Error::none) {
            (void)self->channel->socket.send_to(datagram, destination);
        }
        return first;
    }

    void attach(std::shared_ptr<DatagramChannel> target)
    {
        channel = std::move(target);
        channel->set_send_hook_for_testing(on_send, this);
    }

    void detach()
    {
        if (channel != nullptr) {
            channel->set_send_hook_for_testing(nullptr, nullptr);
            channel.reset();
        }
    }

    ~KmWireObserver()
    {
        detach();
    }

    std::size_t unique_kmreq_count() const
    {
        std::lock_guard lock(mutex);
        return kmreqs.size();
    }

    std::size_t unique_kmrsp_count() const
    {
        std::lock_guard lock(mutex);
        return kmrsps.size();
    }

    CapturedDatagram kmreq_at(std::size_t index) const
    {
        std::lock_guard lock(mutex);
        REQUIRE(index < kmreqs.size());
        return kmreqs[index];
    }

    CapturedDatagram kmrsp_at(std::size_t index) const
    {
        std::lock_guard lock(mutex);
        REQUIRE(index < kmrsps.size());
        return kmrsps[index];
    }

    void inject(const CapturedDatagram& packet) const
    {
        REQUIRE(channel != nullptr);
        const auto sent = channel->socket.send_to(packet.bytes, packet.peer);
        REQUIRE_EQ(sent.error, Error::none);
    }
};

std::array<char, 64> make_payload(
    std::uint32_t direction_tag, std::uint32_t seq)
{
    std::array<char, 64> payload {};
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<char>(((direction_tag * 37U) + (seq * 13U)
                                           + static_cast<std::uint32_t>(i))
            & 0xffU);
    }
    std::memcpy(payload.data(), &direction_tag, sizeof(direction_tag));
    std::memcpy(payload.data() + sizeof(direction_tag), &seq, sizeof(seq));
    return payload;
}

void exchange_exact_payloads(SRTSOCKET sender, SRTSOCKET receiver,
    std::uint32_t direction_tag, std::uint32_t& next_seq, std::uint32_t count)
{
    std::vector<std::array<char, 64>> expected;
    expected.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        expected.push_back(make_payload(direction_tag, next_seq++));
        REQUIRE_EQ(srt_sendmsg(sender, expected.back().data(),
                       static_cast<int>(expected.back().size()), -1, 1),
            static_cast<int>(expected.back().size()));
    }
    std::array<char, 1500> received {};
    for (const auto& payload : expected) {
        const int got = srt_recvmsg(
            receiver, received.data(), static_cast<int>(received.size()));
        REQUIRE_EQ(got, static_cast<int>(payload.size()));
        REQUIRE_EQ(
            std::memcmp(received.data(), payload.data(), payload.size()), 0);
    }
}

// A sender whose KMRSP has not arrived by the refresh point keeps its key a
// little longer, by design. A test that counts rotations over a fixed number
// of packets therefore lets each exchange finish before it sends on, or a
// loaded host makes it count fewer rotations than it drove.
void wait_for_key_response(SRTSOCKET sender, int round)
{
    const auto record = SocketRegistry::instance().find(sender);
    REQUIRE(record != nullptr);
    std::shared_ptr<ConnectionRuntime> runtime;
    {
        std::lock_guard lock(record->mutex);
        runtime = record->runtime;
    }
    REQUIRE(runtime != nullptr);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    while (KeyRotationTestAccess::awaiting_response(*runtime)) {
        if (std::chrono::steady_clock::now() >= deadline) {
            throw std::runtime_error("Timed out waiting for KMRSP on socket "
                + std::to_string(sender) + " in round "
                + std::to_string(round));
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
}

void configure_common_crypto(SRTSOCKET socket, std::string_view passphrase,
    int crypto_mode, bool session_auth, bool acp1_required = false,
    std::int32_t latency_ms = 0)
{
    set_int(socket, SRTO_CONNTIMEO, 3000);
    set_int(socket, SRTO_SNDTIMEO, 3000);
    set_int(socket, SRTO_RCVTIMEO, 3000);
    set_int(socket, SRTO_LATENCY, latency_ms);
    set_int(socket, SRTO_PBKEYLEN, 16);
    set_int(socket, SRTO_KMREFRESHRATE, 8);
    set_int(socket, SRTO_KMPREANNOUNCE, 2);
    set_bool(socket, SRTO_ENFORCEDENCRYPTION, true);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, passphrase.data(),
                   static_cast<int>(passphrase.size())),
        0);
#ifdef ENABLE_AEAD_API_PREVIEW
    set_int(socket, SRTO_CRYPTOMODE, crypto_mode);
#else
    (void)crypto_mode;
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    if (acp1_required) {
        set_bool(socket, SRTO_ROBOTWEAX_ACP1_REQUIRED, true);
    }
#else
    (void)acp1_required;
#endif
    if (session_auth) {
        set_bool(socket, SRTO_ROBOTWEAX_SESSIONAUTH, true);
    }
}

struct ConnectedPair {
    Sockets sockets;
    SRTSOCKET listener = SRT_INVALID_SOCK;
    SRTSOCKET caller = SRT_INVALID_SOCK;
    SRTSOCKET accepted = SRT_INVALID_SOCK;

    void establish(std::string_view passphrase, int crypto_mode,
        bool session_auth, bool acp1_required = false,
        std::int32_t forced_isn = SRT_SEQNO_NONE, std::int32_t latency_ms = 0)
    {
        listener = sockets.create();
        caller = sockets.create();
        configure_common_crypto(listener, passphrase, crypto_mode, session_auth,
            acp1_required, latency_ms);
        configure_common_crypto(caller, passphrase, crypto_mode, session_auth,
            acp1_required, latency_ms);

        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        REQUIRE_EQ(srt_listen(listener, 4), 0);

        std::thread accept_thread([&] {
            accepted = srt_accept(listener, nullptr, nullptr);
        });
        const int rc = forced_isn == SRT_SEQNO_NONE
            ? srt_connect(caller, reinterpret_cast<sockaddr*>(&address), size)
            : srt_connect_debug(caller, reinterpret_cast<sockaddr*>(&address),
                  size, forced_isn);
        accept_thread.join();
        REQUIRE_EQ(rc, 0);
        REQUIRE(accepted != SRT_INVALID_SOCK);
        sockets.handles.push_back(accepted);
    }
};

std::vector<int> supported_crypto_modes()
{
#ifdef ENABLE_AEAD_API_PREVIEW
    return {1, 2}; // AES-CTR and AES-GCM
#else
    return {1}; // AES-CTR only
#endif
}

void require_clean_km_stats(SRTSOCKET socket, bool expect_sender_secured = true)
{
    const auto expected_sender =
        expect_sender_secured ? SRT_KM_S_SECURED : SRT_KM_S_SECURING;
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds {1000};
    while (std::chrono::steady_clock::now() < deadline) {
        if (get_int(socket, SRTO_SNDKMSTATE) == expected_sender
            && get_int(socket, SRTO_RCVKMSTATE) == SRT_KM_S_SECURED) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {2});
    }
    REQUIRE_EQ(get_int(socket, SRTO_SNDKMSTATE), expected_sender);
    REQUIRE_EQ(get_int(socket, SRTO_RCVKMSTATE), SRT_KM_S_SECURED);
    SRT_TRACEBSTATS stats {};
    REQUIRE_EQ(srt_bstats(socket, &stats, 0), 0);
    REQUIRE_EQ(stats.pktRcvUndecryptTotal, 0);
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
std::uint64_t injected_runtime_now(void* context) noexcept
{
    return *static_cast<std::uint64_t*>(context);
}

struct CapturedOutput {
    std::mutex mutex;
    std::vector<std::vector<std::byte>> datagrams;
};

UdpIoResult record_runtime_datagram(
    std::span<const std::byte> datagram, IpEndpoint, void* context) noexcept
{
    auto* out = static_cast<CapturedOutput*>(context);
    std::lock_guard lock(out->mutex);
    out->datagrams.emplace_back(datagram.begin(), datagram.end());
    return UdpIoResult {
        .error = Error::none, .bytes_transferred = datagram.size()};
}

std::vector<std::vector<std::byte>> take_captured(CapturedOutput& out)
{
    std::lock_guard lock(out.mutex);
    auto copy = std::move(out.datagrams);
    out.datagrams.clear();
    return copy;
}
#endif

} // namespace

TEST(kmreq_long_horizon_sessionauth_ctr_and_gcm_reject_stale_replay)
{
    for (const int crypto_mode : supported_crypto_modes()) {
        ConnectedPair pair;
        pair.establish("sessionauth-long-horizon-secret", crypto_mode, true);

        KmWireObserver caller_obs;
        KmWireObserver listener_obs;
        caller_obs.attach(socket_channel(pair.caller));
        listener_obs.attach(socket_channel(pair.accepted));

        std::uint32_t c2l_seq = 1;
        std::uint32_t l2c_seq = 1;

        // Drive >= 42 live rotations in both directions (KMREFRESHRATE=8),
        // evicting both bounded CryptoSession histories and cycling even/odd
        // selectors > 20 times.
        for (int round = 0; round < 44; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 1, c2l_seq, 8);
            wait_for_key_response(pair.caller, round);
            exchange_exact_payloads(pair.accepted, pair.caller, 2, l2c_seq, 8);
            wait_for_key_response(pair.accepted, round);
        }

        REQUIRE(caller_obs.unique_kmreq_count() >= 40U);
        REQUIRE(listener_obs.unique_kmrsp_count() >= 40U);
        REQUIRE(listener_obs.unique_kmreq_count() >= 40U);
        REQUIRE(caller_obs.unique_kmrsp_count() >= 40U);

        // Replay recorded rotation-1 0x7f03 (KMREQ) and 0x7f04 (KMRSP) in both
        // directions multiple times over live UDP.
        const auto stale_c2l_kmreq = caller_obs.kmreq_at(0);
        const auto stale_l2c_kmrsp = listener_obs.kmrsp_at(0);
        const auto stale_l2c_kmreq = listener_obs.kmreq_at(0);
        const auto stale_c2l_kmrsp = caller_obs.kmrsp_at(0);

        for (int i = 0; i < 3; ++i) {
            caller_obs.inject(stale_c2l_kmreq);
            listener_obs.inject(stale_l2c_kmrsp);
            listener_obs.inject(stale_l2c_kmreq);
            caller_obs.inject(stale_c2l_kmrsp);
        }

        // Verify active receive keys, connection state, exact DATA delivery,
        // and subsequent rotations (45..50) remain completely intact.
        const auto rotations_before = caller_obs.unique_kmreq_count();
        for (int round = 0; round < 6; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 1, c2l_seq, 8);
            exchange_exact_payloads(pair.accepted, pair.caller, 2, l2c_seq, 8);
        }
        REQUIRE(caller_obs.unique_kmreq_count() >= rotations_before + 4U);
        require_clean_km_stats(pair.caller);
        require_clean_km_stats(pair.accepted);

        caller_obs.detach();
        listener_obs.detach();
    }
}

TEST(kmreq_long_horizon_sessionauth_delayed_duplicate_and_dropped_kmrsp)
{
    for (const int crypto_mode : supported_crypto_modes()) {
        ConnectedPair pair;
        pair.establish("sessionauth-retry-matching-secret", crypto_mode, true);

        KmWireObserver caller_obs;
        KmWireObserver listener_obs;
        // Drop the 3rd KMRSP so the caller must retry its current-epoch KMREQ,
        // and duplicate the 5th KMREQ and 6th KMRSP on the wire.
        listener_obs.drop_kmrsp_on_index = 3;
        caller_obs.duplicate_kmreq_on_index = 5;
        listener_obs.duplicate_kmrsp_on_index = 6;
        caller_obs.attach(socket_channel(pair.caller));
        listener_obs.attach(socket_channel(pair.accepted));

        std::uint32_t c2l_seq = 1;
        for (int round = 0; round < 10; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 3, c2l_seq, 8);
        }
        REQUIRE(listener_obs.dropped_target_kmrsp);
        REQUIRE(caller_obs.duplicated_target_kmreq);
        REQUIRE(listener_obs.duplicated_target_kmrsp);

        // Inject a delayed duplicate of the current/previous KMREQ and an older
        // KMRSP during active traffic; verify idempotency and response matching.
        const auto recent_kmreq =
            caller_obs.kmreq_at(caller_obs.unique_kmreq_count() - 1);
        const auto older_kmrsp = listener_obs.kmrsp_at(0);
        caller_obs.inject(recent_kmreq);
        listener_obs.inject(older_kmrsp);

        for (int round = 0; round < 6; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 3, c2l_seq, 8);
        }
        require_clean_km_stats(pair.caller);
        require_clean_km_stats(pair.accepted);

        caller_obs.detach();
        listener_obs.detach();
    }
}

TEST(kmreq_long_horizon_sessionauth_sequence_wrap_and_strict_negotiation)
{
    // 1. 31-bit packet sequence wrap (0x7ffffff0 -> 0x00000010+) combined with
    // >= 40 key rotations and stale rotation-1 KMREQ/KMRSP replay injection.
    for (const int crypto_mode : supported_crypto_modes()) {
        ConnectedPair pair;
        pair.establish("sessionauth-seq-wrap-secret", crypto_mode, true, false,
            static_cast<std::int32_t>(0x7ffffff0));

        KmWireObserver caller_obs;
        KmWireObserver listener_obs;
        caller_obs.attach(socket_channel(pair.caller));
        listener_obs.attach(socket_channel(pair.accepted));

        std::uint32_t seq = 1;
        for (int round = 0; round < 42; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 4, seq, 8);
            wait_for_key_response(pair.caller, round);
        }
        REQUIRE(caller_obs.unique_kmreq_count() >= 38U);
        REQUIRE(listener_obs.unique_kmrsp_count() >= 38U);

        // Replay rotation-1 authenticated KMREQ/KMRSP and also inject a legacy
        // bare KMREQ (subtype 3) to confirm it is ignored in a protected session.
        caller_obs.inject(caller_obs.kmreq_at(0));
        listener_obs.inject(listener_obs.kmrsp_at(0));

        std::array<std::byte, 128> legacy_wire {};
        const auto stale_peer = caller_obs.kmreq_at(0).peer;
        const auto dst_id = classify_wire_datagram(caller_obs.kmreq_at(0).bytes)
                                .destination_socket_id;
        const std::array<std::byte, 16> dummy_km {};
        const auto encoded_legacy = encode_packet(
            MutablePacketView {
                .kind = PacketKind::control,
                .control =
                    ControlHeader {
                        .type = ControlType::user_defined,
                        .subtype = kLegacyKmreqSubtype,
                        .timestamp = PacketTimestamp {1234},
                        .destination_socket_id = dst_id,
                    },
                .payload = dummy_km,
            },
            legacy_wire);
        REQUIRE(encoded_legacy);
        caller_obs.inject(CapturedDatagram {
            .bytes = {legacy_wire.begin(),
                legacy_wire.begin()
                    + static_cast<std::ptrdiff_t>(
                        encoded_legacy.bytes_written)},
            .peer = stale_peer,
        });

        for (int round = 0; round < 6; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 4, seq, 8);
        }
        require_clean_km_stats(pair.caller);
        require_clean_km_stats(pair.accepted);

        caller_obs.detach();
        listener_obs.detach();
    }

    // 2. Strict negotiation fail-closed in both directions (no downgrade).
    for (const bool caller_requires : {true, false}) {
        Sockets sockets;
        const auto listener = sockets.create();
        const auto caller = sockets.create();
        configure_common_crypto(
            listener, "sessionauth-strict-neg", 1, !caller_requires);
        configure_common_crypto(
            caller, "sessionauth-strict-neg", 1, caller_requires);
        set_int(listener, SRTO_CONNTIMEO, 1000);
        set_int(caller, SRTO_CONNTIMEO, 1000);

        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        REQUIRE_EQ(srt_listen(listener, 2), 0);

        REQUIRE_EQ(
            srt_connect(caller, reinterpret_cast<sockaddr*>(&address), size),
            SRT_ERROR);
        set_bool(listener, SRTO_RCVSYN, false);
        REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
    }
}

TEST(kmreq_long_horizon_legacy_ctr_and_gcm_bounded_and_recovery)
{
    for (const int crypto_mode : supported_crypto_modes()) {
        // 1. Short-horizon replay (<= 4 rotations, inside bounded history):
        // rejected with uninterrupted byte-exact DATA delivery.
        {
            ConnectedPair pair;
            pair.establish("legacy-short-horizon-secret", crypto_mode, false);

            KmWireObserver caller_obs;
            caller_obs.attach(socket_channel(pair.caller));

            std::uint32_t seq = 1;
            for (int round = 0; round < 3; ++round) {
                exchange_exact_payloads(pair.caller, pair.accepted, 5, seq, 8);
            }
            REQUIRE(caller_obs.unique_kmreq_count() >= 2U);
            caller_obs.inject(caller_obs.kmreq_at(0));

            for (int round = 0; round < 3; ++round) {
                exchange_exact_payloads(pair.caller, pair.accepted, 5, seq, 8);
            }
            require_clean_km_stats(pair.caller);
            require_clean_km_stats(pair.accepted, false);
            caller_obs.detach();
        }

        // 2. Long-horizon replay (>= 36 rotations, after bounded history
        // eviction): does not crash, hang, or corrupt memory, and subsequent
        // legitimate key rotations restore exact DATA reception cleanly.
        {
            ConnectedPair pair;
            pair.establish("legacy-long-horizon-secret", crypto_mode, false,
                false, SRT_SEQNO_NONE, 20);

            KmWireObserver caller_obs;
            caller_obs.attach(socket_channel(pair.caller));

            std::uint32_t seq = 1;
            for (int round = 0; round < 40; ++round) {
                exchange_exact_payloads(pair.caller, pair.accepted, 6, seq, 8);
            }
            REQUIRE(caller_obs.unique_kmreq_count() >= 36U);
            caller_obs.inject(caller_obs.kmreq_at(0));

            // Allow time for the replayed packet to be processed, then drive
            // legitimate traffic across subsequent rotations and verify exact
            // reception recovers cleanly.
            std::this_thread::sleep_for(std::chrono::milliseconds {25});
            REQUIRE_EQ(srt_getsockstate(pair.caller), SRTS_CONNECTED);
            REQUIRE_EQ(srt_getsockstate(pair.accepted), SRTS_CONNECTED);

            // Send across >= 4 rotations so both selectors can refresh.
            // Under AES-GCM, DATA encrypted with the real key fails GCM auth
            // under the replayed key so the stale generation never accepts
            // DATA and subsequent rotations restore exact reception cleanly.
            // Under AES-CTR (unauthenticated DATA), if DATA is accepted under
            // the replayed key before the next rotation, the bounded rollback
            // guard refuses to overwrite it with the retired companion and the
            // sender pauses safely at the bounded overrun (SRT_KM_S_SECURING).
            set_int(pair.accepted, SRTO_RCVTIMEO, 25);
            std::array<char, 1500> scratch {};
            for (int i = 0; i < 48; ++i) {
                const auto p = make_payload(6, seq++);
                REQUIRE_EQ(srt_sendmsg(pair.caller, p.data(),
                               static_cast<int>(p.size()), -1, 1),
                    static_cast<int>(p.size()));
                (void)srt_recvmsg(pair.accepted, scratch.data(),
                    static_cast<int>(scratch.size()));
                if ((i % 4) == 3) {
                    std::this_thread::sleep_for(std::chrono::milliseconds {5});
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {25});
            while (srt_recvmsg(pair.accepted, scratch.data(),
                       static_cast<int>(scratch.size()))
                > 0) {
            }
            set_int(pair.accepted, SRTO_RCVTIMEO, 3000);
            REQUIRE_EQ(srt_getsockstate(pair.caller), SRTS_CONNECTED);
            REQUIRE_EQ(srt_getsockstate(pair.accepted), SRTS_CONNECTED);

            if (crypto_mode == 2
                || get_int(pair.caller, SRTO_SNDKMSTATE) == SRT_KM_S_SECURED) {
                for (int round = 0; round < 4; ++round) {
                    exchange_exact_payloads(
                        pair.caller, pair.accepted, 7, seq, 8);
                }
            } else {
                REQUIRE_EQ(
                    get_int(pair.caller, SRTO_SNDKMSTATE), SRT_KM_S_SECURING);
            }
            caller_obs.detach();
        }
    }
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
TEST(acp1_kmreq_long_horizon_caller_listener_and_inner_rewrap)
{
    // 1. Live-UDP ACP1 v3 Caller/Listener >= 40 rotations + stale 0x7f05 replay.
    {
        ConnectedPair pair;
        pair.establish("acp1-v3-long-horizon-secret", 2, true, true);
        REQUIRE(get_bool(pair.caller, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        REQUIRE(get_bool(pair.accepted, SRTO_ROBOTWEAX_ACP1_ACTIVE));

        KmWireObserver caller_obs;
        KmWireObserver listener_obs;
        caller_obs.attach(socket_channel(pair.caller));
        listener_obs.attach(socket_channel(pair.accepted));

        std::uint32_t c2l_seq = 1;
        std::uint32_t l2c_seq = 1;
        for (int round = 0; round < 42; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 10, c2l_seq, 8);
            wait_for_key_response(pair.caller, round);
            exchange_exact_payloads(pair.accepted, pair.caller, 11, l2c_seq, 8);
            wait_for_key_response(pair.accepted, round);
        }
        REQUIRE(caller_obs.unique_kmreq_count() >= 38U);
        REQUIRE(listener_obs.unique_kmrsp_count() >= 38U);

        for (int i = 0; i < 3; ++i) {
            caller_obs.inject(caller_obs.kmreq_at(0));
            listener_obs.inject(listener_obs.kmrsp_at(0));
            listener_obs.inject(listener_obs.kmreq_at(0));
            caller_obs.inject(caller_obs.kmrsp_at(0));
        }

        const auto rotations_before = caller_obs.unique_kmreq_count();
        for (int round = 0; round < 6; ++round) {
            exchange_exact_payloads(pair.caller, pair.accepted, 10, c2l_seq, 8);
            exchange_exact_payloads(pair.accepted, pair.caller, 11, l2c_seq, 8);
        }
        REQUIRE(caller_obs.unique_kmreq_count() >= rotations_before + 4U);
        require_clean_km_stats(pair.caller);
        require_clean_km_stats(pair.accepted);

        caller_obs.detach();
        listener_obs.detach();
    }

    // 2. Old inner 0x7f03 KMREQ re-wrapped inside a fresh outer 0x7f05 ACP1
    // ctrl_seq after >= 40 rotations must be rejected by SessionAuthentication's
    // inner counter check without disturbing the active receive key or DATA.
    {
        constexpr std::string_view secret = "acp1-inner-rewrap-secret";
        const Ipv4Endpoint peer {.address = {192, 0, 2, 77}, .port = 14777};
        CryptoSession caller {{
            .passphrase = secret,
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = 8,
            .preannouncement_packets = 2,
        }};
        auto listener = std::make_shared<CryptoSession>(CryptoConfiguration {
            .passphrase = secret,
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = 8,
            .preannouncement_packets = 2,
        });
        REQUIRE_EQ(caller.start_initiator(), Error::none);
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

        auto channel = std::make_shared<DatagramChannel>();
        CapturedOutput output;
        channel->set_send_hook_for_testing(record_runtime_datagram, &output);
        SocketOptions options;
        REQUIRE_EQ(options.set_passphrase(secret), Error::none);
        REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::session_authentication, 1), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::experimental_acp1, 1), Error::none);
        REQUIRE_EQ(options.set(SocketOption::peer_latency_milliseconds, 0),
            Error::none);
        std::uint64_t now = 1'000'000;
        ConnectionRuntime runtime(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = peer,
            .local_socket_id = 200,
            .peer_socket_id = 100,
            .initial_sequence = SequenceNumber {500},
            .flow_window_packets = 256,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .handshake_arrival_microseconds = now,
            .peer_idle_timeout_milliseconds = 5000,
            .crypto = listener,
            .now_function = injected_runtime_now,
            .now_context = &now,
        });

        const auto deliver_bytes = [&](std::span<const std::byte> bytes) {
            const auto decoded = decode_packet(bytes);
            REQUIRE(decoded);
            runtime.process_packet(decoded.packet, peer);
        };

        const auto wrap_acp1_control = [&](std::uint16_t subtype,
                                           std::span<const std::byte> body) {
            std::array<std::byte, 1500> inner {}, outer {};
            const auto enc = encode_packet(
                MutablePacketView {
                    .kind = PacketKind::control,
                    .control =
                        ControlHeader {
                            .type = ControlType::user_defined,
                            .subtype = subtype,
                            .timestamp =
                                PacketTimestamp {
                                    static_cast<std::uint32_t>(now)},
                            .destination_socket_id = 200,
                        },
                    .payload = body,
                },
                inner);
            REQUIRE(enc);
            std::size_t written = 0;
            REQUIRE_EQ(
                caller.session_authentication()->seal_control(
                    std::span {inner}.first(enc.bytes_written), outer, written),
                Error::none);
            return std::vector<std::byte>(outer.begin(),
                outer.begin() + static_cast<std::ptrdiff_t>(written));
        };

        std::uint32_t next_wire_seq = 500;
        std::uint64_t next_pos = 0;
        std::uint32_t next_msg_num = 1;
        std::vector<std::byte> rotation1_inner_km_body;
        std::size_t rotations_completed = 0;

        const auto send_data_and_verify = [&](std::uint32_t tag) {
            constexpr std::size_t kGcmTagSize = 16;
            const auto plain = make_payload(99, tag);
            REQUIRE_EQ(caller.prepare_data_packet(next_pos++), Error::none);
            std::array<std::byte, 64 + kGcmTagSize> sealed_payload {};
            const auto seq = SequenceNumber {next_wire_seq++};
            const auto msg = next_msg_num++;
            DataHeader header {
                .sequence = seq,
                .message_number = msg,
                .boundary = MessageBoundary::solo,
                .in_order = false,
                .encryption_key = caller.active_sender_key(),
                .retransmitted = false,
                .timestamp = PacketTimestamp {static_cast<std::uint32_t>(now)},
                .destination_socket_id = 200,
            };
            EncryptionKey used_key = EncryptionKey::none;
            REQUIRE_EQ(caller.seal(header, std::as_bytes(std::span {plain}),
                           std::span {sealed_payload}.first(plain.size()),
                           std::span {sealed_payload}.subspan(
                               plain.size(), kGcmTagSize),
                           used_key),
                Error::none);
            REQUIRE_EQ(caller.note_data_packet_sent(), Error::none);
            header.encryption_key = used_key;
            std::array<std::byte, 512> wire_buf {};
            const auto enc = encode_packet(
                MutablePacketView {
                    .kind = PacketKind::data,
                    .data = header,
                    .payload = sealed_payload,
                },
                wire_buf);
            REQUIRE(enc);
            deliver_bytes(std::span {wire_buf}.first(enc.bytes_written));
            now += 1000;
            (void)runtime.poll();

            std::array<std::byte, 256> recv_buf {};
            const auto got = runtime.receive_message(recv_buf, false, 0);
            REQUIRE_EQ(got.status, MessageIoStatus::success);
            REQUIRE_EQ(got.bytes, plain.size());
            REQUIRE_EQ(
                std::memcmp(recv_buf.data(), plain.data(), plain.size()), 0);
        };

        const auto drive_rotation_if_pending = [&] {
            if (caller.pending_key_material().empty()) {
                return;
            }
            std::array<std::byte, 256> sealed_km {};
            std::size_t km_len = 0;
            REQUIRE_EQ(caller.session_authentication()->seal(false,
                           caller.pending_key_material(), sealed_km, km_len),
                Error::none);
            const auto km_span = std::span {sealed_km}.first(km_len);
            if (rotation1_inner_km_body.empty()) {
                rotation1_inner_km_body.assign(km_span.begin(), km_span.end());
            }
            (void)take_captured(output);
            const auto req_wire =
                wrap_acp1_control(authenticated_key_request_subtype, km_span);
            deliver_bytes(req_wire);
            now += 1000;
            (void)runtime.poll();
            const auto sent = take_captured(output);
            bool got_rsp = false;
            for (const auto& dgram : sent) {
                const auto outer = decode_packet(dgram);
                if (!outer || outer.packet.kind != PacketKind::control
                    || outer.packet.control.subtype
                        != authenticated_control_subtype) {
                    continue;
                }
                PacketView inner;
                REQUIRE(caller.session_authentication()->open_control(
                    outer.packet, inner));
                if (inner.control.subtype
                    == authenticated_key_response_subtype) {
                    std::span<const std::byte> kmrsp;
                    REQUIRE(caller.session_authentication()->open(
                        true, inner.payload, kmrsp));
                    REQUIRE_EQ(caller.acknowledge_key_material(kmrsp, false),
                        Error::none);
                    got_rsp = true;
                    ++rotations_completed;
                    break;
                }
            }
            REQUIRE(got_rsp);
        };

        // Drive >= 42 rotations with continuous DATA delivery.
        for (std::uint32_t i = 0; i < 420; ++i) {
            send_data_and_verify(i);
            drive_rotation_if_pending();
        }
        REQUIRE(rotations_completed >= 40U);
        REQUIRE(!rotation1_inner_km_body.empty());

        // Wrap the rotation-1 inner 0x7f03 body inside a brand-new outer 0x7f05
        // ACP1 ctrl_seq so outer ACP1 open_control() succeeds, and confirm the
        // inner SessionAuthentication counter check rejects it with zero KMRSP
        // and zero disruption to DATA or subsequent rotations.
        (void)take_captured(output);
        const auto rewrapped = wrap_acp1_control(
            authenticated_key_request_subtype, rotation1_inner_km_body);
        deliver_bytes(rewrapped);
        now += 1000;
        (void)runtime.poll();
        for (const auto& dgram : take_captured(output)) {
            const auto cls = classify_wire_datagram(dgram);
            REQUIRE(!cls.is_kmrsp);
        }
        REQUIRE(!runtime.broken());

        const auto before_rot = rotations_completed;
        for (std::uint32_t i = 360; i < 400; ++i) {
            send_data_and_verify(i);
            drive_rotation_if_pending();
        }
        REQUIRE(rotations_completed >= before_rot + 4U);
        channel->set_send_hook_for_testing(nullptr, nullptr);
    }
}

TEST(acp1_kmreq_long_horizon_rendezvous)
{
    Sockets sockets;
    const auto left = sockets.create();
    const auto right = sockets.create();

    for (const auto s : {left, right}) {
        set_bool(s, SRTO_RENDEZVOUS, true);
        configure_common_crypto(
            s, "acp1-v4-rendezvous-long-horizon", 2, true, true);
    }

    sockaddr_in left_addr {};
    left_addr.sin_family = AF_INET;
    left_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sockaddr_in right_addr = left_addr;
    REQUIRE_EQ(srt_bind(left, reinterpret_cast<sockaddr*>(&left_addr),
                   sizeof(left_addr)),
        0);
    REQUIRE_EQ(srt_bind(right, reinterpret_cast<sockaddr*>(&right_addr),
                   sizeof(right_addr)),
        0);
    int left_sz = sizeof(left_addr), right_sz = sizeof(right_addr);
    REQUIRE_EQ(srt_getsockname(
                   left, reinterpret_cast<sockaddr*>(&left_addr), &left_sz),
        0);
    REQUIRE_EQ(srt_getsockname(
                   right, reinterpret_cast<sockaddr*>(&right_addr), &right_sz),
        0);

    int left_rc = SRT_ERROR, right_rc = SRT_ERROR;
    std::thread t1([&] {
        left_rc = srt_connect(
            left, reinterpret_cast<sockaddr*>(&right_addr), right_sz);
    });
    std::thread t2([&] {
        right_rc = srt_connect(
            right, reinterpret_cast<sockaddr*>(&left_addr), left_sz);
    });
    t1.join();
    t2.join();
    REQUIRE_EQ(left_rc, 0);
    REQUIRE_EQ(right_rc, 0);
    REQUIRE(get_bool(left, SRTO_ROBOTWEAX_ACP1_ACTIVE));
    REQUIRE(get_bool(right, SRTO_ROBOTWEAX_ACP1_ACTIVE));

    KmWireObserver left_obs;
    KmWireObserver right_obs;
    left_obs.attach(socket_channel(left));
    right_obs.attach(socket_channel(right));

    std::uint32_t l2r_seq = 1, r2l_seq = 1;
    for (int round = 0; round < 40; ++round) {
        exchange_exact_payloads(left, right, 20, l2r_seq, 8);
        wait_for_key_response(left, round);
        exchange_exact_payloads(right, left, 21, r2l_seq, 8);
        wait_for_key_response(right, round);
    }
    REQUIRE(left_obs.unique_kmreq_count() >= 36U);
    REQUIRE(right_obs.unique_kmrsp_count() >= 36U);

    for (int i = 0; i < 3; ++i) {
        left_obs.inject(left_obs.kmreq_at(0));
        right_obs.inject(right_obs.kmrsp_at(0));
        right_obs.inject(right_obs.kmreq_at(0));
        left_obs.inject(left_obs.kmrsp_at(0));
    }

    const auto rotations_before = left_obs.unique_kmreq_count();
    for (int round = 0; round < 6; ++round) {
        exchange_exact_payloads(left, right, 20, l2r_seq, 8);
        wait_for_key_response(left, round);
        exchange_exact_payloads(right, left, 21, r2l_seq, 8);
        wait_for_key_response(right, round);
    }
    REQUIRE(left_obs.unique_kmreq_count() >= rotations_before + 4U);
    require_clean_km_stats(left);
    require_clean_km_stats(right);

    left_obs.detach();
    right_obs.detach();
}

TEST(acp1_kmreq_long_horizon_groups_broadcast_and_backup)
{
    for (const SRT_GROUP_TYPE type : {SRT_GTYPE_BROADCAST, SRT_GTYPE_BACKUP}) {
        Sockets sockets;
        const auto listener = sockets.create();
        const auto caller_group = sockets.own(srt_create_group(type));
        set_bool(listener, SRTO_GROUPCONNECT, true);
        configure_common_crypto(
            listener, "acp1-v5-group-long-horizon", 2, true, true);
        configure_common_crypto(
            caller_group, "acp1-v5-group-long-horizon", 2, true, true);

        sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&addr),
                       sizeof(addr)),
            0);
        int size = sizeof(addr);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&addr), &size),
            0);
        REQUIRE_EQ(srt_listen(listener, 8), 0);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread accept_thread([&] {
            accepted_group = srt_accept(listener, nullptr, nullptr);
        });

        auto ep1 = srt_prepare_endpoint(
            nullptr, reinterpret_cast<const sockaddr*>(&addr), size);
        REQUIRE(srt_connect_group(caller_group, &ep1, 1) != SRT_ERROR);
        accept_thread.join();
        REQUIRE(accepted_group != SRT_INVALID_SOCK);
        sockets.handles.push_back(accepted_group);

        auto ep2 = srt_prepare_endpoint(
            nullptr, reinterpret_cast<const sockaddr*>(&addr), size);
        REQUIRE(srt_connect_group(caller_group, &ep2, 1) != SRT_ERROR);
        wait_socket_connected(ep1.id);
        wait_socket_connected(ep2.id);
        REQUIRE(get_bool(caller_group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        REQUIRE(get_bool(accepted_group, SRTO_ROBOTWEAX_ACP1_ACTIVE));

        KmWireObserver m1_obs;
        KmWireObserver m2_obs;
        m1_obs.attach(socket_channel(ep1.id));
        m2_obs.attach(socket_channel(ep2.id));

        std::uint32_t seq = 1;
        for (int round = 0; round < 40; ++round) {
            exchange_exact_payloads(caller_group, accepted_group, 30, seq, 8);
            wait_for_key_response(ep1.id, round);
            wait_for_key_response(ep2.id, round);
        }
        auto& active_obs =
            m1_obs.unique_kmreq_count() >= m2_obs.unique_kmreq_count() ? m1_obs
                                                                       : m2_obs;
        auto& other_obs = (&active_obs == &m1_obs) ? m2_obs : m1_obs;
        REQUIRE(active_obs.unique_kmreq_count() >= 36U);

        // 1. Same-member long-horizon replay on the active member.
        const auto active_stale_kmreq = active_obs.kmreq_at(0);
        for (int i = 0; i < 3; ++i) {
            active_obs.inject(active_stale_kmreq);
        }

        // 2. Cross-member replay: re-target the active member's captured
        // 0x7f05 KMREQ to the other member's peer socket ID (proving
        // per-member key/counter isolation).
        if (other_obs.unique_kmreq_count() > 0) {
            auto cross = active_stale_kmreq;
            const auto other_dst_id =
                classify_wire_datagram(other_obs.kmreq_at(0).bytes)
                    .destination_socket_id;
            if (cross.bytes.size() >= 16) {
                cross.bytes[12] =
                    static_cast<std::byte>((other_dst_id >> 24) & 0xffU);
                cross.bytes[13] =
                    static_cast<std::byte>((other_dst_id >> 16) & 0xffU);
                cross.bytes[14] =
                    static_cast<std::byte>((other_dst_id >> 8) & 0xffU);
                cross.bytes[15] = static_cast<std::byte>(other_dst_id & 0xffU);
            }
            cross.peer = other_obs.kmreq_at(0).peer;
            other_obs.inject(cross);
        }

        const auto rotations_before = active_obs.unique_kmreq_count();
        for (int round = 0; round < 6; ++round) {
            exchange_exact_payloads(caller_group, accepted_group, 30, seq, 8);
            wait_for_key_response(ep1.id, round);
            wait_for_key_response(ep2.id, round);
        }
        REQUIRE(active_obs.unique_kmreq_count() >= rotations_before + 4U);
        require_clean_km_stats(ep1.id);
        require_clean_km_stats(ep2.id);

        m1_obs.detach();
        m2_obs.detach();
    }
}

TEST(acp1_kmreq_long_horizon_group_rendezvous)
{
    Sockets sockets;
    const auto left_group = sockets.own(srt_create_group(SRT_GTYPE_BROADCAST));
    const auto right_group = sockets.own(srt_create_group(SRT_GTYPE_BROADCAST));

    for (const auto g : {left_group, right_group}) {
        configure_common_crypto(
            g, "acp1-v6-group-rendezvous-long-horizon", 2, true, true);
        set_bool(g, SRTO_RENDEZVOUS, true);
    }

    // Reserve two distinct loopback ports and release them for group rendezvous.
    std::array<sockaddr_in, 2> addrs {};
    {
        Sockets reservations;
        for (int i = 0; i < 2; ++i) {
            const auto s = reservations.create();
            addrs[i].sin_family = AF_INET;
            addrs[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(srt_bind(s, reinterpret_cast<sockaddr*>(&addrs[i]),
                           sizeof(addrs[i])),
                0);
            int sz = sizeof(addrs[i]);
            REQUIRE_EQ(
                srt_getsockname(s, reinterpret_cast<sockaddr*>(&addrs[i]), &sz),
                0);
        }
        REQUIRE(addrs[0].sin_port != addrs[1].sin_port);
    }

    auto ep_left =
        srt_prepare_endpoint(reinterpret_cast<const sockaddr*>(&addrs[0]),
            reinterpret_cast<const sockaddr*>(&addrs[1]), sizeof(addrs[0]));
    auto ep_right =
        srt_prepare_endpoint(reinterpret_cast<const sockaddr*>(&addrs[1]),
            reinterpret_cast<const sockaddr*>(&addrs[0]), sizeof(addrs[1]));

    int rc_left = SRT_ERROR, rc_right = SRT_ERROR;
    std::thread t1([&] {
        rc_left = srt_connect_group(left_group, &ep_left, 1);
    });
    std::thread t2([&] {
        rc_right = srt_connect_group(right_group, &ep_right, 1);
    });
    t1.join();
    t2.join();
    REQUIRE(rc_left != SRT_ERROR);
    REQUIRE(rc_right != SRT_ERROR);
    wait_socket_connected(ep_left.id);
    wait_socket_connected(ep_right.id);
    REQUIRE(get_bool(left_group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
    REQUIRE(get_bool(right_group, SRTO_ROBOTWEAX_ACP1_ACTIVE));

    KmWireObserver left_obs;
    KmWireObserver right_obs;
    left_obs.attach(socket_channel(ep_left.id));
    right_obs.attach(socket_channel(ep_right.id));

    std::uint32_t seq = 1;
    for (int round = 0; round < 40; ++round) {
        exchange_exact_payloads(left_group, right_group, 40, seq, 8);
        wait_for_key_response(ep_left.id, round);
    }
    REQUIRE(left_obs.unique_kmreq_count() >= 36U);
    REQUIRE(right_obs.unique_kmrsp_count() >= 36U);

    for (int i = 0; i < 3; ++i) {
        left_obs.inject(left_obs.kmreq_at(0));
        right_obs.inject(right_obs.kmrsp_at(0));
    }

    const auto rotations_before = left_obs.unique_kmreq_count();
    for (int round = 0; round < 6; ++round) {
        exchange_exact_payloads(left_group, right_group, 40, seq, 8);
        wait_for_key_response(ep_left.id, round);
    }
    REQUIRE(left_obs.unique_kmreq_count() >= rotations_before + 4U);
    require_clean_km_stats(ep_left.id);
    require_clean_km_stats(ep_right.id);

    left_obs.detach();
    right_obs.detach();
}
#endif
