// SPDX-License-Identifier: MIT
#include "test.hpp"

#include "compat/group_prepared_admission.hpp"
#include "compat/group_registry.hpp"
#include "compat/peer_authentication_handshake.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "peer_authentication.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace {

using robotweax::srt::ConnectionRole;
using robotweax::srt::CryptoConfiguration;
using robotweax::srt::CryptoMode;
using robotweax::srt::CryptoSession;
using robotweax::srt::default_crypto_provider;
using robotweax::srt::Error;
using robotweax::srt::GroupMembership;
using robotweax::srt::GroupType;
using robotweax::srt::HandshakeMachine;
using robotweax::srt::IpEndpoint;
using robotweax::srt::PacketTimestamp;
using robotweax::srt::PeerAuthenticationMode;
using robotweax::srt::SequenceNumber;
using robotweax::srt::SocketOption;
using robotweax::srt::SocketOptions;
using robotweax::srt::UdpIoResult;
using robotweax::srt::compat::ConnectionRuntime;
using robotweax::srt::compat::DatagramChannel;
using robotweax::srt::compat::GroupRegistry;
using robotweax::srt::compat::PeerAuthenticationHandshake;
using robotweax::srt::compat::SocketRegistry;
namespace pa = robotweax::srt::peer_authentication;

struct SrtSessionGuard {
    SrtSessionGuard()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~SrtSessionGuard()
    {
        (void)srt_cleanup();
    }
};

struct SocketCloser {
    SRTSOCKET handle = SRT_INVALID_SOCK;
    ~SocketCloser()
    {
        if (handle != SRT_INVALID_SOCK) {
            (void)srt_close(handle);
        }
    }
};

struct WatchCloser {
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch = nullptr;
    ~WatchCloser()
    {
        if (watch != nullptr) {
            robotweax_srt_group_admission_watch_release_v1(watch);
        }
    }
};

struct PreparedCloser {
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member = nullptr;
    ~PreparedCloser()
    {
        if (member != nullptr) {
            robotweax_srt_group_admission_release_v1(member);
        }
    }
};

struct KeyPair {
    std::array<std::byte, 32> scalar {};
    std::array<std::byte, 64> pub {};
    std::array<std::byte, 32> key_id {};
};

KeyPair make_keypair(std::uint8_t seed)
{
    KeyPair kp;
    for (std::size_t i = 0; i < kp.scalar.size(); ++i) {
        kp.scalar[i] =
            static_cast<std::byte>(((seed * 37U) + i * 13U + 1U) & 0xffU);
    }
    kp.scalar[0] &= std::byte {0x7f};
    kp.scalar[31] |= std::byte {0x01};
    std::unique_ptr<robotweax::srt::P256Key> key;
    const auto err = default_crypto_provider().import_p256_key(kp.scalar, key);
    SKIP_UNLESS(err != Error::unsupported,
        "P-256 provider not implemented on this backend");
    REQUIRE_EQ(err, Error::none);
    REQUIRE_EQ(key->public_key(kp.pub), Error::none);
    REQUIRE_EQ(
        default_crypto_provider().sha256(kp.pub, kp.key_id), Error::none);
    return kp;
}

sockaddr_in loopback_address(std::uint16_t port = 0)
{
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    return address;
}

sockaddr_in bound_address(SRTSOCKET socket)
{
    sockaddr_in address {};
    int length = static_cast<int>(sizeof(address));
    REQUIRE_EQ(
        srt_getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length),
        0);
    return address;
}

void configure_peer_auth_handle(SRTSOCKET handle, const KeyPair& local_key,
    std::span<const std::byte> trusted_keys, bool passwordless,
    bool enable_group_connect = false, int latency_ms = 20,
    int payload_size = 0)
{
    const int required = 1;
    const int gcm = 2;
    const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                  : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
    if (enable_group_connect) {
        REQUIRE_EQ(srt_setsockflag(
                       handle, SRTO_GROUPCONNECT, &required, sizeof(required)),
            0);
    }
    if (payload_size > 0) {
        REQUIRE_EQ(srt_setsockflag(handle, SRTO_PAYLOADSIZE, &payload_size,
                       sizeof(payload_size)),
            0);
    }
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(
        srt_setsockflag(handle, SRTO_LATENCY, &latency_ms, sizeof(latency_ms)),
        0);
    if (!passwordless) {
        constexpr std::string_view pass = "m2-group-bound-test-passphrase";
        REQUIRE_EQ(srt_setsockflag(handle, SRTO_PASSPHRASE, pass.data(),
                       static_cast<int>(pass.size())),
            0);
        REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_SESSIONAUTH,
                       &required, sizeof(required)),
            0);
    }
    REQUIRE_EQ(srt_setsockflag(
                   handle, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode, sizeof(mode)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
            local_key.scalar.data(), static_cast<int>(local_key.scalar.size())),
        0);
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   trusted_keys.data(), static_cast<int>(trusted_keys.size())),
        0);
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        0);
}

bool wait_for_condition(std::chrono::milliseconds timeout, auto&& predicate)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    return predicate();
}

int recv_expected_message(
    SRTSOCKET handle, std::string& out, std::chrono::milliseconds timeout)
{
    const int rcv_timeout = 20;
    (void)srt_setsockflag(handle, SRTO_RCVTIMEO, &rcv_timeout,
        static_cast<int>(sizeof(rcv_timeout)));
    std::array<char, 2048> buffer {};
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        const int n = srt_recvmsg2(
            handle, buffer.data(), static_cast<int>(buffer.size()), &ctrl);
        if (n > 0) {
            out.assign(buffer.data(), static_cast<std::size_t>(n));
            return n;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    return SRT_ERROR;
}

int domain_listen_callback(
    void*, SRTSOCKET child, int, const sockaddr*, const char*)
{
    const std::uint64_t domain = 1U;
    int group_type = SRT_GTYPE_UNDEFINED;
    int gtype_len = static_cast<int>(sizeof(group_type));
    if (srt_getsockflag(child, SRTO_GROUPTYPE, &group_type, &gtype_len) == 0
        && group_type != SRT_GTYPE_UNDEFINED) {
        if (srt_setsockflag(
                child, SRTO_ROBOTWEAX_GROUPDOMAIN, &domain, sizeof(domain))
            != 0) {
            return SRT_ERROR;
        }
    }
    return 0;
}

struct DeferredCallbackConfig {
    std::uint64_t next_ticket_id = 100U;
    std::uint64_t ttl_ns = 5'000'000'000ULL;
    std::atomic<int> calls {0};
    std::atomic<int> defer_after {0};
};

int deferred_listen_callback(
    void* opaque, SRTSOCKET child, int, const sockaddr*, const char*)
{
    auto* cfg = static_cast<DeferredCallbackConfig*>(opaque);
    const int idx = cfg->calls.fetch_add(1, std::memory_order_relaxed);
    const std::uint64_t domain = 1U;
    if (srt_setsockflag(
            child, SRTO_ROBOTWEAX_GROUPDOMAIN, &domain, sizeof(domain))
        != 0) {
        return SRT_ERROR;
    }
    if (idx < cfg->defer_after.load(std::memory_order_acquire)) {
        ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1 sel {};
        sel.defer = 0U;
        if (robotweax_srt_group_admission_select_v1(child, &sel, sizeof(sel))
            != ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
            return SRT_ERROR;
        }
        return 0;
    }
    ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1 sel {};
    sel.relay_ticket_id = cfg->next_ticket_id + static_cast<std::uint64_t>(idx);
    sel.relay_ticket_deadline_ns =
        robotweax_srt_group_admission_now_ns_v1() + cfg->ttl_ns;
    sel.defer = 1U;
    if (robotweax_srt_group_admission_select_v1(child, &sel, sizeof(sel))
        != ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
        return SRT_ERROR;
    }
    return 0;
}

} // namespace

TEST(m2_group_bound_option_validation_and_timeout_bounds)
{
    SrtSessionGuard guard;
    SocketCloser sock {srt_create_socket()};
    SocketCloser bcast {srt_create_group(SRT_GTYPE_BROADCAST)};
    SocketCloser backup {srt_create_group(SRT_GTYPE_BACKUP)};
    SocketCloser mcast {srt_create_group(ROBOTWEAX_SRT_GTYPE_MULTICAST)};
    REQUIRE(sock.handle != SRT_INVALID_SOCK);
    REQUIRE(bcast.handle != SRT_INVALID_SOCK);
    REQUIRE(backup.handle != SRT_INVALID_SOCK);
    REQUIRE(mcast.handle != SRT_INVALID_SOCK);

    // Default commit timeout is 30,000 ms; bounds are [1,000, 30,000].
    for (const SRTSOCKET h : {sock.handle, bcast.handle, backup.handle}) {
        int value = 0;
        int len = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(
                       h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT, &value, &len),
            0);
        REQUIRE_EQ(value, 30'000);
        const int too_low = 999;
        const int too_high = 30'001;
        const int min_ok = 1'000;
        const int max_ok = 30'000;
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &too_low, sizeof(too_low)),
            SRT_ERROR);
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &too_high, sizeof(too_high)),
            SRT_ERROR);
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &min_ok, sizeof(min_ok)),
            0);
        len = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(
                       h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT, &value, &len),
            0);
        REQUIRE_EQ(value, 1'000);
        REQUIRE_EQ(srt_setsockflag(h, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
                       &max_ok, sizeof(max_ok)),
            0);
    }

    // Forbidden on multicast groups.
    const int valid_timeout = 5'000;
    REQUIRE_EQ(
        srt_setsockflag(mcast.handle, SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT,
            &valid_timeout, sizeof(valid_timeout)),
        SRT_ERROR);

    // Broadcast/Backup groups accept PEERAUTH options, reject COMPAT_NO_ACP1.
    const auto kp_a = make_keypair(1);
    const auto kp_b = make_keypair(2);
    configure_peer_auth_handle(bcast.handle, kp_a, kp_b.pub, false);
    configure_peer_auth_handle(backup.handle, kp_a, kp_b.pub, true);
    const int on = 1;
    REQUIRE_EQ(srt_setsockflag(bcast.handle,
                   SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &on, sizeof(on)),
        SRT_ERROR);
    REQUIRE_EQ(srt_setsockflag(backup.handle,
                   SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &on, sizeof(on)),
        SRT_ERROR);

    // Deferred admission C API argument validation.
    ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1 sel {};
    REQUIRE_EQ(
        robotweax_srt_group_admission_select_v1(sock.handle, &sel, sizeof(sel)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   sock.handle, nullptr, nullptr),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(nullptr),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_cancel_v1(nullptr),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);
    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(nullptr, 0),
        ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID);

    // Watch requires listen_callback and GROUPCONNECT=1 at srt_listen().
    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   sock.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE(watch.watch != nullptr);
    const auto addr = loopback_address();
    REQUIRE_EQ(srt_bind(sock.handle, reinterpret_cast<const sockaddr*>(&addr),
                   sizeof(addr)),
        0);
    // Missing GROUPCONNECT & listen_callback -> srt_listen must fail.
    REQUIRE_EQ(srt_listen(sock.handle, 4), SRT_ERROR);
}

TEST(m2_group_bound_broadcast_and_backup_hybrid_and_passwordless_e2e)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(10);
    const auto listener_kp = make_keypair(11);

    struct ModeCase {
        SRT_GROUP_TYPE group_type;
        bool passwordless;
    };
    const std::array<ModeCase, 4> cases {{
        {SRT_GTYPE_BROADCAST, false},
        {SRT_GTYPE_BROADCAST, true},
        {SRT_GTYPE_BACKUP, false},
        {SRT_GTYPE_BACKUP, true},
    }};

    for (const auto& c : cases) {
        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_kp.pub, c.passwordless, true);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
        const auto listen_addr = bound_address(listener.handle);

        SocketCloser caller_group {srt_create_group(c.group_type)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, c.passwordless);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });

        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        ep.weight = 100;
        const int connected = srt_connect_group(caller_group.handle, &ep, 1);
        acceptor.join();
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(connected != SRT_ERROR);
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        // Verify PEERAUTH_PEER (64 B) and ACP1_ACTIVE == 1 on BOTH groups.
        std::array<std::byte, 64> caller_seen_peer {};
        int len = static_cast<int>(caller_seen_peer.size());
        REQUIRE_EQ(
            srt_getsockflag(caller_group.handle, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                caller_seen_peer.data(), &len),
            0);
        REQUIRE_EQ(len, 64);
        REQUIRE_EQ(caller_seen_peer, listener_kp.pub);

        std::array<std::byte, 64> listener_seen_peer {};
        len = static_cast<int>(listener_seen_peer.size());
        REQUIRE_EQ(srt_getsockflag(accepted_group, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       listener_seen_peer.data(), &len),
            0);
        REQUIRE_EQ(len, 64);
        REQUIRE_EQ(listener_seen_peer, caller_kp.pub);

        int acp1_caller = 0;
        len = static_cast<int>(sizeof(acp1_caller));
        REQUIRE_EQ(srt_getsockflag(caller_group.handle,
                       SRTO_ROBOTWEAX_ACP1_ACTIVE, &acp1_caller, &len),
            0);
        REQUIRE_EQ(acp1_caller, 1);

        int acp1_listener = 0;
        len = static_cast<int>(sizeof(acp1_listener));
        REQUIRE_EQ(srt_getsockflag(accepted_group, SRTO_ROBOTWEAX_ACP1_ACTIVE,
                       &acp1_listener, &len),
            0);
        REQUIRE_EQ(acp1_listener, 1);

        // Bidirectional payload delivery.
        const std::string forward_msg = "caller-to-listener-group-bound";
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, forward_msg.data(),
                       static_cast<int>(forward_msg.size()), &ctrl),
            static_cast<int>(forward_msg.size()));
        std::string received;
        REQUIRE_EQ(recv_expected_message(accepted_group, received,
                       std::chrono::milliseconds {1500}),
            static_cast<int>(forward_msg.size()));
        REQUIRE_EQ(received, forward_msg);

        const std::string reverse_msg = "listener-to-caller-group-bound";
        ctrl = srt_msgctrl_default;
        REQUIRE_EQ(srt_sendmsg2(accepted_group, reverse_msg.data(),
                       static_cast<int>(reverse_msg.size()), &ctrl),
            static_cast<int>(reverse_msg.size()));
        received.clear();
        REQUIRE_EQ(recv_expected_message(caller_group.handle, received,
                       std::chrono::milliseconds {1500}),
            static_cast<int>(reverse_msg.size()));
        REQUIRE_EQ(received, reverse_msg);
    }
}

TEST(m2_group_bound_mixed_listener_and_cross_rejection)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(20);
    const auto listener_kp = make_keypair(21);
    const auto rogue_kp = make_keypair(22);

    // Mixed listener: SRTO_GROUPCONNECT=1 + PEERAUTH REQUIRED (HYBRID_PSK).
    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, domain_listen_callback, nullptr),
        0);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    // 1. Unicast 0x01 caller connects to mixed listener cleanly.
    SocketCloser unicast_caller {srt_create_socket()};
    REQUIRE(unicast_caller.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        unicast_caller.handle, caller_kp, listener_kp.pub, false, false);
    SRTSOCKET accepted_unicast = SRT_INVALID_SOCK;
    std::thread accept_u([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        accepted_unicast = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });
    REQUIRE_EQ(srt_connect(unicast_caller.handle,
                   reinterpret_cast<const sockaddr*>(&listen_addr),
                   sizeof(listen_addr)),
        0);
    accept_u.join();
    SocketCloser accepted_u_guard {accepted_unicast};
    REQUIRE(accepted_unicast != SRT_INVALID_SOCK);
    const std::string umsg = "mixed-listener-unicast-0x01";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(unicast_caller.handle, umsg.data(),
                   static_cast<int>(umsg.size()), &ctrl),
        static_cast<int>(umsg.size()));
    std::string recv_buf;
    REQUIRE_EQ(recv_expected_message(accepted_unicast, recv_buf,
                   std::chrono::milliseconds {1500}),
        static_cast<int>(umsg.size()));
    REQUIRE_EQ(recv_buf, umsg);

    // 2. GROUP_BOUND 0x05 Broadcast caller connects to the SAME listener.
    SocketCloser group_caller {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(group_caller.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        group_caller.handle, caller_kp, listener_kp.pub, false, false);
    SRTSOCKET accepted_group = SRT_INVALID_SOCK;
    std::thread accept_g([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        accepted_group = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });
    SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    REQUIRE(srt_connect_group(group_caller.handle, &ep, 1) != SRT_ERROR);
    accept_g.join();
    SocketCloser accepted_g_guard {accepted_group};
    REQUIRE(accepted_group != SRT_INVALID_SOCK);
    const std::string gmsg = "mixed-listener-group-0x05";
    ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(group_caller.handle, gmsg.data(),
                   static_cast<int>(gmsg.size()), &ctrl),
        static_cast<int>(gmsg.size()));
    recv_buf.clear();
    REQUIRE_EQ(recv_expected_message(
                   accepted_group, recv_buf, std::chrono::milliseconds {1500}),
        static_cast<int>(gmsg.size()));
    REQUIRE_EQ(recv_buf, gmsg);

    // 3. In-process cross-rejection: unpinned key offering 0x05 MUST NOT invoke
    //    group_membership_negotiator, and 0x05 vs 0x01 mismatch is rejected.
    SocketOptions caller_opts;
    REQUIRE_EQ(
        caller_opts.set_passphrase("cross-reject-passphrase"), Error::none);
    REQUIRE_EQ(caller_opts.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(
        caller_opts.set(SocketOption::session_authentication, 1), Error::none);
    REQUIRE_EQ(
        caller_opts.set_peer_authentication_key(rogue_kp.scalar), Error::none);
    REQUIRE_EQ(caller_opts.set_peer_authentication_trusted(listener_kp.pub),
        Error::none);
    REQUIRE_EQ(caller_opts.set(SocketOption::peer_authentication_policy, 1),
        Error::none);

    SocketOptions listener_opts;
    REQUIRE_EQ(
        listener_opts.set_passphrase("cross-reject-passphrase"), Error::none);
    REQUIRE_EQ(listener_opts.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(listener_opts.set(SocketOption::session_authentication, 1),
        Error::none);
    REQUIRE_EQ(listener_opts.set_peer_authentication_key(listener_kp.scalar),
        Error::none);
    REQUIRE_EQ(listener_opts.set_peer_authentication_trusted(caller_kp.pub),
        Error::none);
    REQUIRE_EQ(listener_opts.set(SocketOption::peer_authentication_policy, 1),
        Error::none);

    HandshakeMachine::Configuration c_cfg {};
    c_cfg.role = ConnectionRole::caller;
    c_cfg.local_socket_id = 0x1001U;
    c_cfg.initial_sequence = SequenceNumber {100U};
    c_cfg.extension_parameters = caller_opts.handshake_parameters();
    c_cfg.minimum_peer_srt_version = 0x010000U;
    c_cfg.has_group_membership = true;
    c_cfg.group_membership = {
        .group_id = 0x4000'0001U,
        .type = GroupType::broadcast,
        .flags = 0U,
        .weight = 10U,
    };

    bool negotiator_called = false;
    HandshakeMachine::Configuration l_cfg {};
    l_cfg.role = ConnectionRole::listener;
    l_cfg.local_socket_id = 0x2001U;
    l_cfg.initial_sequence = SequenceNumber {200U};
    l_cfg.extension_parameters = listener_opts.handshake_parameters();
    l_cfg.minimum_peer_srt_version = 0x010000U;
    l_cfg.cookie_generator =
        +[](const robotweax::srt::Handshake&, void*) noexcept {
            return 0x1234'5678U;
        };
    l_cfg.group_membership_negotiator =
        [](const GroupMembership&, GroupMembership&, void* ctx) noexcept {
            *static_cast<bool*>(ctx) = true;
            return true;
        };
    l_cfg.group_membership_context = &negotiator_called;

    PeerAuthenticationHandshake caller_hs(c_cfg, caller_opts,
        default_crypto_provider(), std::nullopt, std::nullopt,
        pa::Admission::Ag1Mode::proof_only_join, true, false);
    PeerAuthenticationHandshake listener_hs(l_cfg, listener_opts,
        default_crypto_provider(), std::nullopt, std::nullopt,
        pa::Admission::Ag1Mode::proof_only_join, true, false);
    const auto now = std::chrono::steady_clock::now();
    const auto deadline = now + std::chrono::seconds {2};
    auto c_res = caller_hs.start(now, deadline);
    REQUIRE(!c_res.failed);
    REQUIRE_EQ(c_res.size, 1U);
    auto l_res = listener_hs.start(now, deadline);
    REQUIRE(!l_res.failed);
    l_res = listener_hs.receive(c_res.outgoing[0].view(), now);
    REQUIRE(!l_res.failed);
    REQUIRE_EQ(l_res.size, 1U); // Induction response
    c_res = caller_hs.receive(l_res.outgoing[0].view(), now);
    REQUIRE(!c_res.failed);
    REQUIRE_EQ(c_res.size, 1U); // M1 Conclusion carrying rogue key ID + 0x05
    l_res = listener_hs.receive(c_res.outgoing[0].view(), now);
    REQUIRE(l_res.failed);
    REQUIRE(!negotiator_called);

    // 4. Refresh rate < 2^20 rejected on GROUP_BOUND group connect.
    SocketCloser low_refresh_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(low_refresh_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        low_refresh_group.handle, caller_kp, listener_kp.pub, false);
    const int low_refresh = 65'536;
    const int low_preann = 1'024;
    REQUIRE_EQ(srt_setsockflag(low_refresh_group.handle, SRTO_KMPREANNOUNCE,
                   &low_preann, sizeof(low_preann)),
        0);
    REQUIRE_EQ(srt_setsockflag(low_refresh_group.handle, SRTO_KMREFRESHRATE,
                   &low_refresh, sizeof(low_refresh)),
        0);
    SRT_SOCKGROUPCONFIG bad_ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    REQUIRE_EQ(
        srt_connect_group(low_refresh_group.handle, &bad_ep, 1), SRT_ERROR);
}

TEST(m2_group_bound_same_principal_join_invariant)
{
    SrtSessionGuard guard;
    const auto key_a = make_keypair(30);
    const auto key_b = make_keypair(31);
    const auto listener_kp = make_keypair(32);

    std::array<std::byte, 128> trusted_both {};
    std::copy(key_a.pub.begin(), key_a.pub.end(), trusted_both.begin());
    std::copy(key_b.pub.begin(), key_b.pub.end(), trusted_both.begin() + 64);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, trusted_both, false, true);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, key_a, listener_kp.pub, false);

    SRTSOCKET mirror = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        sockaddr_storage peer {};
        int peer_len = static_cast<int>(sizeof(peer));
        mirror = srt_accept(
            listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    });

    // Member 1 creates mirror bound to key_a.key_id.
    SRT_SOCKGROUPCONFIG ep1 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep1.weight = 10;
    REQUIRE(srt_connect_group(caller_group.handle, &ep1, 1) != SRT_ERROR);
    acceptor.join();
    SocketCloser mirror_guard {mirror};
    REQUIRE(mirror != SRT_INVALID_SOCK);

    // Member 2 with the SAME key_a joins the SAME mirror cleanly.
    SRT_SOCKGROUPCONFIG ep2 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep2.weight = 20;
    REQUIRE(srt_connect_group(caller_group.handle, &ep2, 1) != SRT_ERROR);

    REQUIRE(wait_for_condition(std::chrono::milliseconds {1500}, [&] {
        std::array<SRT_SOCKGROUPDATA, 4> rows {};
        size_t count = rows.size();
        return srt_group_data(mirror, rows.data(), &count) == 2
            && rows[0].sockstate == SRTS_CONNECTED
            && rows[1].sockstate == SRTS_CONNECTED;
    }));

    // Verify GroupRegistry rejects a JOIN onto the same mirror from key_b!
    std::uint32_t current_seq = 0U;
    {
        const auto mirror_rec = GroupRegistry::instance().find(mirror);
        REQUIRE(mirror_rec != nullptr);
        std::lock_guard lock(mirror_rec->mutex);
        current_seq = mirror_rec->next_receive_sequence;
    }
    GroupRegistry::MirrorDescription rejected_desc {};
    GroupRegistry::MirrorExtensions wrong_principal {
        .peer_auth_group_bound = true,
        .peer_auth_key_id = key_b.key_id,
    };
    REQUIRE(!GroupRegistry::instance().prepare_mirror(listener.handle,
        caller_group.handle, SRT_GTYPE_BROADCAST, current_seq, rejected_desc,
        0U, wrong_principal));

    // And same principal succeeds in prepare_mirror.
    GroupRegistry::MirrorDescription same_desc {};
    GroupRegistry::MirrorExtensions same_principal {
        .peer_auth_group_bound = true,
        .peer_auth_key_id = key_a.key_id,
    };
    REQUIRE(GroupRegistry::instance().prepare_mirror(listener.handle,
        caller_group.handle, SRT_GTYPE_BROADCAST, current_seq, same_desc, 0U,
        same_principal));
    REQUIRE_EQ(same_desc.group, mirror);
    REQUIRE(!same_desc.created);
}

TEST(m2_group_bound_deferred_admission_hold_commit_and_ended)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(40);
    const auto listener_kp = make_keypair(41);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);

    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   listener.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE(watch.watch != nullptr);
#ifndef _WIN32
    REQUIRE(poll_fd >= 0);
#endif

    DeferredCallbackConfig cb_cfg;
    cb_cfg.next_ticket_id = 42U;
    cb_cfg.ttl_ns = 5'000'000'000ULL;
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, deferred_listen_callback, &cb_cfg),
        0);

    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, caller_kp, listener_kp.pub, false);

    SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep.weight = 50;
    const int member_sock = srt_connect_group(caller_group.handle, &ep, 1);
    REQUIRE(member_sock != SRT_ERROR);

    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    PreparedCloser prepared;
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                   watch.watch, &prepared.member, &snap, sizeof(snap)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE(prepared.member != nullptr);
    REQUIRE_EQ(snap.relay_ticket_id, 42ULL);
    REQUIRE_EQ(snap.agreed_flags, std::uint8_t {0x05});
    REQUIRE_EQ(snap.first_member, std::uint8_t {1});
    REQUIRE_EQ(
        snap.group_type, static_cast<std::uint32_t>(SRT_GTYPE_BROADCAST));
    REQUIRE_EQ(snap.weight, std::uint16_t {50});
    REQUIRE(
        std::memcmp(snap.verified_key_id, caller_kp.key_id.data(), 32) == 0);
    REQUIRE(std::memcmp(snap.verified_peer_public_key, caller_kp.pub.data(), 64)
        == 0);

    // Pre-commit hold: mirror has 0 visible members and caller stays uncommitted.
    std::array<SRT_SOCKGROUPDATA, 4> rows {};
    size_t count = rows.size();
    REQUIRE_EQ(
        srt_group_data(snap.listener_group_socket, rows.data(), &count), 0);
    REQUIRE_EQ(count, 0U);

    // Caller sends pre-commit DATA: listener drops it before decryption and
    // emits zero ACKs, so caller remains uncommitted.
    const std::string pre_msg = "pre-commit-dropped-payload";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller_group.handle, pre_msg.data(),
                   static_cast<int>(pre_msg.size()), &ctrl),
        static_cast<int>(pre_msg.size()));
    std::this_thread::sleep_for(std::chrono::milliseconds {80});

    const auto caller_rec = SocketRegistry::instance().find(member_sock);
    REQUIRE(caller_rec != nullptr);
    std::shared_ptr<ConnectionRuntime> caller_rt;
    {
        std::lock_guard lock(caller_rec->mutex);
        caller_rt = caller_rec->runtime;
    }
    REQUIRE(caller_rt != nullptr);
    REQUIRE(!caller_rt->caller_committed());

    const auto listener_rec =
        SocketRegistry::instance().find(snap.member_socket);
    REQUIRE(listener_rec != nullptr);
    std::shared_ptr<ConnectionRuntime> listener_rt;
    {
        std::lock_guard lock(listener_rec->mutex);
        listener_rt = listener_rec->runtime;
    }
    REQUIRE(listener_rt != nullptr);
    REQUIRE(!listener_rt->has_received_data());
    REQUIRE_EQ(listener_rt->statistics(false, false)
                   .total.receiver_undecryptable.packets,
        0U);

    // No ended events while pending.
    ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                   watch.watch, &ended, sizeof(ended)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);

    // Commit member -> mirror opens, member becomes visible, commit ACK flows.
    SocketCloser mirror_guard {snap.listener_group_socket};
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
        ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED);

    REQUIRE(wait_for_condition(std::chrono::milliseconds {1500}, [&] {
        return caller_rt->caller_committed();
    }));

    count = rows.size();
    REQUIRE_EQ(
        srt_group_data(snap.listener_group_socket, rows.data(), &count), 1);
    REQUIRE_EQ(rows[0].sockstate, SRTS_CONNECTED);

    // Post-commit payload arrives cleanly (if the caller retransmitted pre_msg
    // after commit, drain it and confirm post_msg arrives intact).
    const std::string post_msg = "post-commit-delivered-payload";
    ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller_group.handle, post_msg.data(),
                   static_cast<int>(post_msg.size()), &ctrl),
        static_cast<int>(post_msg.size()));
    std::string received;
    bool got_post = false;
    for (int attempt = 0; attempt < 4 && !got_post; ++attempt) {
        const int n = recv_expected_message(snap.listener_group_socket,
            received, std::chrono::milliseconds {1500});
        REQUIRE(n > 0);
        if (received == post_msg) {
            got_post = true;
        } else {
            REQUIRE_EQ(received, pre_msg);
        }
    }
    REQUIRE(got_post);

    // Closing caller emits exactly ONE ended event onto the watch.
    REQUIRE_EQ(srt_close(caller_group.handle), 0);
    caller_group.handle = SRT_INVALID_SOCK;
    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                   watch.watch, &ended, sizeof(ended)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(ended.relay_ticket_id, 42ULL);
    REQUIRE_EQ(ended.member_generation, snap.member_generation);
    REQUIRE_EQ(ended.member_socket, snap.member_socket);
    REQUIRE_EQ(ended.listener_group_socket, snap.listener_group_socket);
    REQUIRE_EQ(ended.reason, ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY);
    REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                   watch.watch, &ended, sizeof(ended)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
}

TEST(m2_group_bound_deferred_cancel_expiry_and_precommit_shutdown)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(50);
    const auto listener_kp = make_keypair(51);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);

    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   listener.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);

    DeferredCallbackConfig cb_cfg;
    cb_cfg.next_ticket_id = 500U;
    cb_cfg.ttl_ns = 5'000'000'000ULL;
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, deferred_listen_callback, &cb_cfg),
        0);

    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    // Subtest A: cancel_v1 retires uncommitted member and empty mirror, 0 ended.
    {
        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false);
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);

        REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        PreparedCloser prepared;
        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                       watch.watch, &prepared.member, &snap, sizeof(snap)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE_EQ(robotweax_srt_group_admission_cancel_v1(prepared.member),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
            ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        REQUIRE(GroupRegistry::instance().find(snap.listener_group_socket)
            == nullptr);
        ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                       watch.watch, &ended, sizeof(ended)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
    }

    // Subtest B: short ticket deadline expires and retires uncommitted mirror.
    {
        cb_cfg.ttl_ns = 250'000'000ULL; // 250 ms
        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false);
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);

        REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        PreparedCloser prepared;
        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                       watch.watch, &prepared.member, &snap, sizeof(snap)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        std::this_thread::sleep_for(std::chrono::milliseconds {350});
        const int32_t commit_rc =
            robotweax_srt_group_admission_commit_v1(prepared.member);
        REQUIRE(commit_rc == ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED
            || commit_rc == ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        REQUIRE(wait_for_condition(std::chrono::milliseconds {1000}, [&] {
            return GroupRegistry::instance().find(snap.listener_group_socket)
                == nullptr;
        }));
        ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                       watch.watch, &ended, sizeof(ended)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
    }

    // Subtest C: caller sends 0x7f05(SHUTDOWN) before commit -> commit returns
    // CLOSED, empty mirror cleaned up, 0 ended events.
    {
        cb_cfg.ttl_ns = 5'000'000'000ULL;
        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        configure_peer_auth_handle(
            caller_group.handle, caller_kp, listener_kp.pub, false);
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);

        REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        PreparedCloser prepared;
        ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                       watch.watch, &prepared.member, &snap, sizeof(snap)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
        REQUIRE_EQ(srt_close(caller_group.handle), 0);
        caller_group.handle = SRT_INVALID_SOCK;
        REQUIRE(wait_for_condition(std::chrono::milliseconds {1500}, [&] {
            return GroupRegistry::instance().find(snap.listener_group_socket)
                == nullptr;
        }));
        REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(prepared.member),
            ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED);
        ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1 ended {};
        REQUIRE_EQ(robotweax_srt_group_admission_take_ended_v1(
                       watch.watch, &ended, sizeof(ended)),
            ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY);
    }
}

TEST(m2_group_bound_caller_commit_timeout_and_sibling_survival)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(60);
    const auto listener_kp = make_keypair(61);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp.pub, false, true);

    WatchCloser watch;
    int poll_fd = -1;
    REQUIRE_EQ(robotweax_srt_group_admission_watch_open_v1(
                   listener.handle, &watch.watch, &poll_fd),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);

    // Defer BOTH members; commit member 1, hold member 2 uncommitted past T_caller.
    DeferredCallbackConfig cb_cfg;
    cb_cfg.next_ticket_id = 600U;
    cb_cfg.ttl_ns = 10'000'000'000ULL;
    REQUIRE_EQ(
        srt_listen_callback(listener.handle, deferred_listen_callback, &cb_cfg),
        0);

    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);

    SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        caller_group.handle, caller_kp, listener_kp.pub, false);
    const int commit_timeout_ms = 1'000;
    REQUIRE_EQ(srt_setsockflag(caller_group.handle,
                   SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT, &commit_timeout_ms,
                   sizeof(commit_timeout_ms)),
        0);

    // Connect member 1 and commit immediately.
    SRT_SOCKGROUPCONFIG ep1 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    const int m1 = srt_connect_group(caller_group.handle, &ep1, 1);
    REQUIRE(m1 != SRT_ERROR);

    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    PreparedCloser p1;
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap1 {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                   watch.watch, &p1.member, &snap1, sizeof(snap1)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    SocketCloser mirror_guard {snap1.listener_group_socket};
    REQUIRE_EQ(robotweax_srt_group_admission_commit_v1(p1.member),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);

    // Connect member 2 and leave it uncommitted past 1,000 ms.
    SRT_SOCKGROUPCONFIG ep2 = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    const int m2 = srt_connect_group(caller_group.handle, &ep2, 1);
    REQUIRE(m2 != SRT_ERROR);

    REQUIRE_EQ(robotweax_srt_group_admission_wait_v1(watch.watch, 2'000),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    PreparedCloser p2;
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snap2 {};
    REQUIRE_EQ(robotweax_srt_group_admission_take_prepared_v1(
                   watch.watch, &p2.member, &snap2, sizeof(snap2)),
        ROBOTWEAX_SRT_GROUP_ADMISSION_OK);
    REQUIRE_EQ(snap2.first_member, std::uint8_t {0});
    REQUIRE_EQ(snap2.listener_group_socket, snap1.listener_group_socket);

    // Member 2 caller MUST hit its 1,000 ms commit deadline and break, while
    // member 1 stays connected and continues delivering payloads cleanly!
    REQUIRE(wait_for_condition(std::chrono::milliseconds {2500}, [&] {
        const auto st = srt_getsockstate(m2);
        return st == SRTS_BROKEN || st == SRTS_CLOSED || st == SRTS_NONEXIST;
    }));
    REQUIRE_EQ(srt_getsockstate(m1), SRTS_CONNECTED);

    const std::string survivor_msg = "sibling-member-survives-commit-timeout";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller_group.handle, survivor_msg.data(),
                   static_cast<int>(survivor_msg.size()), &ctrl),
        static_cast<int>(survivor_msg.size()));
    std::string received;
    REQUIRE_EQ(recv_expected_message(snap1.listener_group_socket, received,
                   std::chrono::milliseconds {1500}),
        static_cast<int>(survivor_msg.size()));
    REQUIRE_EQ(received, survivor_msg);
}

TEST(m2_group_bound_commit_ack_retry_ackack_only_and_single_packet_guard)
{
    // Part A: deterministic 100 ms ACKACK-only commit-ACK retry loop
    // (Gate 1 r5f §5.1 & §5.2.4 #1).
    {
        const auto caller_kp = make_keypair(70);
        const auto listener_kp = make_keypair(71);

        auto make_opts = [](const KeyPair& local_kp, const KeyPair& peer_kp) {
            SocketOptions opts;
            REQUIRE_EQ(opts.set_passphrase("commit-ack-retry-passphrase"),
                Error::none);
            REQUIRE_EQ(opts.set(SocketOption::crypto_mode, 2), Error::none);
            REQUIRE_EQ(
                opts.set(SocketOption::session_authentication, 1), Error::none);
            REQUIRE_EQ(
                opts.set_peer_authentication_key(local_kp.scalar), Error::none);
            REQUIRE_EQ(
                opts.set_peer_authentication_trusted(peer_kp.pub), Error::none);
            REQUIRE_EQ(opts.set(SocketOption::peer_authentication_policy, 1),
                Error::none);
            return opts;
        };

        const auto caller_opts = make_opts(caller_kp, listener_kp);
        const auto listener_opts = make_opts(listener_kp, caller_kp);

        HandshakeMachine::Configuration c_hs_cfg {};
        c_hs_cfg.role = ConnectionRole::caller;
        c_hs_cfg.local_socket_id = 101U;
        c_hs_cfg.initial_sequence = SequenceNumber {1'000U};
        c_hs_cfg.extension_parameters = caller_opts.handshake_parameters();
        c_hs_cfg.minimum_peer_srt_version = 0x010000U;
        c_hs_cfg.has_group_membership = true;
        c_hs_cfg.group_membership = {
            .group_id = 0x4000'0010U,
            .type = GroupType::broadcast,
            .flags = 0U,
            .weight = 10U,
        };

        HandshakeMachine::Configuration l_hs_cfg {};
        l_hs_cfg.role = ConnectionRole::listener;
        l_hs_cfg.local_socket_id = 202U;
        l_hs_cfg.initial_sequence = SequenceNumber {2'000U};
        l_hs_cfg.extension_parameters = listener_opts.handshake_parameters();
        l_hs_cfg.minimum_peer_srt_version = 0x010000U;
        l_hs_cfg.cookie_generator =
            +[](const robotweax::srt::Handshake&, void*) noexcept {
                return 0x2233'4455U;
            };
        l_hs_cfg.group_membership_negotiator =
            +[](const GroupMembership& proposed, GroupMembership& response,
                 void*) noexcept {
                response = proposed;
                response.group_id = 0x4000'0020U;
                return true;
            };

        PeerAuthenticationHandshake c_hs(c_hs_cfg, caller_opts,
            default_crypto_provider(), std::nullopt, std::nullopt,
            pa::Admission::Ag1Mode::proof_only_join, true, false);
        PeerAuthenticationHandshake l_hs(l_hs_cfg, listener_opts,
            default_crypto_provider(), std::nullopt, std::nullopt,
            pa::Admission::Ag1Mode::proof_only_join, true, false);
        const auto hs_now = std::chrono::steady_clock::now();
        const auto hs_deadline = hs_now + std::chrono::seconds {5};
        auto l_step = l_hs.start(hs_now, hs_deadline);
        REQUIRE(!l_step.failed);
        auto c_step = c_hs.start(hs_now, hs_deadline);
        REQUIRE(!c_step.failed);
        std::deque<std::vector<std::byte>> to_l, to_c;
        for (std::size_t i = 0; i < c_step.size; ++i) {
            const auto v = c_step.outgoing[i].view();
            to_l.emplace_back(v.begin(), v.end());
        }
        for (int round = 0; round < 16 && (!to_l.empty() || !to_c.empty());
            ++round) {
            while (!to_l.empty()) {
                auto msg = std::move(to_l.front());
                to_l.pop_front();
                auto r = l_hs.receive(msg, hs_now);
                REQUIRE(!r.failed);
                for (std::size_t i = 0; i < r.size; ++i) {
                    const auto v = r.outgoing[i].view();
                    to_c.emplace_back(v.begin(), v.end());
                }
            }
            while (!to_c.empty()) {
                auto msg = std::move(to_c.front());
                to_c.pop_front();
                auto r = c_hs.receive(msg, hs_now);
                REQUIRE(!r.failed);
                for (std::size_t i = 0; i < r.size; ++i) {
                    const auto v = r.outgoing[i].view();
                    to_l.emplace_back(v.begin(), v.end());
                }
            }
        }
        REQUIRE(c_hs.ready(hs_now));
        REQUIRE(l_hs.ready(hs_now));
        auto caller_crypto = c_hs.release_crypto(hs_now);
        auto listener_crypto = l_hs.release_crypto(hs_now);
        REQUIRE(caller_crypto != nullptr);
        REQUIRE(listener_crypto != nullptr);

        struct Capture {
            std::deque<std::vector<std::byte>> packets;
        };
        Capture caller_out, listener_out;
        const auto capture_hook = [](std::span<const std::byte> bytes,
                                      IpEndpoint,
                                      void* ctx) noexcept -> UdpIoResult {
            auto* cap = static_cast<Capture*>(ctx);
            cap->packets.emplace_back(bytes.begin(), bytes.end());
            return {.bytes_transferred = bytes.size()};
        };

        auto caller_ch = std::make_shared<DatagramChannel>();
        auto listener_ch = std::make_shared<DatagramChannel>();
        caller_ch->set_send_hook_for_testing(capture_hook, &caller_out);
        listener_ch->set_send_hook_for_testing(capture_hook, &listener_out);

        std::uint64_t fake_now = 10'000U;
        const auto clock_fn = [](void* ctx) noexcept -> std::uint64_t {
            return *static_cast<std::uint64_t*>(ctx);
        };

        IpEndpoint caller_ep = IpEndpoint::loopback(41001U);
        IpEndpoint listener_ep = IpEndpoint::loopback(41002U);
        const auto origin = std::chrono::steady_clock::now();

        ConnectionRuntime caller_rt({
            .channel = caller_ch,
            .peer = listener_ep,
            .local_socket_id = 101U,
            .peer_socket_id = 202U,
            .initial_sequence = SequenceNumber {1'000U},
            .peer_initial_sequence = SequenceNumber {2'000U},
            .has_distinct_peer_initial_sequence = true,
            .options = caller_opts,
            .origin = origin,
            .handshake_arrival_microseconds = fake_now,
            .crypto = caller_crypto,
            .now_function = clock_fn,
            .now_context = &fake_now,
            .group_bound_peer_auth = true,
            .group_bound_caller = true,
            .group_commit_timeout_milliseconds = 5'000,
        });
        ConnectionRuntime listener_rt({
            .channel = listener_ch,
            .peer = caller_ep,
            .local_socket_id = 202U,
            .peer_socket_id = 101U,
            .initial_sequence = SequenceNumber {2'000U},
            .peer_initial_sequence = SequenceNumber {1'000U},
            .has_distinct_peer_initial_sequence = true,
            .options = listener_opts,
            .origin = origin,
            .handshake_arrival_microseconds = fake_now,
            .crypto = listener_crypto,
            .now_function = clock_fn,
            .now_context = &fake_now,
            .group_bound_peer_auth = true,
            .group_bound_caller = false,
        });

        REQUIRE(!caller_rt.caller_committed());
        REQUIRE(!listener_rt.commit_ack_pending());

        // 1. Listener commits -> emits commit Full ACK #1. DROP it!
        listener_rt.notify_group_bound_committed(SequenceNumber {1'000U});
        REQUIRE(listener_rt.commit_ack_pending());
        REQUIRE_EQ(listener_out.packets.size(), 1U);
        const auto dropped_ack_1 = std::move(listener_out.packets.front());
        listener_out.packets.pop_front();

        // 2. Caller queues and transmits one pre-observation DATA packet;
        //    deliver it to listener and verify DATA NEVER cancels retries!
        const std::array<std::byte, 8> payload {std::byte {1}, std::byte {2},
            std::byte {3}, std::byte {4}, std::byte {5}, std::byte {6},
            std::byte {7}, std::byte {8}};
        const auto queued = caller_rt.queue_group_message(
            payload, SequenceNumber {1'000U}, 1U, 0, true, -1);
        REQUIRE_EQ(
            queued.status, robotweax::srt::compat::MessageIoStatus::success);
        (void)caller_rt.poll();
        REQUIRE(!caller_out.packets.empty());
        while (!caller_out.packets.empty()) {
            const auto pkt =
                robotweax::srt::decode_packet(caller_out.packets.front());
            REQUIRE(pkt);
            listener_rt.process_packet(pkt.packet, caller_ep);
            caller_out.packets.pop_front();
        }
        // Listener MUST still have commit_ack_pending_ == true despite DATA!
        REQUIRE(listener_rt.commit_ack_pending());
        REQUIRE(!caller_rt.caller_committed());
        listener_out.packets
            .clear(); // Discard any intermediate light/periodic ACK.

        // 3. Advance clock by +100 ms and poll listener -> emits fresh retry #2!
        fake_now += 100'000U;
        (void)listener_rt.poll();
        REQUIRE(!listener_out.packets.empty());
        const auto retry_ack_2 = listener_out.packets.front();
        REQUIRE(
            retry_ack_2 != dropped_ack_1); // Fresh ACP1 counter & ACK number!

        // 4. Deliver retry #2 to idle caller -> commits caller and emits ACKACK!
        while (!listener_out.packets.empty()) {
            const auto pkt =
                robotweax::srt::decode_packet(listener_out.packets.front());
            REQUIRE(pkt);
            caller_rt.process_packet(pkt.packet, listener_ep);
            listener_out.packets.pop_front();
        }
        REQUIRE(caller_rt.caller_committed());
        REQUIRE(!caller_out.packets.empty());

        // 5. Deliver caller's 0x7f05(ACKACK) to listener -> stops retries!
        while (!caller_out.packets.empty()) {
            const auto pkt =
                robotweax::srt::decode_packet(caller_out.packets.front());
            REQUIRE(pkt);
            listener_rt.process_packet(pkt.packet, caller_ep);
            caller_out.packets.pop_front();
        }
        REQUIRE(!listener_rt.commit_ack_pending());

        // 6. Advancing +200 ms emits no further commit-ACK retries.
        listener_out.packets.clear();
        fake_now += 200'000U;
        (void)listener_rt.poll();
        REQUIRE(!listener_rt.commit_ack_pending());
    }

    // Part B: Single-packet Live effective_member_payload_size guard
    // (Gate 1 r5f §5.2.3 #5 & §5.2.4 #12).
    {
        SrtSessionGuard guard;
        const auto caller_kp = make_keypair(72);
        const auto listener_kp = make_keypair(73);

        SocketCloser listener {srt_create_socket()};
        REQUIRE(listener.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(
            listener.handle, listener_kp, caller_kp.pub, false, true, 20, 1456);
        const auto bind_addr = loopback_address();
        REQUIRE_EQ(srt_bind(listener.handle,
                       reinterpret_cast<const sockaddr*>(&bind_addr),
                       sizeof(bind_addr)),
            0);
        REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
        const auto listen_addr = bound_address(listener.handle);

        SocketCloser caller_group {srt_create_group(SRT_GTYPE_BROADCAST)};
        REQUIRE(caller_group.handle != SRT_INVALID_SOCK);
        configure_peer_auth_handle(caller_group.handle, caller_kp,
            listener_kp.pub, false, false, 20, 1456);

        SRTSOCKET accepted_group = SRT_INVALID_SOCK;
        std::thread acceptor([&] {
            sockaddr_storage peer {};
            int peer_len = static_cast<int>(sizeof(peer));
            accepted_group = srt_accept(
                listener.handle, reinterpret_cast<sockaddr*>(&peer), &peer_len);
        });
        SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&listen_addr),
            sizeof(listen_addr));
        REQUIRE(srt_connect_group(caller_group.handle, &ep, 1) != SRT_ERROR);
        acceptor.join();
        SocketCloser accepted_guard {accepted_group};
        REQUIRE(accepted_group != SRT_INVALID_SOCK);

        std::vector<char> payload(1456, 'A');
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        // 0 bytes -> SRT_EINVALMSGAPI.
        REQUIRE_EQ(srt_sendmsg2(caller_group.handle, payload.data(), 0, &ctrl),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        // 1,441 bytes (GCM tag 2-packet split boundary) -> SRT_EINVALMSGAPI.
        REQUIRE_EQ(
            srt_sendmsg2(caller_group.handle, payload.data(), 1441, &ctrl),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        // 1,456 bytes -> SRT_EINVALMSGAPI.
        REQUIRE_EQ(
            srt_sendmsg2(caller_group.handle, payload.data(), 1456, &ctrl),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        // 1,440 bytes (exact IPv4 AES-GCM single-packet max) -> succeeds as 1 packet.
        ctrl = srt_msgctrl_default;
        REQUIRE_EQ(
            srt_sendmsg2(caller_group.handle, payload.data(), 1440, &ctrl),
            1440);
        std::string received;
        REQUIRE_EQ(recv_expected_message(accepted_group, received,
                       std::chrono::milliseconds {1500}),
            1440);
        REQUIRE_EQ(received.size(), 1440U);
    }
}
