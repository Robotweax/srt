// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "listener_runtime_test_access.hpp"
#include "peer_authentication.hpp"
#include "compat/connection.hpp"
#include "compat/error_state.hpp"
#include "compat/listener_admission_budget.hpp"
#include "compat/listener_handshake_sources.hpp"
#include "compat/peer_authentication_handshake.hpp"
#include "compat/socket_registry.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include <mach/mach.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <psapi.h>
#else
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#endif

namespace {

using namespace robotweax::srt;
using namespace robotweax::srt::compat;
using PeerHandshake = compat::PeerAuthenticationHandshake;
namespace pa = robotweax::srt::peer_authentication;
using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;
using std::chrono::seconds;

constexpr std::string_view flood_passphrase = "m4-flood-hardening-passphrase";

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
    void reset()
    {
        if (handle != SRT_INVALID_SOCK) {
            (void)srt_close(handle);
            handle = SRT_INVALID_SOCK;
        }
    }
};

struct KeyPair {
    pa::Digest scalar {};
    std::array<std::byte, 64> pub {};
    pa::Digest key_id {};
};

KeyPair make_keypair(unsigned seed)
{
    KeyPair kp;
    kp.scalar.back() = static_cast<std::byte>(seed);
    std::unique_ptr<P256Key> key;
    const auto err = default_crypto_provider().import_p256_key(kp.scalar, key);
    SKIP_UNLESS(err != Error::unsupported,
        "P-256 provider not implemented on this backend");
    REQUIRE_EQ(err, Error::none);
    REQUIRE_EQ(key->public_key(kp.pub), Error::none);
    REQUIRE_EQ(
        default_crypto_provider().sha256(kp.pub, kp.key_id), Error::none);
    return kp;
}

std::size_t resident_bytes(bool peak)
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters {};
    if (GetProcessMemoryInfo(GetCurrentProcess(), &counters,
            static_cast<DWORD>(sizeof(counters))))
        return peak ? counters.PeakWorkingSetSize : counters.WorkingSetSize;
#else
    if (peak) {
        struct rusage usage {};
        if (getrusage(RUSAGE_SELF, &usage) != 0)
            return 0;
#if defined(__APPLE__)
        return static_cast<std::size_t>(usage.ru_maxrss);
#elif defined(__linux__)
        return static_cast<std::size_t>(usage.ru_maxrss) * 1024U;
#else
        return 0;
#endif
    }
#if defined(__APPLE__)
    mach_task_basic_info info {};
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
            reinterpret_cast<task_info_t>(&info), &count)
        == KERN_SUCCESS) {
        return static_cast<std::size_t>(info.resident_size);
    }
#elif defined(__linux__)
    std::ifstream statm("/proc/self/statm");
    std::size_t total_pages = 0;
    std::size_t resident_pages = 0;
    if (statm >> total_pages >> resident_pages) {
        const long page_size = sysconf(_SC_PAGESIZE);
        if (page_size > 0) {
            return resident_pages * static_cast<std::size_t>(page_size);
        }
    }
#endif
#endif
    return 0U;
}

constexpr bool sanitizer_enabled() noexcept
{
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    return true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
    return true;
#else
    return false;
#endif
#else
    return false;
#endif
}

sockaddr_in loopback_address(std::uint16_t port = 0)
{
    sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    return addr;
}

sockaddr_in bound_address(SRTSOCKET socket)
{
    sockaddr_in addr {};
    int length = static_cast<int>(sizeof(addr));
    REQUIRE_EQ(
        srt_getsockname(socket, reinterpret_cast<sockaddr*>(&addr), &length),
        0);
    return addr;
}

void configure_peer_auth_handle(SRTSOCKET handle, const KeyPair& local_key,
    const KeyPair& peer_key, bool passwordless, bool group_connect = false,
    int max_setup_per_ip = 0, int conn_timeout_ms = 4000)
{
    const int required = 1;
    const int gcm = 2;
    const int key_len = 16;
    const int latency_ms = 20;
    const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                  : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
    if (group_connect) {
        REQUIRE_EQ(srt_setsockflag(
                       handle, SRTO_GROUPCONNECT, &required, sizeof(required)),
            0);
    }
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(
        srt_setsockflag(handle, SRTO_PBKEYLEN, &key_len, sizeof(key_len)), 0);
    REQUIRE_EQ(
        srt_setsockflag(handle, SRTO_LATENCY, &latency_ms, sizeof(latency_ms)),
        0);
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_CONNTIMEO, &conn_timeout_ms,
                   sizeof(conn_timeout_ms)),
        0);
    if (!passwordless) {
        REQUIRE_EQ(
            srt_setsockflag(handle, SRTO_PASSPHRASE, flood_passphrase.data(),
                static_cast<int>(flood_passphrase.size())),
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
                   peer_key.pub.data(), static_cast<int>(peer_key.pub.size())),
        0);
    REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        0);
    if (max_setup_per_ip > 0) {
        REQUIRE_EQ(
            srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP,
                &max_setup_per_ip, sizeof(max_setup_per_ip)),
            0);
    }
}

SocketOptions flood_caller_options(
    const KeyPair& caller_kp, const KeyPair& listener_kp, bool passwordless)
{
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::encryption_key_length, 16), Error::none);
    if (passwordless) {
        REQUIRE_EQ(options.set(SocketOption::peer_authentication_mode, 1),
            Error::none);
    } else {
        REQUIRE_EQ(options.set_passphrase(flood_passphrase), Error::none);
        REQUIRE_EQ(
            options.set(SocketOption::session_authentication, 1), Error::none);
    }
    REQUIRE_EQ(
        options.set_peer_authentication_key(caller_kp.scalar), Error::none);
    REQUIRE_EQ(
        options.set_peer_authentication_trusted(listener_kp.pub), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::peer_authentication_policy, 1), Error::none);
    return options;
}

HandshakeMachine::Configuration flood_caller_config(
    const SocketOptions& options, std::uint32_t socket_id)
{
    HandshakeMachine::Configuration cfg;
    cfg.role = ConnectionRole::caller;
    cfg.local_socket_id = socket_id;
    cfg.initial_sequence = SequenceNumber {1};
    cfg.extension_parameters = options.handshake_parameters();
    cfg.minimum_peer_srt_version = 0x010000;
    cfg.maximum_retries = 3;
    return cfg;
}

enum class FloodAction {
    silent_claim,
    forged_m3,
};

enum class FloodOutcome {
    proof_withheld,
    rejected,
    inconclusive,
};

// Runs one cookie-valid PEERAUTH attempt against destination: completes
// INDUCTION -> cookie -> CONCLUSION (M1) and either withholds M3 (holding a
// pending setup slot) or mutates the M3 ECDSA signature to trigger Stage-1
// rejection before PBKDF2.
FloodOutcome run_cookie_valid_flood_attempt(UdpSocket& udp,
    IpEndpoint destination, const KeyPair& caller_kp,
    const KeyPair& listener_kp, bool passwordless, std::uint32_t socket_id,
    FloodAction action, milliseconds patience)
{
    auto options = flood_caller_options(caller_kp, listener_kp, passwordless);
    PeerHandshake caller(flood_caller_config(options, socket_id), options);
    const auto started = Clock::now();
    const auto deadline = started + patience;
    auto initial = caller.start(started, deadline);
    if (initial.size != 1U
        || !udp.send_to(initial.outgoing[0].view(), destination)) {
        return FloodOutcome::inconclusive;
    }

    std::array<std::byte, 1500> wire {};
    bool sent_forged_m3 = false;
    while (Clock::now() < deadline) {
        const auto remaining =
            std::chrono::duration_cast<milliseconds>(deadline - Clock::now());
        if (remaining.count() <= 0) {
            break;
        }
        const int wait_ms =
            static_cast<int>(std::min<long long>(remaining.count(), 120));
        if (!udp.wait_readable(wait_ms).ready) {
            if (!sent_forged_m3) {
                const auto retried = caller.retry(Clock::now());
                if (retried.failed) {
                    return FloodOutcome::inconclusive;
                }
                for (std::size_t i = 0; i < retried.size; ++i) {
                    (void)udp.send_to(retried.outgoing[i].view(), destination);
                }
            }
            continue;
        }
        const auto received = udp.receive_from(wire);
        if (!received) {
            continue;
        }
        const auto step = caller.receive(
            std::span {wire}.first(received.bytes_transferred), Clock::now());
        if (step.failed) {
            return sent_forged_m3 && step.rejection_reason >= 0
                ? FloodOutcome::rejected
                : FloodOutcome::inconclusive;
        }
        if (step.size == 2U && !sent_forged_m3) {
            if (action == FloodAction::silent_claim) {
                return FloodOutcome::proof_withheld;
            }
            // The final byte belongs to the confirmation tag.
            auto forged = step.outgoing[0];
            if (forged.size > 0U) {
                forged.bytes[forged.size - 1U] ^= std::byte {0x01};
            }
            (void)udp.send_to(forged.view(), destination);
            sent_forged_m3 = true;
            continue;
        }
        if (!sent_forged_m3) {
            for (std::size_t i = 0; i < step.size; ++i) {
                (void)udp.send_to(step.outgoing[i].view(), destination);
            }
        }
    }
    return FloodOutcome::inconclusive;
}

struct BurstStats {
    unsigned withheld = 0;
    unsigned rejected = 0;
    std::size_t inconclusive = 0;
};

// Wire observations cannot distinguish admission decisions from packet loss.
// The deterministic callback test below checks budget enforcement directly.
BurstStats run_pipelined_silent_claim_burst(std::vector<UdpSocket>& sockets,
    IpEndpoint destination, const KeyPair& caller_kp,
    const KeyPair& listener_kp, bool passwordless, std::uint32_t socket_id_base,
    milliseconds collect_window)
{
    const std::size_t count = sockets.size();
    std::vector<std::unique_ptr<PeerHandshake>> callers;
    callers.reserve(count);
    std::vector<bool> sent_m1(count, false);
    std::vector<bool> done(count, false);

    const auto started = Clock::now();
    const auto deadline = started + collect_window + milliseconds {1500};
    for (std::size_t i = 0; i < count; ++i) {
        auto options =
            flood_caller_options(caller_kp, listener_kp, passwordless);
        callers.push_back(std::make_unique<PeerHandshake>(
            flood_caller_config(
                options, socket_id_base + static_cast<std::uint32_t>(i)),
            options));
        const auto initial = callers.back()->start(started, deadline);
        if (initial.size == 1U) {
            (void)sockets[i].send_to(initial.outgoing[0].view(), destination);
        }
    }

    // Phase 1: collect stateless INDUCTION cookie responses and queue M1.
    std::vector<PeerHandshake::Datagram> m1_packets(count);
    std::array<std::byte, 1500> wire {};
    const auto cookie_deadline = Clock::now() + milliseconds {1500};
    while (Clock::now() < cookie_deadline) {
        std::size_t have_cookies = 0;
        bool progressed = false;
        for (std::size_t i = 0; i < count; ++i) {
            if (sent_m1[i] || done[i]) {
                ++have_cookies;
                continue;
            }
            if (!sockets[i].wait_readable(0).ready) {
                continue;
            }
            const auto received = sockets[i].receive_from(wire);
            if (!received) {
                continue;
            }
            progressed = true;
            const auto step = callers[i]->receive(
                std::span {wire}.first(received.bytes_transferred),
                Clock::now());
            if (step.failed) {
                done[i] = true;
                ++have_cookies;
            } else if (step.size == 1U) {
                m1_packets[i] = step.outgoing[0];
                sent_m1[i] = true;
                ++have_cookies;
            }
        }
        if (have_cookies == count) {
            break;
        }
        if (!progressed) {
            std::this_thread::sleep_for(milliseconds {2});
        }
    }

    // Phase 2: blast every cookie-valid CONCLUSION (M1) back-to-back.
    for (std::size_t i = 0; i < count; ++i) {
        if (sent_m1[i] && m1_packets[i].size > 0U) {
            (void)sockets[i].send_to(m1_packets[i].view(), destination);
        }
    }

    // Phase 3: collect M2 (slot admitted, proof withheld) or rejection.
    BurstStats stats;
    const auto collect_deadline = Clock::now() + collect_window;
    while (Clock::now() < collect_deadline) {
        bool progressed = false;
        std::size_t finished = 0;
        for (std::size_t i = 0; i < count; ++i) {
            if (done[i]) {
                ++finished;
                continue;
            }
            if (!sockets[i].wait_readable(0).ready) {
                continue;
            }
            const auto received = sockets[i].receive_from(wire);
            if (!received) {
                continue;
            }
            progressed = true;
            const auto step = callers[i]->receive(
                std::span {wire}.first(received.bytes_transferred),
                Clock::now());
            if (step.failed) {
                done[i] = true;
                if (step.rejection_reason >= 0)
                    ++stats.rejected;
                ++finished;
            } else if (step.size == 2U) {
                done[i] = true;
                ++stats.withheld;
                ++finished;
            }
        }
        if (finished == count) {
            break;
        }
        if (!progressed) {
            std::this_thread::sleep_for(milliseconds {5});
        }
    }
    // Include incomplete setup and missing responses in the denominator.
    stats.inconclusive = count - stats.withheld - stats.rejected;
    std::cout << "responses=" << stats.withheld
              << " rejected=" << stats.rejected
              << " inconclusive=" << stats.inconclusive << '\n';
    return stats;
}

bool recv_expected_message(
    SRTSOCKET handle, std::string& out, milliseconds timeout)
{
    const int rcv_timeout = 30;
    (void)srt_setsockflag(handle, SRTO_RCVTIMEO, &rcv_timeout,
        static_cast<int>(sizeof(rcv_timeout)));
    std::array<char, 2048> buffer {};
    const auto deadline = Clock::now() + timeout;
    while (Clock::now() < deadline) {
        SRT_MSGCTRL ctrl = srt_msgctrl_default;
        const int n = srt_recvmsg2(
            handle, buffer.data(), static_cast<int>(buffer.size()), &ctrl);
        if (n > 0) {
            out.assign(buffer.data(), static_cast<std::size_t>(n));
            return true;
        }
        const int err = srt_getlasterror(nullptr);
        if (err != SRT_EASYNCRCV && err != SRT_ETIMEOUT) {
            return false;
        }
        std::this_thread::sleep_for(milliseconds {2});
    }
    return false;
}

// Keep media flowing until the observation window closes. Count progress
// only while the listener reports pending setups, excluding warmup and drain.
class MediaStream {
    std::atomic<unsigned> sent_ {0};
    std::atomic<unsigned> delivered_ {0};
    std::atomic<unsigned> concurrent_ {0};
    bool send_ok_ = false;
    // On exception, stop the producer before draining the receiver.
    std::jthread receiver_;
    std::jthread sender_;

public:
    MediaStream(SRTSOCKET sender, SRTSOCKET receiver, ListenerRuntime& runtime,
        std::string prefix, unsigned minimum)
        : receiver_([this, receiver, &runtime, prefix](std::stop_token stop) {
            for (unsigned i = 0;; ++i) {
                while (i == sent_) {
                    if (stop.stop_requested() && i == sent_)
                        return;
                    std::this_thread::sleep_for(milliseconds {1});
                }
                std::string received;
                if (!recv_expected_message(
                        receiver, received, milliseconds {4000})
                    || received != prefix + std::to_string(i))
                    return;
                if (ListenerRuntimeTestAccess::active_setup_count(runtime) > 0)
                    ++concurrent_;
                ++delivered_;
            }
        })
        , sender_([this, sender, prefix, minimum](std::stop_token stop) {
            for (unsigned i = 0; i < minimum || !stop.stop_requested(); ++i) {
                const auto payload = prefix + std::to_string(i);
                const auto size = static_cast<int>(payload.size());
                SRT_MSGCTRL ctrl = srt_msgctrl_default;
                if (srt_sendmsg2(sender, payload.data(), size, &ctrl) != size)
                    return;
                ++sent_;
                std::this_thread::sleep_for(milliseconds {15});
            }
            send_ok_ = true;
        })
    {
        const auto deadline = Clock::now() + seconds {4};
        while (delivered_ == 0 && Clock::now() < deadline)
            std::this_thread::sleep_for(milliseconds {2});
        REQUIRE(delivered_ > 0);
    }

    unsigned progress() const
    {
        return concurrent_.load();
    }

    void finish(unsigned before)
    {
        const auto during = progress() - before;
        sender_.request_stop();
        sender_.join();
        receiver_.request_stop();
        receiver_.join();
        std::cout << "Media delivered=" << delivered_.load()
                  << " during pending setups=" << during << '\n';
        REQUIRE(send_ok_);
        REQUIRE_EQ(delivered_.load(), sent_.load());
        REQUIRE(during >= 2U);
    }
};

void require_authenticated_acp1(SRTSOCKET handle, const KeyPair& expected_peer)
{
    std::array<std::byte, 64> peer {};
    int size = static_cast<int>(peer.size());
    REQUIRE_EQ(srt_getsockflag(
                   handle, SRTO_ROBOTWEAX_PEERAUTH_PEER, peer.data(), &size),
        0);
    REQUIRE_EQ(size, 64);
    REQUIRE_EQ(peer, expected_peer.pub);

    bool acp1 = false;
    size = static_cast<int>(sizeof(acp1));
    REQUIRE_EQ(
        srt_getsockflag(handle, SRTO_ROBOTWEAX_ACP1_ACTIVE, &acp1, &size), 0);
    REQUIRE_EQ(size, static_cast<int>(sizeof(acp1)));
    REQUIRE(acp1);
}

} // namespace

TEST(
    peer_auth_flood_cookie_valid_storm_preserves_active_unicast_media_and_rss_bound)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(1);
    const auto listener_kp = make_keypair(2);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp, false, false, 64, 4000);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 64), 0);
    const auto listen_addr = bound_address(listener.handle);
    const IpEndpoint destination =
        IpEndpoint::loopback(ntohs(listen_addr.sin_port));

    // Establish an active authenticated unicast media stream on the same
    // listener UDP port before starting the handshake flood.
    SocketCloser active_caller {srt_create_socket()};
    REQUIRE(active_caller.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        active_caller.handle, caller_kp, listener_kp, false, false, 0, 4000);

    SRTSOCKET accepted_handle = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        accepted_handle = srt_accept(listener.handle, nullptr, nullptr);
    });
    const int connect_rc = srt_connect(active_caller.handle,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    if (connect_rc != 0) {
        listener.reset();
    }
    acceptor.join();
    REQUIRE_EQ(connect_rc, 0);
    SocketCloser active_accepted {accepted_handle};
    REQUIRE(active_accepted.handle != SRT_INVALID_SOCK);
    require_authenticated_acp1(active_caller.handle, listener_kp);
    require_authenticated_acp1(active_accepted.handle, caller_kp);

    // Compare the kernel high-water mark with the current working set.
    // The dedicated CTest process runs this case first. An earlier peak
    // above the limit would make this measurement inconclusive.
    const auto rss_before = resident_bytes(false);
    const auto prior_peak = resident_bytes(true);

    // Bind before starting the media measurement.
    std::vector<UdpSocket> forged_sockets(6);
    for (auto& udp : forged_sockets) {
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
    }
    std::vector<UdpSocket> flood_sockets(44);
    for (auto& udp : flood_sockets) {
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
    }

    const auto record = SocketRegistry::instance().find(listener.handle);
    REQUIRE(record != nullptr);
    const auto runtime = record->listener_runtime;
    REQUIRE(runtime != nullptr);
    constexpr unsigned total_messages = 40;
    MediaStream media(active_caller.handle, active_accepted.handle, *runtime,
        "unicast-media-", total_messages);

    // Require explicit peer rejection. Unanswered attempts are inconclusive.
    unsigned rejected_count = 0;
    for (std::size_t i = 0; i < forged_sockets.size(); ++i) {
        const auto outcome = run_cookie_valid_flood_attempt(forged_sockets[i],
            destination, caller_kp, listener_kp, false,
            static_cast<std::uint32_t>(0x2000U + i), FloodAction::forged_m3,
            milliseconds {1000});
        if (outcome == FloodOutcome::rejected) {
            ++rejected_count;
        }
    }

    const auto before = media.progress();
    const auto burst =
        run_pipelined_silent_claim_burst(flood_sockets, destination, caller_kp,
            listener_kp, false, 0x2100U, milliseconds {350});

    media.finish(before);
    REQUIRE_EQ(srt_getsockstate(active_caller.handle), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(active_accepted.handle), SRTS_CONNECTED);
    REQUIRE(rejected_count > 0U);
    REQUIRE(burst.withheld > 1U);

    if (sanitizer_enabled()) {
        std::cout << "RSS qualification excluded under sanitizers\n";
    } else {
        const auto peak = resident_bytes(true);
        std::cout << "RSS baseline=" << rss_before
                  << " prior peak=" << prior_peak << " peak=" << peak
                  << " bytes\n";
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
        constexpr std::size_t budget_bytes = 16U * 1024U * 1024U;
        REQUIRE(rss_before != 0U);
        REQUIRE(prior_peak != 0U);
        REQUIRE(peak != 0U);
        REQUIRE(prior_peak <= rss_before + budget_bytes);
        REQUIRE(peak <= rss_before + budget_bytes);
#else
        std::cout << "RSS qualification unavailable on this platform\n";
#endif
    }

    // Release flood sockets and let token bucket + stale eviction recover;
    // then verify a fresh legitimate caller connects and exchanges payload.
    forged_sockets.clear();
    flood_sockets.clear();
    std::this_thread::sleep_for(milliseconds {1200});

    SocketCloser post_caller {srt_create_socket()};
    REQUIRE(post_caller.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        post_caller.handle, caller_kp, listener_kp, false, false, 0, 4000);
    SRTSOCKET post_accepted_handle = SRT_INVALID_SOCK;
    std::thread post_acceptor([&] {
        post_accepted_handle = srt_accept(listener.handle, nullptr, nullptr);
    });
    const int post_rc = srt_connect(post_caller.handle,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    if (post_rc != 0) {
        listener.reset();
    }
    post_acceptor.join();
    REQUIRE_EQ(post_rc, 0);
    SocketCloser post_accepted {post_accepted_handle};
    REQUIRE(post_accepted.handle != SRT_INVALID_SOCK);
    require_authenticated_acp1(post_caller.handle, listener_kp);
    require_authenticated_acp1(post_accepted.handle, caller_kp);

    const std::string check_msg = "post-storm-unicast-ok";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(post_caller.handle, check_msg.data(),
                   static_cast<int>(check_msg.size()), &ctrl),
        static_cast<int>(check_msg.size()));
    std::string received;
    REQUIRE(recv_expected_message(
        post_accepted.handle, received, milliseconds {2000}));
    REQUIRE_EQ(received, check_msg);
}

TEST(peer_auth_flood_cookie_valid_storm_preserves_active_group_bound_media)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(3);
    const auto listener_kp = make_keypair(4);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    // GROUPCONNECT=1 passwordless listener (Flags=0x07) with tight per-IP cap.
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp, true, true, 4, 4000);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 16), 0);
    const auto listen_addr = bound_address(listener.handle);
    const IpEndpoint destination =
        IpEndpoint::loopback(ntohs(listen_addr.sin_port));

    SocketCloser active_group {srt_create_group(SRT_GTYPE_BACKUP)};
    REQUIRE(active_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        active_group.handle, caller_kp, listener_kp, true, false, 0, 4000);

    SRTSOCKET accepted_group_handle = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        accepted_group_handle = srt_accept(listener.handle, nullptr, nullptr);
    });
    SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    ep.weight = 100;
    const int connect_rc = srt_connect_group(active_group.handle, &ep, 1);
    if (connect_rc == SRT_ERROR) {
        listener.reset();
    }
    acceptor.join();
    REQUIRE(connect_rc != SRT_ERROR);
    SocketCloser accepted_group {accepted_group_handle};
    REQUIRE(accepted_group.handle != SRT_INVALID_SOCK);
    require_authenticated_acp1(active_group.handle, listener_kp);
    require_authenticated_acp1(accepted_group.handle, caller_kp);

    std::vector<UdpSocket> flood_sockets(12);
    for (auto& udp : flood_sockets) {
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
    }

    const auto record = SocketRegistry::instance().find(listener.handle);
    REQUIRE(record != nullptr);
    const auto runtime = record->listener_runtime;
    REQUIRE(runtime != nullptr);
    constexpr unsigned total_messages = 30;
    MediaStream media(active_group.handle, accepted_group.handle, *runtime,
        "group-media-", total_messages);

    // Require positive evidence that all four configured slots were used.
    const auto before = media.progress();
    const auto burst = run_pipelined_silent_claim_burst(flood_sockets,
        destination, caller_kp, listener_kp, true, 0x4000U, milliseconds {300});

    media.finish(before);
    REQUIRE_EQ(burst.withheld, 4U);

    // Wait past stale eviction (1 s) and verify a fresh GROUP_BOUND caller
    // still connects and delivers media cleanly.
    flood_sockets.clear();
    std::this_thread::sleep_for(milliseconds {1200});

    SocketCloser post_group {srt_create_group(SRT_GTYPE_BROADCAST)};
    REQUIRE(post_group.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        post_group.handle, caller_kp, listener_kp, true, false, 0, 4000);
    SRTSOCKET post_accepted_handle = SRT_INVALID_SOCK;
    std::thread post_acceptor([&] {
        post_accepted_handle = srt_accept(listener.handle, nullptr, nullptr);
    });
    SRT_SOCKGROUPCONFIG post_ep = srt_prepare_endpoint(nullptr,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    post_ep.weight = 100;
    const int post_rc = srt_connect_group(post_group.handle, &post_ep, 1);
    if (post_rc == SRT_ERROR) {
        listener.reset();
    }
    post_acceptor.join();
    REQUIRE(post_rc != SRT_ERROR);
    SocketCloser post_accepted {post_accepted_handle};
    REQUIRE(post_accepted.handle != SRT_INVALID_SOCK);
    require_authenticated_acp1(post_group.handle, listener_kp);
    require_authenticated_acp1(post_accepted.handle, caller_kp);

    const std::string check_msg = "post-storm-group-ok";
    SRT_MSGCTRL ctrl = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(post_group.handle, check_msg.data(),
                   static_cast<int>(check_msg.size()), &ctrl),
        static_cast<int>(check_msg.size()));
    std::string received;
    REQUIRE(recv_expected_message(
        post_accepted.handle, received, milliseconds {2000}));
    REQUIRE_EQ(received, check_msg);
}

TEST(peer_auth_flood_budget_enforced_before_callback_on_passwordless_listener)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(5);
    const auto listener_kp = make_keypair(6);

    std::atomic<unsigned> callback_calls {0};
    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp, true, false, 0, 500);
    REQUIRE_EQ(srt_listen_callback(
                   listener.handle,
                   [](void* opaque, SRTSOCKET, int, const sockaddr*,
                       const char*) -> int {
                       static_cast<std::atomic<unsigned>*>(opaque)->fetch_add(
                           1U, std::memory_order_relaxed);
                       return -1;
                   },
                   &callback_calls),
        0);

    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);

    const auto record = SocketRegistry::instance().find(listener.handle);
    REQUIRE(record != nullptr);
    const auto runtime = record->listener_runtime;
    REQUIRE(runtime != nullptr);
    const auto channel = record->channel;
    REQUIRE(channel != nullptr);
    REQUIRE(ListenerRuntimeTestAccess::pause_results(*runtime));
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, IpEndpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    struct HookCleanup {
        std::shared_ptr<DatagramChannel> channel;
        std::shared_ptr<ListenerRuntime> runtime;
        ~HookCleanup()
        {
            if (channel) {
                channel->set_send_hook_for_testing(nullptr, nullptr);
            }
            if (runtime) {
                ListenerRuntimeTestAccess::resume_results(*runtime);
            }
        }
    } hook_cleanup {channel, runtime};

    const auto make_proposal = [&](IpEndpoint peer,
                                   std::uint32_t caller_socket_id) {
        StatelessListenerHandshakeRouter::Configuration configuration;
        {
            std::lock_guard lock(record->mutex);
            configuration.listener_socket_id = record->protocol_socket_id;
            configuration.cookie_secret = record->listener_cookie_secret;
        }
        ListenerHandshakeAdmissionSteps steps {configuration};
        HandshakeEnvelope envelope;
        envelope.peer = peer;
        envelope.message.packet.version = handshake_version_4;
        envelope.message.packet.extension_field = udt_datagram_socket_type;
        envelope.message.packet.request = HandshakeRequest::induction;
        envelope.message.packet.socket_id = caller_socket_id;
        envelope.message.packet.initial_sequence = SequenceNumber {1};
        envelope.message.packet.maximum_transmission_unit = 1500;
        envelope.message.packet.flow_window = 8192;
        const auto induction = steps.receive(envelope, 0);
        REQUIRE_EQ(induction.kind, ListenerHandshakeAdmissionStepKind::send);

        envelope.control.destination_socket_id =
            configuration.listener_socket_id;
        envelope.message.packet.version = handshake_version_5;
        envelope.message.packet.request = HandshakeRequest::conclusion;
        envelope.message.packet.syn_cookie =
            induction.response.packet.syn_cookie;
        envelope.message.packet.extension_field = 1U;
        envelope.message.has_handshake_extension = true;
        envelope.message.extension_type =
            HandshakeExtensionType::handshake_request;
        envelope.message.extension_parameters =
            SocketOptions {}.handshake_parameters();
        const auto admitted = steps.receive(envelope, 0);
        REQUIRE_EQ(admitted.kind, ListenerHandshakeAdmissionStepKind::admit);
        return admitted.admission;
    };

    const auto complete_rejected = [&] {
        const auto actor = ListenerRuntimeTestAccess::actor(*runtime);
        REQUIRE(actor != nullptr);
        const auto deadline = Clock::now() + seconds {3};
        while (
            actor->snapshot().queued_results == 0U && Clock::now() < deadline) {
            std::this_thread::yield();
        }
        ListenerConnectionSetupActorResult result;
        REQUIRE(actor->try_pop(result));
        REQUIRE_EQ(
            result.setup.outcome, ListenerConnectionSetupOutcome::rejected);
        (void)ListenerRuntimeTestAccess::complete(*runtime, result);
    };

    const auto now = Clock::time_point {};
    const auto registered_before = SocketRegistry::instance().size();

    // Exhaust the per-source burst (32 tokens) on a passwordless PEERAUTH
    // listener even though every attempt is rejected in srt_listen_callback.
    for (unsigned i = 0; i < ListenerAdmissionBudget::source_burst; ++i) {
        const auto peer =
            IpEndpoint::loopback(static_cast<std::uint16_t>(18000U + i));
        const auto incoming = ListenerRuntimeTestAccess::admit(
            *runtime, record, make_proposal(peer, 0x6000U + i), now);
        REQUIRE(incoming != SRT_INVALID_SOCK);
        complete_rejected();
    }
    REQUIRE_EQ(callback_calls.load(std::memory_order_relaxed),
        ListenerAdmissionBudget::source_burst);
    REQUIRE_EQ(SocketRegistry::instance().size(), registered_before);

    // Further cookie-valid conclusions from the same IP (even on fresh ports)
    // are dropped by crypto_budget_ BEFORE invoking srt_listen_callback.
    for (unsigned extra = 0; extra < 2U; ++extra) {
        const auto peer =
            IpEndpoint::loopback(static_cast<std::uint16_t>(19000U + extra));
        const auto incoming = ListenerRuntimeTestAccess::admit(
            *runtime, record, make_proposal(peer, 0x7000U + extra), now);
        REQUIRE_EQ(incoming, SRT_INVALID_SOCK);
        REQUIRE_EQ(last_error().code, SRT_EASYNCRCV);
    }
    REQUIRE_EQ(callback_calls.load(std::memory_order_relaxed),
        ListenerAdmissionBudget::source_burst);
    REQUIRE_EQ(SocketRegistry::instance().size(), registered_before);

    // A distinct source IP is unaffected at the same timestamp.
    auto other_source = IpEndpoint::loopback(19100);
    other_source.address[3] = 25;
    const auto other_incoming = ListenerRuntimeTestAccess::admit(
        *runtime, record, make_proposal(other_source, 0x7100U), now);
    REQUIRE(other_incoming != SRT_INVALID_SOCK);
    complete_rejected();
    REQUIRE_EQ(callback_calls.load(std::memory_order_relaxed),
        ListenerAdmissionBudget::source_burst + 1U);

    // After 1 second, the original source replenishes tokens and recovers.
    const auto recovered = ListenerRuntimeTestAccess::admit(*runtime, record,
        make_proposal(IpEndpoint::loopback(19200), 0x7200U), now + seconds {1});
    REQUIRE(recovered != SRT_INVALID_SOCK);
    complete_rejected();
    REQUIRE_EQ(callback_calls.load(std::memory_order_relaxed),
        ListenerAdmissionBudget::source_burst + 2U);
    REQUIRE_EQ(SocketRegistry::instance().size(), registered_before);
}

TEST(peer_auth_flood_forged_m3_rejects_and_releases_slots_under_default_quota)
{
    SrtSessionGuard guard;
    const auto caller_kp = make_keypair(7);
    const auto listener_kp = make_keypair(8);

    SocketCloser listener {srt_create_socket()};
    REQUIRE(listener.handle != SRT_INVALID_SOCK);
    // Default SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP == 2.
    configure_peer_auth_handle(
        listener.handle, listener_kp, caller_kp, false, false, 0, 4000);
    const auto bind_addr = loopback_address();
    REQUIRE_EQ(
        srt_bind(listener.handle, reinterpret_cast<const sockaddr*>(&bind_addr),
            sizeof(bind_addr)),
        0);
    REQUIRE_EQ(srt_listen(listener.handle, 8), 0);
    const auto listen_addr = bound_address(listener.handle);
    const IpEndpoint destination =
        IpEndpoint::loopback(ntohs(listen_addr.sin_port));

    // Six sequential forged-M3 attempts (> default MAX_SETUP_PER_IP = 2)
    // must each be rejected promptly and release their pending setup slot.
    for (unsigned i = 0; i < 6U; ++i) {
        UdpSocket attacker;
        REQUIRE_EQ(attacker.bind(IpEndpoint::loopback(0)), Error::none);
        const auto outcome =
            run_cookie_valid_flood_attempt(attacker, destination, caller_kp,
                listener_kp, false, static_cast<std::uint32_t>(0x8000U + i),
                FloodAction::forged_m3, milliseconds {1500});
        REQUIRE_EQ(outcome, FloodOutcome::rejected);
    }

    // An honest caller arriving immediately afterwards connects without
    // waiting for stale eviction because forged-M3 slots were released cleanly.
    const auto started = Clock::now();
    SocketCloser honest {srt_create_socket()};
    REQUIRE(honest.handle != SRT_INVALID_SOCK);
    configure_peer_auth_handle(
        honest.handle, caller_kp, listener_kp, false, false, 0, 4000);
    SRTSOCKET accepted_handle = SRT_INVALID_SOCK;
    std::thread acceptor([&] {
        accepted_handle = srt_accept(listener.handle, nullptr, nullptr);
    });
    const int honest_rc = srt_connect(honest.handle,
        reinterpret_cast<const sockaddr*>(&listen_addr), sizeof(listen_addr));
    if (honest_rc != 0) {
        listener.reset();
    }
    acceptor.join();
    REQUIRE_EQ(honest_rc, 0);
    SocketCloser accepted {accepted_handle};
    REQUIRE(accepted.handle != SRT_INVALID_SOCK);
    REQUIRE(std::chrono::duration_cast<milliseconds>(Clock::now() - started)
        < milliseconds {1000});
    require_authenticated_acp1(honest.handle, listener_kp);
    require_authenticated_acp1(accepted.handle, caller_kp);
}
