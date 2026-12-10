#include "connect_state_wait.hpp"
#include "test.hpp"
#include "ipv6_probe.hpp"

#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/udp.hpp"
#include "compat/caller_handshake_steps.hpp"
#include "compat/connection.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "compat/socket_io.hpp"
#include "compat/socket_registry.hpp"
#include "srt.h"
#include "srt/access_control.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#  include <fcntl.h>
#  include <unistd.h>
#endif

namespace {

#if defined(_WIN32)
using NativeSocketLength = int;
#else
using NativeSocketLength = socklen_t;
#endif

struct FinalHandshakeGate {
    std::shared_ptr<robotweax::srt::compat::DatagramChannel> channel;
    std::atomic_bool response_observed = false;
    std::atomic_bool release_response = false;
};

struct DistinctPeerInitialSequence {
    std::shared_ptr<robotweax::srt::compat::DatagramChannel> channel;
    std::atomic<std::uint32_t> sequence {0};
};

robotweax::srt::UdpIoResult send_distinct_peer_initial_sequence(
    std::span<const std::byte> bytes, robotweax::srt::IpEndpoint peer,
    void* context) noexcept
{
    auto& test = *static_cast<DistinctPeerInitialSequence*>(context);
    const auto decoded = robotweax::srt::decode_handshake_datagram(bytes);
    if (!decoded
        || decoded.message.packet.request
            != robotweax::srt::HandshakeRequest::conclusion
        || !decoded.message.has_handshake_extension
        || decoded.message.extension_type
            != robotweax::srt::HandshakeExtensionType::handshake_response) {
        return test.channel->socket.send_to(bytes, peer);
    }

    std::array<std::byte, 1'500> response {};
    if (bytes.size() > response.size()) {
        return {.error = robotweax::srt::Error::buffer_too_small};
    }
    std::copy(bytes.begin(), bytes.end(), response.begin());
    // The handshake ISN occupies bytes 24..27 after the SRT control header.
    const auto sequence =
        decoded.message.packet.initial_sequence.next().value();
    for (std::size_t index = 0; index < 4; ++index) {
        response[24 + index] = std::byte {
            static_cast<unsigned char>(sequence >> (24U - 8U * index))};
    }
    test.sequence.store(sequence);
    return test.channel->socket.send_to(
        std::span {response}.first(bytes.size()), peer);
}

struct ReplacedKeyResponse {
    std::shared_ptr<robotweax::srt::compat::DatagramChannel> channel;
    int variant = 0;
    std::atomic_int replacements = 0;

    ~ReplacedKeyResponse()
    {
        channel->set_send_hook_for_testing(nullptr, nullptr);
    }
};

robotweax::srt::UdpIoResult replace_key_response(
    std::span<const std::byte> bytes, robotweax::srt::IpEndpoint peer,
    void* context) noexcept
{
    using namespace robotweax::srt;
    auto& replacement = *static_cast<ReplacedKeyResponse*>(context);
    const auto decoded = decode_handshake_datagram(bytes);
    if (!decoded
        || decoded.message.packet.request != HandshakeRequest::conclusion
        || !decoded.message.has_key_material_extension) {
        return replacement.channel->socket.send_to(bytes, peer);
    }
    HandshakeAction response;
    response.kind = HandshakeActionKind::send;
    response.packet = decoded.message.packet;
    response.has_handshake_extension = decoded.message.has_handshake_extension;
    response.extension_type = decoded.message.extension_type;
    response.extension_parameters = decoded.message.extension_parameters;
    response.has_key_material_extension = replacement.variant != 0;
    response.key_material_extension_type =
        HandshakeExtensionType::key_material_response;
    if (response.has_key_material_extension) {
        const auto state = encode_key_material_state(replacement.variant == 1
                ? CryptoState::no_secret
                : CryptoState::bad_secret);
        std::copy(
            state.begin(), state.end(), response.key_material.bytes.begin());
        response.key_material.size = state.size();
    }
    std::array<std::byte, 1'500> datagram {};
    const auto encoded =
        encode_handshake_datagram(response, decoded.control.timestamp,
            decoded.control.destination_socket_id, datagram);
    if (!encoded) {
        return {.error = encoded.error};
    }
    ++replacement.replacements;
    return replacement.channel->socket.send_to(
        std::span {datagram}.first(encoded.bytes_written), peer);
}

struct InductionReplay {
    ~InductionReplay()
    {
        if (channel != nullptr) {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }
    }

    std::shared_ptr<robotweax::srt::compat::DatagramChannel> channel;
    std::array<std::byte, 1500> induction {};
    std::size_t size = 0;
    unsigned variant = 0;
    bool injected = false;
};

robotweax::srt::UdpIoResult replay_induction_before_conclusion(
    std::span<const std::byte> bytes, robotweax::srt::IpEndpoint peer,
    void* context) noexcept
{
    using namespace robotweax::srt;
    auto& replay = *static_cast<InductionReplay*>(context);
    const auto decoded = decode_handshake_datagram(bytes);
    if (decoded
        && decoded.message.packet.request == HandshakeRequest::induction) {
        HandshakeAction stale;
        stale.kind = HandshakeActionKind::send;
        stale.packet = decoded.message.packet;
        if (replay.variant == 1) {
            stale.packet.encryption_field = 4U;
        }
        if (replay.variant == 2) {
            stale.packet.version = handshake_version_4;
        }
        const auto encoded =
            encode_handshake_datagram(stale, decoded.control.timestamp,
                decoded.control.destination_socket_id, replay.induction);
        if (encoded) {
            replay.size = encoded.bytes_written;
        }
    }
    if (decoded
        && decoded.message.packet.request == HandshakeRequest::conclusion
        && replay.size != 0 && !replay.injected) {
        const auto sent = replay.channel->socket.send_to(
            std::span {replay.induction}.first(replay.size), peer);
        if (!sent) {
            return sent;
        }
        replay.injected = true;
    }
    return replay.channel->socket.send_to(bytes, peer);
}

struct ListenCallbackObservation {
    int calls = 0;
    SRTSOCKET socket = SRT_INVALID_SOCK;
    int handshake_version = 0;
    int peer_family = AF_UNSPEC;
    std::string argument_stream_id;
    std::string socket_stream_id;
    std::int32_t peer_version = 0;
    SRT_GROUP_TYPE incoming_group_type = SRT_GTYPE_E_END;
    bool peer_metadata_observed = false;
    bool select_sender = false;
    bool sender_update_succeeded = false;
    bool option_update_succeeded = false;
};

struct RejectCallbackObservation {
    int calls = 0;
    SRTSOCKET socket = SRT_INVALID_SOCK;
    std::string stream_id;
    bool reason_update_succeeded = false;
};

struct ConnectCallbackObservation {
    std::atomic_int calls = 0;
    std::atomic<SRTSOCKET> socket{SRT_INVALID_SOCK};
    std::atomic_int error_code = SRT_SUCCESS;
    std::atomic_int peer_family = AF_UNSPEC;
    std::atomic_int peer_port = 0;
    std::atomic_int token = 0;
    std::atomic_int socket_state = SRTS_NONEXIST;
    std::atomic_bool peer_name_available = false;
    std::atomic_bool finished = false;
    std::mutex callback_mutex;
    std::condition_variable callback_changed;
    bool block_callback = false;
    bool callback_entered = false;
    bool release_callback = false;
    bool throw_after_callback = false;
};

struct CallbackCleanupObservation {
    std::atomic_int result = SRT_ERROR;
    std::atomic_bool finished = false;
};

struct UnsupportedHsv4PeerObservation {
    bool induction_received = false;
    bool response_sent = false;
};

void answer_with_unsupported_hsv4_induction(robotweax::srt::UdpSocket& peer,
    UnsupportedHsv4PeerObservation& observation) noexcept
{
    std::array<std::byte, 1'500> datagram {};
    const auto ready = peer.wait_readable(2'000);
    if (!ready || !ready.ready) {
        return;
    }
    const auto received = peer.receive_from(datagram);
    if (!received) {
        return;
    }
    const auto induction = robotweax::srt::decode_handshake_datagram(
        std::span {datagram}.first(received.bytes_transferred));
    if (!induction
        || induction.message.packet.version
            != robotweax::srt::handshake_version_4
        || induction.message.packet.request
            != robotweax::srt::HandshakeRequest::induction
        || induction.message.packet.socket_id == 0U) {
        return;
    }
    observation.induction_received = true;

    robotweax::srt::HandshakeAction response;
    response.kind = robotweax::srt::HandshakeActionKind::send;
    response.packet = induction.message.packet;
    response.packet.version = robotweax::srt::handshake_version_4;
    response.packet.encryption_field = 0U;
    response.packet.extension_field = 2U; // UDT_DGRAM
    response.packet.socket_id = 0x7654U;
    response.packet.syn_cookie = 0x1020'3040U;
    const auto encoded = robotweax::srt::encode_handshake_datagram(response,
        robotweax::srt::PacketTimestamp {101U},
        induction.message.packet.socket_id, datagram);
    observation.response_sent = encoded
        && static_cast<bool>(peer.send_to(
            std::span {datagram}.first(encoded.bytes_written), received.peer));
}

struct ScopedSrtRuntime {
    int startup_result = srt_startup();

    ScopedSrtRuntime() = default;

    ~ScopedSrtRuntime()
    {
        if (startup_result == 0) {
            (void)srt_cleanup();
        }
    }

    ScopedSrtRuntime(const ScopedSrtRuntime&) = delete;
    ScopedSrtRuntime& operator=(const ScopedSrtRuntime&) = delete;
};

void observe_connect_result(
    void* opaque,
    SRTSOCKET socket,
    int error_code,
    const sockaddr* peer_address,
    int token)
{
    auto& observation =
        *static_cast<ConnectCallbackObservation*>(opaque);
    observation.socket.store(socket);
    observation.error_code.store(error_code);
    observation.peer_family.store(peer_address != nullptr
            ? peer_address->sa_family
            : AF_UNSPEC);
    if (peer_address != nullptr
        && peer_address->sa_family == AF_INET) {
        observation.peer_port.store(ntohs(
            reinterpret_cast<const sockaddr_in*>(peer_address)->sin_port));
    } else if (peer_address != nullptr
        && peer_address->sa_family == AF_INET6) {
        observation.peer_port.store(ntohs(
            reinterpret_cast<const sockaddr_in6*>(peer_address)->sin6_port));
    }
    observation.token.store(token);
    observation.socket_state.store(srt_getsockstate(socket));

    sockaddr_storage connected_peer{};
    int connected_peer_size = static_cast<int>(sizeof(connected_peer));
    observation.peer_name_available.store(
        srt_getpeername(socket,
            reinterpret_cast<sockaddr*>(&connected_peer),
            &connected_peer_size)
        == 0);
    {
        std::unique_lock lock(observation.callback_mutex);
        observation.callback_entered = true;
        observation.callback_changed.notify_all();
        if (observation.block_callback) {
            observation.callback_changed.wait(lock, [&observation] {
                return observation.release_callback;
            });
        }
    }
    observation.calls.fetch_add(1);
    observation.finished.store(true, std::memory_order_release);
    if (observation.throw_after_callback) {
        throw std::runtime_error{"connect callback test"};
    }
}

bool wait_for_connect_callback(
    const ConnectCallbackObservation& observation,
    std::chrono::milliseconds timeout) noexcept
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!observation.finished.load(std::memory_order_acquire)
        && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    return observation.finished.load(std::memory_order_acquire);
}

bool wait_for_connect_cleanup(
    const std::shared_ptr<robotweax::srt::compat::SocketRecord>& socket,
    std::chrono::milliseconds timeout) noexcept
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        {
            std::lock_guard lock(socket->mutex);
            if (!socket->connect_worker.joinable()
                && socket->connect_handshake_operation == nullptr) {
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    return false;
}

void cleanup_from_connect_callback(
    void* opaque, SRTSOCKET, int, const sockaddr*, int)
{
    auto& observation = *static_cast<CallbackCleanupObservation*>(opaque);
    observation.result.store(srt_cleanup());
    observation.finished.store(true, std::memory_order_release);
}

int observe_listener_connection(
    void* opaque,
    SRTSOCKET socket,
    int handshake_version,
    const sockaddr* peer_address,
    const char* stream_id)
{
    auto& observation =
        *static_cast<ListenCallbackObservation*>(opaque);
    ++observation.calls;
    observation.socket = socket;
    observation.handshake_version = handshake_version;
    observation.peer_family = peer_address != nullptr
        ? peer_address->sa_family
        : AF_UNSPEC;
    observation.argument_stream_id =
        stream_id != nullptr ? stream_id : "";

    std::array<char,
        robotweax::srt::maximum_stream_id_size + 1U>
        observed_stream_id{};
    int observed_stream_id_size =
        static_cast<int>(observed_stream_id.size());
    if (srt_getsockflag(socket, SRTO_STREAMID,
            observed_stream_id.data(),
            &observed_stream_id_size)
        == SRT_ERROR) {
        return SRT_ERROR;
    }
    observation.socket_stream_id = observed_stream_id.data();

    int peer_version_size =
        static_cast<int>(sizeof(observation.peer_version));
    int group_type_size =
        static_cast<int>(sizeof(observation.incoming_group_type));
    observation.peer_metadata_observed =
        srt_getsockflag(socket, SRTO_PEERVERSION,
            &observation.peer_version, &peer_version_size) == 0
        && srt_getsockflag(socket, SRTO_GROUPTYPE,
            &observation.incoming_group_type, &group_type_size) == 0;
    if (!observation.peer_metadata_observed) {
        return SRT_ERROR;
    }

    constexpr std::int32_t callback_connection_timeout = 2'347;
    const bool timeout_update_succeeded =
        srt_setsockflag(socket, SRTO_CONNTIMEO,
            &callback_connection_timeout,
            static_cast<int>(sizeof(callback_connection_timeout)))
        == 0;
    observation.sender_update_succeeded = !observation.select_sender;
    if (observation.select_sender) {
        constexpr bool sender = true;
        observation.sender_update_succeeded =
            srt_setsockflag(socket, SRTO_SENDER,
                &sender, static_cast<int>(sizeof(sender)))
            == 0;
    }
    observation.option_update_succeeded =
        timeout_update_succeeded && observation.sender_update_succeeded;
    return observation.option_update_succeeded ? 0 : SRT_ERROR;
}

int reject_listener_connection(
    void* opaque,
    SRTSOCKET socket,
    int,
    const sockaddr*,
    const char* stream_id)
{
    auto& observation =
        *static_cast<RejectCallbackObservation*>(opaque);
    ++observation.calls;
    observation.socket = socket;
    observation.stream_id = stream_id != nullptr ? stream_id : "";
    observation.reason_update_succeeded =
        srt_setrejectreason(socket, SRT_REJX_OVERLOAD) == 0;
    if (!observation.reason_update_succeeded) {
        return SRT_ERROR;
    }
    throw std::runtime_error{"listener callback rejection"};
}

robotweax::srt::UdpIoResult gate_final_handshake_response(
    std::span<const std::byte> bytes,
    robotweax::srt::Ipv4Endpoint peer,
    void* context) noexcept
{
    auto& gate = *static_cast<FinalHandshakeGate*>(context);
    const auto sent = gate.channel->socket.send_to(bytes, peer);
    if (!sent) {
        return sent;
    }
    const auto decoded =
        robotweax::srt::decode_handshake_datagram(bytes);
    const bool final_response = decoded
        && decoded.message.packet.request
            == robotweax::srt::HandshakeRequest::conclusion
        && decoded.message.has_handshake_extension
        && decoded.message.extension_type
            == robotweax::srt::HandshakeExtensionType::
                handshake_response;
    if (!final_response
        || gate.response_observed.exchange(true)) {
        return sent;
    }

    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::seconds{2};
    while (!gate.release_response.load()
        && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds{1});
    }
    if (gate.release_response.load()) {
        // Keep the accepting thread inside the final send long enough for
        // the channel worker to dispatch the caller's first data packet.
        std::this_thread::sleep_for(
            std::chrono::milliseconds{25});
    }
    return sent;
}

void close_udp_socket(UDPSOCKET socket) noexcept
{
#if defined(_WIN32)
    (void)closesocket(socket);
#else
    (void)::close(socket);
#endif
}

UDPSOCKET create_udp_socket(int family = AF_INET) noexcept
{
#if defined(_WIN32)
    static const bool winsock_initialized = []() noexcept {
        WSADATA data{};
        return WSAStartup(MAKEWORD(2, 2), &data) == 0;
    }();
    if (!winsock_initialized) {
        return INVALID_SOCKET;
    }
#endif
    return ::socket(family, SOCK_DGRAM, IPPROTO_UDP);
}

bool udp_socket_is_closed(UDPSOCKET socket) noexcept
{
#if defined(_WIN32)
    int type = 0;
    int size = static_cast<int>(sizeof(type));
    return getsockopt(socket, SOL_SOCKET, SO_TYPE,
               reinterpret_cast<char*>(&type), &size)
            == SOCKET_ERROR
        && WSAGetLastError() == WSAENOTSOCK;
#else
    errno = 0;
    return fcntl(socket, F_GETFD) == -1
        && errno == EBADF;
#endif
}

#if defined(__linux__)
struct AcquiredUdpPair {
    std::array<int, 2> descriptors {-1, -1};
    std::array<SRTSOCKET, 2> listeners {SRT_INVALID_SOCK, SRT_INVALID_SOCK};
    std::vector<SRTSOCKET> connections;
    sockaddr_storage address {};
    socklen_t address_size = 0;

    ~AcquiredUdpPair()
    {
        for (auto socket : connections) {
            (void)srt_close(socket);
        }
        for (auto socket : listeners) {
            if (socket != SRT_INVALID_SOCK) {
                (void)srt_close(socket);
            }
        }
        for (int descriptor : descriptors) {
            if (descriptor >= 0) {
                close_udp_socket(descriptor);
            }
        }
    }

    void bind(int family, bool reuseport)
    {
        address.ss_family = static_cast<sa_family_t>(family);
        if (family == AF_INET) {
            auto& local = reinterpret_cast<sockaddr_in&>(address);
            local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            address_size = sizeof(local);
        } else {
            auto& local = reinterpret_cast<sockaddr_in6&>(address);
            local.sin6_addr = in6addr_loopback;
            address_size = sizeof(local);
        }
        const int enabled = 1;
        for (std::size_t i = 0; i < descriptors.size(); ++i) {
            descriptors[i] = create_udp_socket(family);
            REQUIRE(descriptors[i] >= 0);
            REQUIRE_EQ(::setsockopt(descriptors[i], SOL_SOCKET, SO_REUSEADDR,
                           &enabled, sizeof(enabled)),
                0);
            if (reuseport) {
                REQUIRE_EQ(::setsockopt(descriptors[i], SOL_SOCKET,
                               SO_REUSEPORT, &enabled, sizeof(enabled)),
                    0);
            }
            REQUIRE_EQ(::bind(descriptors[i],
                           reinterpret_cast<sockaddr*>(&address), address_size),
                0);
            REQUIRE_EQ(
                ::getsockname(descriptors[i],
                    reinterpret_cast<sockaddr*>(&address), &address_size),
                0);
            listeners[i] = srt_create_socket();
            REQUIRE(listeners[i] != SRT_INVALID_SOCK);
        }
    }

    int adopt(std::size_t index)
    {
        const int result =
            srt_bind_acquire(listeners[index], descriptors[index]);
        if (result == 0) {
            descriptors[index] = -1;
        }
        return result;
    }
};

void check_acquired_reuseport_group(int family)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    AcquiredUdpPair group;
    group.bind(
        family, true); // Entire kernel group exists before any listener starts.
    constexpr int timeout = 2'000;
    constexpr int latency = 20;
    const bool sender = true;
    const SRT_TRANSTYPE live = SRTT_LIVE;
    const char secret[] = "test-only-reuseport-passphrase";
    auto configure = [&](SRTSOCKET socket) {
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_TRANSTYPE, &live, sizeof(live)), 0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_LATENCY, &latency, sizeof(latency)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_PASSPHRASE, secret, sizeof(secret) - 1),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
            0);
    };
    for (auto socket : group.listeners) {
        configure(socket);
    }
    REQUIRE_EQ(group.adopt(0), 0);
    REQUIRE_EQ(group.adopt(1), 0);
    const auto first = robotweax::srt::compat::SocketRegistry::instance().find(
        group.listeners[0]);
    const auto second = robotweax::srt::compat::SocketRegistry::instance().find(
        group.listeners[1]);
    REQUIRE(first->channel != second->channel);

    // A normal srt_bind must not silently share one member of the native group.
    const SRTSOCKET ordinary = srt_create_socket();
    REQUIRE(ordinary != SRT_INVALID_SOCK);
    group.connections.push_back(ordinary);
    REQUIRE_EQ(srt_bind(ordinary, reinterpret_cast<sockaddr*>(&group.address),
                   static_cast<int>(group.address_size)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBINDCONFLICT);

    for (auto socket : group.listeners) {
        REQUIRE_EQ(srt_listen(socket, 64), 0);
    }
    std::array<unsigned, 2> accepted_per_member {};
    for (std::uint32_t value = 0; value < 64; ++value) {
        const SRTSOCKET caller = srt_create_socket();
        REQUIRE(caller != SRT_INVALID_SOCK);
        group.connections.push_back(caller);
        configure(caller);
        REQUIRE_EQ(
            srt_setsockflag(caller, SRTO_SENDER, &sender, sizeof(sender)), 0);
        REQUIRE_EQ(
            srt_connect(caller, reinterpret_cast<sockaddr*>(&group.address),
                static_cast<int>(group.address_size)),
            0);
        const SRTSOCKET accepted =
            srt_accept_bond(group.listeners.data(), 2, timeout);
        REQUIRE(accepted != SRT_INVALID_SOCK);
        group.connections.push_back(accepted);
        const auto record =
            robotweax::srt::compat::SocketRegistry::instance().find(accepted);
        if (record->channel == first->channel) {
            ++accepted_per_member[0];
        } else {
            REQUIRE(record->channel == second->channel);
            ++accepted_per_member[1];
        }
        REQUIRE_EQ(srt_sendmsg(caller, reinterpret_cast<const char*>(&value),
                       sizeof(value), -1, 1),
            static_cast<int>(sizeof(value)));
        std::array<char, SRT_LIVE_MAX_PLSIZE> received_buffer {};
        REQUIRE_EQ(srt_recvmsg(accepted, received_buffer.data(),
                       received_buffer.size()),
            static_cast<int>(sizeof(value)));
        std::uint32_t received = 0;
        std::memcpy(&received, received_buffer.data(), sizeof(received));
        REQUIRE_EQ(received, value);
    }
    REQUIRE(accepted_per_member[0] > 0);
    REQUIRE(accepted_per_member[1] > 0);

    // All callers remain connected while later callers join the sealed group.
    // Revisit every established flow after the complete set has connected.
    for (std::uint32_t index = 0; index < 64; ++index) {
        const SRTSOCKET caller = group.connections[1 + 2 * index];
        const SRTSOCKET accepted = group.connections[2 + 2 * index];
        const std::uint32_t value = index + 64;
        REQUIRE_EQ(srt_sendmsg(caller, reinterpret_cast<const char*>(&value),
                       sizeof(value), -1, 1),
            static_cast<int>(sizeof(value)));
        std::array<char, SRT_LIVE_MAX_PLSIZE> received_buffer {};
        REQUIRE_EQ(srt_recvmsg(accepted, received_buffer.data(),
                       received_buffer.size()),
            static_cast<int>(sizeof(value)));
        std::uint32_t received = 0;
        std::memcpy(&received, received_buffer.data(), sizeof(received));
        REQUIRE_EQ(received, value);
        SRT_TRACEBSTATS statistics {};
        REQUIRE_EQ(srt_bstats(accepted, &statistics, 0), 0);
        REQUIRE_EQ(statistics.pktRcvLossTotal, 0);
    }
}

void check_reuseport_outgoing_rejected(int family)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    AcquiredUdpPair group;
    group.bind(family, true);
    REQUIRE_EQ(group.adopt(0), 0);
    REQUIRE_EQ(group.adopt(1), 0);
    // Both callers target the same peer. Rejection precedes route creation,
    // so neither a blocking timeout nor asynchronous setup can hide the error.
    for (bool rendezvous : {false, true}) {
        for (bool synchronous : {true, false}) {
            for (auto socket : group.listeners) {
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS, &rendezvous,
                               sizeof(rendezvous)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVSYN, &synchronous,
                               sizeof(synchronous)),
                    0);
                REQUIRE_EQ(srt_connect(socket,
                               reinterpret_cast<sockaddr*>(&group.address),
                               static_cast<int>(group.address_size)),
                    SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
                REQUIRE_EQ(srt_getsockstate(socket), SRTS_OPENED);
                const auto record =
                    robotweax::srt::compat::SocketRegistry::instance().find(
                        socket);
                REQUIRE(record->connect_handshake_operation == nullptr);
                REQUIRE(record->runtime == nullptr);
                REQUIRE(!record->channel->running());
            }
        }
    }
    // Closing a member must not turn a previously shared channel into a caller.
    REQUIRE_EQ(srt_close(group.listeners[1]), 0);
    group.listeners[1] = SRT_INVALID_SOCK;
    REQUIRE_EQ(srt_connect(group.listeners[0],
                   reinterpret_cast<sockaddr*>(&group.address),
                   static_cast<int>(group.address_size)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    const bool rendezvous = false;
    REQUIRE_EQ(srt_setsockflag(group.listeners[0], SRTO_RENDEZVOUS, &rendezvous,
                   sizeof(rendezvous)),
        0);
    REQUIRE_EQ(srt_listen(group.listeners[0], 1), 0);
}
#endif

} // namespace

TEST(srt_compat_bind_acquire_reuseport_routes_distinct_ipv4_channels)
{
#if defined(__linux__)
    check_acquired_reuseport_group(AF_INET);
#else
    SKIP_UNLESS(false, "Linux SO_REUSEPORT distribution test");
#endif
}

TEST(srt_compat_bind_acquire_reuseport_routes_distinct_ipv6_channels)
{
#if defined(__linux__)
    SKIP_WITHOUT_IPV6_LOOPBACK();
    check_acquired_reuseport_group(AF_INET6);
#else
    SKIP_UNLESS(false, "Linux SO_REUSEPORT distribution test");
#endif
}

TEST(srt_compat_bind_acquire_reuseaddr_does_not_allow_distinct_channels)
{
#if defined(__linux__)
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    AcquiredUdpPair group;
    group.bind(AF_INET, false);
    REQUIRE_EQ(group.adopt(0), 0);
    REQUIRE_EQ(group.adopt(1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBINDCONFLICT);
    REQUIRE(!udp_socket_is_closed(
        group.descriptors[1])); // Failed adoption keeps caller ownership.
#else
    SKIP_UNLESS(false, "Linux adopted endpoint conflict test");
#endif
}

TEST(srt_compat_bind_acquire_reuseport_rejects_duplicate_native_socket)
{
#if defined(__linux__)
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    AcquiredUdpPair group;
    group.bind(AF_INET, true);
    const int original = group.descriptors[0];
    REQUIRE_EQ(group.adopt(0), 0);
    close_udp_socket(group.descriptors[1]);
    group.descriptors[1] = ::dup(original);
    REQUIRE(group.descriptors[1] >= 0);
    REQUIRE_EQ(group.adopt(1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBINDCONFLICT);
    REQUIRE(!udp_socket_is_closed(group.descriptors[1]));
#else
    SKIP_UNLESS(false, "Linux native socket identity test");
#endif
}

TEST(srt_compat_bind_acquire_reuseport_rejects_outgoing_ipv4_group)
{
#if defined(__linux__)
    check_reuseport_outgoing_rejected(AF_INET);
#else
    SKIP_UNLESS(false, "Linux reuseport caller restriction test");
#endif
}

TEST(srt_compat_bind_acquire_reuseport_rejects_outgoing_ipv6_group)
{
#if defined(__linux__)
    SKIP_WITHOUT_IPV6_LOOPBACK();
    check_reuseport_outgoing_rejected(AF_INET6);
#else
    SKIP_UNLESS(false, "Linux reuseport caller restriction test");
#endif
}

TEST(srt_compat_bind_acquire_single_reuseport_socket_retains_caller_support)
{
#if defined(__linux__)
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    AcquiredUdpPair group;
    group.bind(AF_INET, true);
    close_udp_socket(group.descriptors[1]);
    group.descriptors[1] = -1;
    REQUIRE_EQ(group.adopt(0), 0);
    sockaddr_in peer {};
    peer.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(group.listeners[1], reinterpret_cast<sockaddr*>(&peer),
                   sizeof(peer)),
        0);
    int size = sizeof(peer);
    REQUIRE_EQ(srt_getsockname(group.listeners[1],
                   reinterpret_cast<sockaddr*>(&peer), &size),
        0);
    REQUIRE_EQ(srt_listen(group.listeners[1], 1), 0);
    REQUIRE_EQ(srt_connect(group.listeners[0],
                   reinterpret_cast<sockaddr*>(&peer), size),
        0);
    const SRTSOCKET accepted = srt_accept(group.listeners[1], nullptr, nullptr);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    group.connections.push_back(accepted);
    const char payload[] = "single acquired caller";
    REQUIRE_EQ(srt_sendmsg(group.listeners[0], payload, sizeof(payload), -1, 1),
        static_cast<int>(sizeof(payload)));
    std::array<char, SRT_LIVE_MAX_PLSIZE> received {};
    REQUIRE_EQ(srt_recvmsg(accepted, received.data(), received.size()),
        static_cast<int>(sizeof(payload)));
    REQUIRE_EQ(std::memcmp(received.data(), payload, sizeof(payload)), 0);
#else
    SKIP_UNLESS(false, "Linux single reuseport caller compatibility test");
#endif
}

TEST(srt_compat_bind_acquire_reuseport_rejects_group_after_caller_setup)
{
#if defined(__linux__)
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    AcquiredUdpPair group;
    group.bind(AF_INET, true);
    REQUIRE_EQ(group.adopt(0), 0);
    const bool synchronous = false;
    REQUIRE_EQ(srt_setsockflag(group.listeners[0], SRTO_RCVSYN, &synchronous,
                   sizeof(synchronous)),
        0);
    REQUIRE_EQ(srt_connect(group.listeners[0],
                   reinterpret_cast<sockaddr*>(&group.address),
                   static_cast<int>(group.address_size)),
        0);
    REQUIRE_EQ(group.adopt(1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBINDCONFLICT);
    REQUIRE(!udp_socket_is_closed(group.descriptors[1]));
#else
    SKIP_UNLESS(false, "Linux caller/adoption ordering test");
#endif
}

static_assert(sizeof(SRTSOCKET) == sizeof(std::int32_t));
static_assert(SRT_INVALID_SOCK == -1);
#if defined(_WIN32)
static_assert(SYSSOCKET_INVALID == INVALID_SOCKET);
#else
static_assert(SYSSOCKET_INVALID == -1);
#endif
static_assert(SRT_VERSION_FEAT_HSv5 == 0x010300);
static_assert(SRT_VERSION_VALUE == 0x010507);
static_assert(SRTO_ISN == 3);
static_assert(SRTO_REUSEADDR == 15);
static_assert(SRTO_IPV6ONLY == 54);
static_assert(SRTO_RETRANSMITALGO == 61);
static_assert(SRTO_PACKETFILTER == 60);
static_assert(SRTO_STREAMID == 46);
static_assert(SRTS_NONEXIST == 9);
static_assert(MJ_UNKNOWN == -1);
static_assert(MJ_SETUP == 1);
static_assert(MJ_PEERERROR == 7);
static_assert(sizeof(CodeMajor) == sizeof(int));
static_assert(MN_NONE == 0);
static_assert(MN_INVALMSGAPI == 9);
static_assert(MN_BUSYPORT == 15);
static_assert(MN_CONGESTION == 4);
static_assert(sizeof(CodeMinor) == sizeof(int));
static_assert(offsetof(SRT_MSGCTRL, srctime) == 16);
static_assert(offsetof(SRT_MSGCTRL, pktseq) == 24);
static_assert(offsetof(SRT_MSGCTRL, msgno) == 28);
static_assert(SRT_EPOLL_IN == 0x1);
static_assert(SRT_EPOLL_OUT == 0x4);
static_assert(SRT_EPOLL_ERR == 0x8);
static_assert(SRT_REJ_TIMEOUT == 16);
static_assert(SRT_KM_S_BADCRYPTOMODE == 5);
static_assert(SRT_KM_S_E_SIZE == 6);
#ifdef ENABLE_AEAD_API_PREVIEW
static_assert(SRTO_CRYPTOMODE == 62);
#ifdef ENABLE_MAXREXMITBW
static_assert(SRTO_E_SIZE == 64);
#else
static_assert(SRTO_E_SIZE == 63);
#endif
static_assert(SRT_REJ_CRYPTO == 17);
static_assert(SRT_REJ_E_SIZE == 18);
#else
static_assert(SRT_REJ_E_SIZE == 17);
#endif
static_assert(SRT_REJC_PREDEFINED == 1'000);
static_assert(static_cast<std::uint32_t>(SRT_EPOLL_ET)
    == 0x8000'0000U);
static_assert(sizeof(SRT_EPOLL_EVENT) == 8);
static_assert(offsetof(SRT_EPOLL_EVENT, events) == 4);
static_assert(sizeof(SRT_TRACEBSTATS) == 496);
static_assert(offsetof(SRT_TRACEBSTATS, byteSentTotal) == 80);
static_assert(offsetof(SRT_TRACEBSTATS, usPktSndPeriod) == 304);
static_assert(
    offsetof(SRT_TRACEBSTATS, pktSentUniqueTotal) == 432);
static_assert(SRT_GTYPE_UNDEFINED == 0);
static_assert(SRT_GTYPE_BROADCAST == 1);
static_assert(SRT_GTYPE_BACKUP == 2);
static_assert(SRT_GTYPE_E_END == 3);
static_assert(SRT_GST_PENDING == 0);
static_assert(SRT_GST_IDLE == 1);
static_assert(SRT_GST_RUNNING == 2);
static_assert(SRT_GST_BROKEN == 3);
static_assert(sizeof(SRT_SOCKGROUPDATA) == 160);
static_assert(offsetof(SRT_SOCKGROUPDATA, peeraddr) == 8);
static_assert(offsetof(SRT_SOCKGROUPDATA, weight) == 140);
static_assert(offsetof(SRT_SOCKGROUPDATA, token) == 152);
// The config pointer changes both padding and trailing offsets on Win32.
// Keep exact ABI checks for both pointer widths; do not alter the public layout.
static_assert(sizeof(void*) == 4 || sizeof(void*) == 8);
static_assert(sizeof(SRT_SOCKGROUPCONFIG) == (sizeof(void*) == 8 ? 288 : 280));
static_assert(offsetof(SRT_SOCKGROUPCONFIG, srcaddr) == 8);
static_assert(offsetof(SRT_SOCKGROUPCONFIG, peeraddr) == 136);
static_assert(offsetof(SRT_SOCKGROUPCONFIG, weight) == 264);
static_assert(
    offsetof(SRT_SOCKGROUPCONFIG, config) == (sizeof(void*) == 8 ? 272 : 268));
static_assert(
    offsetof(SRT_SOCKGROUPCONFIG, token) == (sizeof(void*) == 8 ? 284 : 276));

TEST(compat_group_accept_bond_and_connect_validation_are_explicit)
{
    REQUIRE_EQ(srt_create_group(SRT_GTYPE_UNDEFINED),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    REQUIRE_EQ(srt_accept_bond(nullptr, 0, 0),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(srt_connect_group(17, nullptr, 0),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
}

TEST(srt_accept_bond_validates_listeners_and_reports_timeout)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);

    const SRTSOCKET unused = 0;
    REQUIRE_EQ(srt_accept_bond(&unused, 0, 0),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    const SRTSOCKET invalid = 987'654'321;
    REQUIRE_EQ(srt_accept_bond(&invalid, 1, 0),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_accept_bond(&socket, 1, 0),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOLISTEN);
    REQUIRE_EQ(srt_accept_bond(&socket, 1, -2),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (srt_bind(socket,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        REQUIRE_EQ(srt_close(socket), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(socket, 1), 0);
    REQUIRE_EQ(srt_accept_bond(&socket, 1, 0),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ETIMEOUT);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_accept_bond(&socket, 1, 0),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    const SRTSOCKET group =
        srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(group != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_accept_bond(&group, 1, 0),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_close(group), 0);
}

TEST(srt_accept_bond_accepts_the_first_ready_of_multiple_listeners)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);

    constexpr std::int32_t connection_timeout_milliseconds = 2'000;
    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET first = srt_create_socket();
    const SRTSOCKET second = srt_create_socket();
    REQUIRE(first != SRT_INVALID_SOCK);
    REQUIRE(second != SRT_INVALID_SOCK);
    if (srt_bind(first,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR
        || srt_bind(second,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        REQUIRE_EQ(srt_close(first), 0);
        REQUIRE_EQ(srt_close(second), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(first, 1), 0);
    REQUIRE_EQ(srt_listen(second, 1), 0);

    sockaddr_in second_name{};
    int second_name_size = static_cast<int>(sizeof(second_name));
    REQUIRE_EQ(srt_getsockname(second,
                   reinterpret_cast<sockaddr*>(&second_name),
                   &second_name_size),
        0);

    const std::array<SRTSOCKET, 2> listeners{second, first};
    std::atomic<SRTSOCKET> accepted{SRT_INVALID_SOCK};
    std::atomic<int> accept_error{SRT_SUCCESS};
    std::thread accept_thread([&] {
        accepted.store(srt_accept_bond(
            listeners.data(), static_cast<int>(listeners.size()),
            connection_timeout_milliseconds));
        accept_error.store(srt_getlasterror(nullptr));
    });

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &connection_timeout_milliseconds,
                   static_cast<int>(
                       sizeof(connection_timeout_milliseconds))),
        0);
    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&second_name),
        static_cast<int>(sizeof(second_name)));
    if (connect_result == SRT_ERROR) {
        (void)srt_close(first);
        (void)srt_close(second);
    }
    accept_thread.join();

    REQUIRE_EQ(connect_result, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);
    REQUIRE_EQ(accept_error.load(), SRT_SUCCESS);

    sockaddr_in accepted_local{};
    int accepted_local_size = static_cast<int>(sizeof(accepted_local));
    REQUIRE_EQ(srt_getsockname(accepted.load(),
                   reinterpret_cast<sockaddr*>(&accepted_local),
                   &accepted_local_size),
        0);
    REQUIRE_EQ(accepted_local.sin_port, second_name.sin_port);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(first), 0);
    REQUIRE_EQ(srt_close(second), 0);
}

TEST(srt_accept_bond_wakes_when_a_listener_closes)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);

    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        REQUIRE_EQ(srt_close(listener), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);

    std::atomic<SRTSOCKET> accepted{SRT_INVALID_SOCK};
    std::atomic<int> accept_error{SRT_SUCCESS};
    std::thread accept_thread([&] {
        accepted.store(srt_accept_bond(&listener, 1, 500));
        accept_error.store(srt_getlasterror(nullptr));
    });
    std::this_thread::sleep_for(std::chrono::milliseconds{10});
    REQUIRE_EQ(srt_close(listener), 0);
    accept_thread.join();

    REQUIRE_EQ(accepted.load(), SRT_INVALID_SOCK);
    REQUIRE_EQ(accept_error.load(), SRT_EINVSOCK);
}

TEST(compat_caller_routes_conclusion_for_standard_and_haivision_induction)
{
    constexpr std::uint32_t local_socket_id = 17U;
    REQUIRE_EQ(
        robotweax::srt::compat::caller_conclusion_destination(
            local_socket_id, 91U),
        91U);
    REQUIRE_EQ(
        robotweax::srt::compat::caller_conclusion_destination(
            local_socket_id, local_socket_id),
        0U);
    REQUIRE_EQ(
        robotweax::srt::compat::caller_conclusion_destination(
            local_socket_id, 0U),
        0U);
}

TEST(srt_compat_lifecycle_matches_the_v1_5_5_contract)
{
    srt_clearlasterror();
    REQUIRE_EQ(srt_startup(), 0);
    REQUIRE_EQ(srt_startup(), 0);

    const SRTSOCKET first = srt_create_socket();
    const SRTSOCKET second = srt_socket(0, 0, 0);
    REQUIRE(first != SRT_INVALID_SOCK);
    REQUIRE(second != SRT_INVALID_SOCK);
    REQUIRE(first != second);
    REQUIRE_EQ(srt_getsockstate(first), SRTS_INIT);
    REQUIRE_EQ(srt_getsockstate(123'456'789), SRTS_NONEXIST);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_SUCCESS);

    REQUIRE_EQ(srt_close(first), 0);
    REQUIRE_EQ(srt_getsockstate(first), SRTS_CLOSED);
    REQUIRE_EQ(srt_close(first), 0);
    REQUIRE_EQ(srt_close(123'456'789), 0);

    REQUIRE_EQ(srt_cleanup(), 0);
    REQUIRE_EQ(srt_getsockstate(second), SRTS_INIT);
    REQUIRE_EQ(srt_cleanup(), 0);
    REQUIRE_EQ(srt_getsockstate(second), SRTS_NONEXIST);

    const SRTSOCKET after_cleanup = srt_create_socket();
    REQUIRE(after_cleanup != first);
    REQUIRE(after_cleanup != second);
    REQUIRE_EQ(srt_getsockstate(first), SRTS_NONEXIST);
    REQUIRE_EQ(srt_close(after_cleanup), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_listener_callback_registration_validates_socket_state)
{
    ListenCallbackObservation observation;
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    REQUIRE_EQ(srt_listen_callback(socket,
                   observe_listener_connection, &observation),
        0);
    REQUIRE_EQ(srt_listen_callback(socket, nullptr, nullptr), 0);
    REQUIRE_EQ(srt_listen_callback(
                   123'456'789, observe_listener_connection, &observation),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_listen_callback(
                   socket, observe_listener_connection, &observation),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_connect_callback_registration_validates_socket_state)
{
    ConnectCallbackObservation observation;
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    REQUIRE_EQ(srt_connect_callback(socket,
                   observe_connect_result, &observation),
        0);
    REQUIRE_EQ(srt_connect_callback(socket, nullptr, nullptr), 0);
    REQUIRE_EQ(srt_connect_callback(
                   123'456'789, observe_connect_result, &observation),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    auto channel = std::make_shared<robotweax::srt::compat::DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, robotweax::srt::Ipv4Endpoint,
            void*) noexcept -> robotweax::srt::UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    auto runtime = std::make_shared<robotweax::srt::compat::ConnectionRuntime>(
        robotweax::srt::compat::ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = robotweax::srt::Ipv4Endpoint::loopback(9'100),
            .peer_socket_id = 42,
            .initial_sequence = robotweax::srt::SequenceNumber {1},
            .flow_window_packets = 64,
            .options = record->native_options,
        });
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTED;
        record->peer_endpoint = robotweax::srt::Ipv4Endpoint::loopback(9'100);
        record->runtime = runtime;
    }
    // Live connected sockets accept installation and clearing (matching 1.5.7).
    REQUIRE_EQ(
        srt_connect_callback(socket, observe_connect_result, &observation), 0);
    REQUIRE_EQ(srt_connect_callback(socket, nullptr, nullptr), 0);
    REQUIRE_EQ(
        srt_connect_callback(socket, observe_connect_result, &observation), 0);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(
        srt_connect_callback(socket, observe_connect_result, &observation),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_peer_metadata_options_are_read_only_and_contextual)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    std::int32_t value = -1;
    int value_size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_PEERVERSION, &value, &value_size),
        0);
    REQUIRE_EQ(value, 0);

    value = -1;
    value_size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_GROUPTYPE, &value, &value_size),
        0);
    REQUIRE_EQ(value, static_cast<std::int32_t>(SRT_GTYPE_UNDEFINED));

    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PEERVERSION,
                   &value, static_cast<int>(sizeof(value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_GROUPTYPE,
                   &value, static_cast<int>(sizeof(value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        record->listen_callback_active = true;
        record->incoming_group_type = SRT_GTYPE_BACKUP;
    }
    value_size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_PEERVERSION, &value, &value_size),
        0);
    REQUIRE_EQ(value, 0);
    value_size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_GROUPTYPE, &value, &value_size),
        0);
    REQUIRE_EQ(value, static_cast<std::int32_t>(SRT_GTYPE_BACKUP));

    {
        std::lock_guard lock(record->mutex);
        record->listen_callback_active = false;
        record->peer_srt_version = 0x0001'0402U;
    }
    value_size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_PEERVERSION, &value, &value_size),
        0);
    REQUIRE_EQ(value, 0x0001'0402);
    value_size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_GROUPTYPE, &value, &value_size),
        0);
    REQUIRE_EQ(value, static_cast<std::int32_t>(SRT_GTYPE_UNDEFINED));

    value_size = static_cast<int>(sizeof(value) - 1U);
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_PEERVERSION, &value, &value_size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_exposes_the_initial_sequence_number_as_read_only)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::int32_t initial_sequence = -1;
    int size = static_cast<int>(sizeof(initial_sequence));
    REQUIRE_EQ(
        srt_getsockflag(
            socket, SRTO_ISN, &initial_sequence, &size),
        0);
    REQUIRE_EQ(size, static_cast<int>(sizeof(initial_sequence)));
    REQUIRE(initial_sequence >= 0);
    REQUIRE(initial_sequence <= 0x7fff'ffff);

    std::int32_t legacy_value = -1;
    size = static_cast<int>(sizeof(legacy_value));
    REQUIRE_EQ(
        srt_getsockopt(
            socket, 0, SRTO_ISN, &legacy_value, &size),
        0);
    REQUIRE_EQ(legacy_value, initial_sequence);

    size = static_cast<int>(sizeof(initial_sequence) - 1U);
    REQUIRE_EQ(
        srt_getsockflag(
            socket, SRTO_ISN, &initial_sequence, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    const std::int32_t replacement = 123;
    REQUIRE_EQ(
        srt_setsockflag(
            socket, SRTO_ISN, &replacement,
            static_cast<int>(sizeof(replacement))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    size = static_cast<int>(sizeof(initial_sequence));
    REQUIRE_EQ(
        srt_getsockflag(
            socket, SRTO_ISN, &initial_sequence, &size),
        0);
    REQUIRE_EQ(initial_sequence, legacy_value);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_exposes_reference_defaults_and_validated_live_options)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    bool boolean_value = false;
    int size = static_cast<int>(sizeof(boolean_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_SNDSYN, &boolean_value, &size), 0);
    REQUIRE(boolean_value);
    REQUIRE_EQ(size, static_cast<int>(sizeof(bool)));

    std::int32_t integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_FC, &integer_value, &size), 0);
    REQUIRE_EQ(integer_value, 25'600);

    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_MSS,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 1'500);

    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_SNDBUF,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 12'058'624);
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_RCVBUF,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 12'058'624);
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_UDP_SNDBUF,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 65'536);
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_UDP_RCVBUF,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 12'288'000);

    integer_value = 131'072;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_UDP_SNDBUF,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = 1'048'576;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_UDP_RCVBUF,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_UDP_SNDBUF,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 131'072);
    integer_value = 1'499;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_UDP_RCVBUF,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_UDP_RCVBUF,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 1'500);

    std::int64_t wide_value = 0;
    size = static_cast<int>(sizeof(wide_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_MAXBW, &wide_value, &size), 0);
    REQUIRE_EQ(wide_value, -1);

    wide_value = -1;
    size = static_cast<int>(sizeof(wide_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_MININPUTBW, &wide_value, &size),
        0);
    REQUIRE_EQ(wide_value, 0);
    wide_value = 250'000;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_MININPUTBW, &wide_value,
                   static_cast<int>(sizeof(wide_value))),
        0);
    wide_value = -1;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_MININPUTBW, &wide_value,
                   static_cast<int>(sizeof(wide_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    boolean_value = false;
    size = static_cast<int>(sizeof(boolean_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_DRIFTTRACER, &boolean_value, &size),
        0);
    REQUIRE(boolean_value);
    boolean_value = false;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_DRIFTTRACER, &boolean_value,
                   static_cast<int>(sizeof(boolean_value))),
        0);

    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_MINVERSION, &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 0x0001'0000);
    integer_value = 0x0001'0500;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_MINVERSION, &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = -1;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_MINVERSION, &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    linger linger_value{};
    size = static_cast<int>(sizeof(linger_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_LINGER,
                   &linger_value, &size),
        0);
    REQUIRE_EQ(linger_value.l_onoff, 0);
    REQUIRE_EQ(linger_value.l_linger, 0);

    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_PAYLOADSIZE, &integer_value, &size), 0);
    REQUIRE_EQ(integer_value, SRT_LIVE_DEF_PLSIZE);

    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_CONNTIMEO, &integer_value, &size), 0);
    REQUIRE_EQ(integer_value, 3'000);

    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_PEERIDLETIMEO,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 5'000);
    integer_value = -1;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_LOSSMAXTTL,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 0);
    REQUIRE_EQ(size, static_cast<int>(sizeof(integer_value)));
    integer_value = 5;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_LOSSMAXTTL,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_LOSSMAXTTL,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 5);
    integer_value = -1;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_LOSSMAXTTL,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    for (const int timeout_ms : {0, 1, 100}) {
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_PEERIDLETIMEO, &timeout_ms,
                       sizeof(timeout_ms)),
            0);
        integer_value = -1;
        size = sizeof(integer_value);
        REQUIRE_EQ(
            srt_getsockflag(socket, SRTO_PEERIDLETIMEO, &integer_value, &size),
            0);
        REQUIRE_EQ(integer_value, timeout_ms);
    }
    integer_value = 7'500;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PEERIDLETIMEO,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = -1;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PEERIDLETIMEO,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_SNDTIMEO, &integer_value, &size), 0);
    REQUIRE_EQ(integer_value, -1);
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_RCVTIMEO, &integer_value, &size), 0);
    REQUIRE_EQ(integer_value, -1);
    integer_value = 250;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_SNDTIMEO,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        0);

    integer_value = 1'250;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = -1;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    wide_value = 400'000;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_INPUTBW,
                   &wide_value, static_cast<int>(sizeof(wide_value))),
        0);
    wide_value = 500'000;
    REQUIRE_EQ(srt_setsockopt(socket, 0, SRTO_MAXBW,
                   &wide_value, static_cast<int>(sizeof(wide_value))),
        0);
    integer_value = 300;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_LATENCY,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        0);

    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_RCVLATENCY, &integer_value, &size), 0);
    REQUIRE_EQ(integer_value, 300);
    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_PEERLATENCY, &integer_value, &size), 0);
    REQUIRE_EQ(integer_value, 300);

    integer_value = 101;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_OHEADBW,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE(std::strcmp(srt_getlasterror_str(),
                "Operation not supported: Bad parameters")
        == 0);

    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_PBKEYLEN, &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 0);

    constexpr char passphrase[] = "correct horse battery";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE,
                   passphrase,
                   static_cast<int>(sizeof(passphrase) - 1U)),
        0);
    integer_value = 32;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PBKEYLEN,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = 10'000;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_KMREFRESHRATE,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        0);
    integer_value = 1'000;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_KMPREANNOUNCE,
                   &integer_value, static_cast<int>(sizeof(integer_value))),
        0);
    boolean_value = false;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ENFORCEDENCRYPTION,
                   &boolean_value,
                   static_cast<int>(sizeof(boolean_value))),
        0);

    integer_value = 0;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_PBKEYLEN, &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 32);
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_KMREFRESHRATE,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 10'000);
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_KMPREANNOUNCE,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value, 1'000);
    integer_value = -1;
    size = static_cast<int>(sizeof(integer_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_KMSTATE,
                   &integer_value, &size),
        0);
    REQUIRE_EQ(integer_value,
        static_cast<int>(SRT_KM_S_UNSECURED));
    boolean_value = true;
    size = static_cast<int>(sizeof(boolean_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_ENFORCEDENCRYPTION,
                   &boolean_value, &size),
        0);
    REQUIRE(!boolean_value);

    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTED;
    }
    integer_value = 0x0001'0400;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_MINVERSION,
                   &integer_value,
                   static_cast<int>(sizeof(integer_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
    // Options negotiated in the handshake are pre-connection: a connected
    // socket rejects them instead of echoing a value that never applies.
    for (const SRT_SOCKOPT negotiated : {SRTO_LATENCY, SRTO_RCVLATENCY,
             SRTO_PEERLATENCY, SRTO_PAYLOADSIZE, SRTO_RETRANSMITALGO}) {
        int before = -1;
        size = static_cast<int>(sizeof(before));
        REQUIRE_EQ(srt_getsockflag(socket, negotiated, &before, &size), 0);
        integer_value = before + 1;
        REQUIRE_EQ(srt_setsockflag(socket, negotiated, &integer_value,
                       static_cast<int>(sizeof(integer_value))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
        integer_value = -1;
        size = static_cast<int>(sizeof(integer_value));
        REQUIRE_EQ(
            srt_getsockflag(socket, negotiated, &integer_value, &size), 0);
        REQUIRE_EQ(integer_value, before);
    }
    for (const SRT_SOCKOPT negotiated :
        {SRTO_TSBPDMODE, SRTO_TLPKTDROP, SRTO_NAKREPORT}) {
        boolean_value = false;
        REQUIRE_EQ(srt_setsockflag(socket, negotiated, &boolean_value,
                       static_cast<int>(sizeof(boolean_value))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
    }
    boolean_value = true;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_DRIFTTRACER,
                   &boolean_value,
                   static_cast<int>(sizeof(boolean_value))),
        0);
    wide_value = 300'000;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_MININPUTBW,
                   &wide_value,
                   static_cast<int>(sizeof(wide_value))),
        0);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_connection_time_uses_the_public_monotonic_epoch)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_connection_time(socket), 0);
    sockaddr_in local {};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const auto before = srt_time_now();
    REQUIRE_EQ(srt_bind(socket, reinterpret_cast<const sockaddr*>(&local),
                   sizeof(local)),
        0);
    const auto opened = srt_connection_time(socket);
    const auto after = srt_time_now();
    REQUIRE(opened >= before);
    REQUIRE(opened <= after);
    REQUIRE_EQ(srt_connection_time(socket), opened);

    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(group != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_connection_time(group), -1);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_close(group), 0);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_connection_time(socket), -1);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_connection_time(123'456'789), -1);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
}

TEST(srt_compat_mss_is_pre_bind_and_realigns_packet_buffers)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::int32_t value = 1'280;
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_MSS, &value,
                   static_cast<int>(sizeof(value))),
        0);
    int size = static_cast<int>(sizeof(value));
    value = 0;
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_MSS, &value, &size),
        0);
    REQUIRE_EQ(value, 1'280);

    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_SNDBUF, &value, &size),
        0);
    REQUIRE_EQ(value, 10'256'384);
    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_RCVBUF, &value, &size),
        0);
    REQUIRE_EQ(value, 10'256'384);

    for (const std::int32_t invalid : {75, 1'501}) {
        value = invalid;
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_MSS, &value,
                       static_cast<int>(sizeof(value))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    }

    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_srt_buffers_use_aligned_packet_capacity)
{
    constexpr std::int32_t buffer_unit_bytes = 1'472;
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::int32_t value = 1'000'000;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_SNDBUF,
                   &value, static_cast<int>(sizeof(value))),
        0);
    value = 0;
    int size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_SNDBUF,
                   &value, &size),
        0);
    REQUIRE_EQ(value, 679 * buffer_unit_bytes);

    value = 256;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_FC,
                   &value, static_cast<int>(sizeof(value))),
        0);
    value = 1'000'000;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVBUF,
                   &value, static_cast<int>(sizeof(value))),
        0);
    value = 0;
    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_RCVBUF,
                   &value, &size),
        0);
    REQUIRE_EQ(value, 256 * buffer_unit_bytes);

    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE_EQ(record->native_options.send_buffer_packets(), 679U);
        REQUIRE_EQ(record->native_options.receive_buffer_packets(), 256U);
    }

    value = 1;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_SNDBUF,
                   &value, static_cast<int>(sizeof(value))),
        0);
    value = 0;
    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_SNDBUF,
                   &value, &size),
        0);
    REQUIRE_EQ(value, 32 * buffer_unit_bytes);

    value = 0;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVBUF,
                   &value, static_cast<int>(sizeof(value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_packet_filter_option_is_bounded_and_reduces_payload)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::array<char, 64> value{};
    int size = static_cast<int>(value.size());
    REQUIRE_EQ(srt_getsockflag(
            socket, SRTO_PACKETFILTER,
            value.data(), &size),
        0);
    REQUIRE_EQ(size, 0);
    REQUIRE_EQ(value[0], '\0');
    REQUIRE_EQ(srt_setsockflag(
            socket, SRTO_PACKETFILTER,
            nullptr, 0),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_EINVPARAM);

    std::int32_t payload = SRT_LIVE_MAX_PLSIZE;
    REQUIRE_EQ(srt_setsockflag(
            socket, SRTO_PAYLOADSIZE,
            &payload,
            static_cast<int>(sizeof(payload))),
        0);

    constexpr char configuration[] =
        "fec,cols:10,arq:onreq";
    REQUIRE_EQ(srt_setsockflag(
            socket, SRTO_PACKETFILTER,
            configuration,
            static_cast<int>(
                sizeof(configuration) - 1U)),
        0);

    value.fill('\0');
    size = static_cast<int>(value.size());
    REQUIRE_EQ(srt_getsockflag(
            socket, SRTO_PACKETFILTER,
            value.data(), &size),
        0);
    REQUIRE_EQ(size, static_cast<int>(
        sizeof(configuration) - 1U));
    REQUIRE(std::strcmp(value.data(),
        configuration) == 0);

    payload = 0;
    size = static_cast<int>(sizeof(payload));
    REQUIRE_EQ(srt_getsockflag(
            socket, SRTO_PAYLOADSIZE,
            &payload, &size),
        0);
    REQUIRE_EQ(payload,
        static_cast<std::int32_t>(
            SRT_LIVE_MAX_PLSIZE - 4));

    constexpr char invalid[] = "fec,cols:1";
    REQUIRE_EQ(srt_setsockflag(
            socket, SRTO_PACKETFILTER,
            invalid,
            static_cast<int>(
                sizeof(invalid) - 1U)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_EINVPARAM);

    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_stream_id_option_is_bounded_and_round_trips_exact_bytes)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::array<char,
        robotweax::srt::maximum_stream_id_size + 1U> value{};
    int size = static_cast<int>(value.size());
    REQUIRE_EQ(srt_getsockflag(
            socket, SRTO_STREAMID, value.data(), &size),
        0);
    REQUIRE_EQ(size, 0);
    REQUIRE_EQ(value[0], '\0');

    std::array<char,
        robotweax::srt::maximum_stream_id_size> maximum{};
    for (std::size_t index = 0; index < maximum.size(); ++index) {
        maximum[index] = static_cast<char>('a' + index % 26U);
    }
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_STREAMID,
                   maximum.data(), static_cast<int>(maximum.size())),
        0);
    size = static_cast<int>(value.size());
    REQUIRE_EQ(srt_getsockflag(
            socket, SRTO_STREAMID, value.data(), &size),
        0);
    REQUIRE_EQ(size, static_cast<int>(maximum.size()));
    REQUIRE(std::equal(maximum.begin(), maximum.end(), value.begin()));
    REQUIRE_EQ(value[maximum.size()], '\0');

    std::array<char,
        robotweax::srt::maximum_stream_id_size + 1U> too_long{};
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_STREAMID,
                   too_long.data(), static_cast<int>(too_long.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    REQUIRE_EQ(srt_setsockflag(socket, SRTO_STREAMID, nullptr, 0), 0);
    size = static_cast<int>(value.size());
    REQUIRE_EQ(srt_getsockflag(
            socket, SRTO_STREAMID, value.data(), &size),
        0);
    REQUIRE_EQ(size, 0);
    REQUIRE_EQ(value[0], '\0');

    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_rejection_diagnostics_match_the_public_contract)
{
    REQUIRE_EQ(srt_getrejectreason(987'654'321),
        SRT_REJ_UNKNOWN);
    REQUIRE(std::strcmp(
                srt_rejectreason_str(SRT_REJ_TIMEOUT),
                "Connection timeout")
        == 0);
    REQUIRE(std::strcmp(
                srt_rejectreason_str(-1),
                "Unknown or erroneous")
        == 0);
    REQUIRE(std::strcmp(
                srt_rejectreason_str(1'404),
                "Application-defined rejection reason")
        == 0);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getrejectreason(socket), SRT_REJ_UNKNOWN);
    REQUIRE_EQ(srt_setrejectreason(socket, 999), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(srt_setrejectreason(socket, 1'404), 0);
    REQUIRE_EQ(srt_getrejectreason(socket), 1'404);
    REQUIRE_EQ(srt_setrejectreason(987'654'321, 1'404),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

namespace {

void check_connected_local_name(
    robotweax::srt::IpAddressFamily family, bool mapped, bool mixed = false)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;
    for (const bool explicit_address : {false, true}) {
        if ((mapped || mixed) && explicit_address)
            continue;
        struct OwnedSockets {
            std::vector<SRTSOCKET> sockets;
            ~OwnedSockets()
            {
                for (auto it = sockets.rbegin(); it != sockets.rend(); ++it)
                    (void)srt_close(*it);
                (void)srt_cleanup();
            }
            SRTSOCKET create()
            {
                const auto socket = srt_create_socket();
                REQUIRE(socket != SRT_INVALID_SOCK);
                sockets.push_back(socket);
                const std::int32_t timeout = 2'000;
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
                return socket;
            }
        } owned;
        const auto listener = owned.create();
        const auto first = owned.create();
        auto wildcard = family == IpAddressFamily::ipv4
            ? IpEndpoint::any()
            : IpEndpoint::ipv6_any();
        auto concrete = family == IpAddressFamily::ipv4
            ? IpEndpoint::loopback()
            : IpEndpoint::ipv6_loopback();
        if (mapped) {
            concrete = IpEndpoint::ipv6_any();
            concrete.address[10] = concrete.address[11] = 0xff;
            concrete.address[12] = 127;
            concrete.address[15] = 1;
        }
        const auto bind = [&](SRTSOCKET socket, IpEndpoint address) {
            if (family == IpAddressFamily::ipv6) {
                const std::int32_t ipv6_only = (mapped || mixed) ? 0 : 1;
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPV6ONLY, &ipv6_only,
                               sizeof(ipv6_only)),
                    0);
            }
            sockaddr_storage native {};
            int size = sizeof(native);
            REQUIRE_EQ(write_ip_endpoint(address,
                           reinterpret_cast<sockaddr*>(&native), &size),
                0);
            REQUIRE_EQ(
                srt_bind(socket, reinterpret_cast<sockaddr*>(&native), size),
                0);
        };
        const auto name = [&](SRTSOCKET socket) {
            sockaddr_storage native {};
            int size = sizeof(native);
            REQUIRE_EQ(srt_getsockname(
                           socket, reinterpret_cast<sockaddr*>(&native), &size),
                0);
            REQUIRE_EQ(size,
                family == IpAddressFamily::ipv4
                    ? static_cast<int>(sizeof(sockaddr_in))
                    : static_cast<int>(sizeof(sockaddr_in6)));
            IpEndpoint address;
            REQUIRE_EQ(decode_ip_endpoint(reinterpret_cast<sockaddr*>(&native),
                           size, address, true),
                0);
            return address;
        };
        bind(listener, wildcard);
        REQUIRE_EQ(srt_listen(listener, 4), 0);
        const auto listener_binding = name(listener);
        REQUIRE(listener_binding.is_wildcard());
        auto destination = concrete;
        destination.port = listener_binding.port;
        bind(first, explicit_address ? concrete : wildcard);
        const auto binding = name(first);
        REQUIRE_EQ(binding.is_wildcard(), !explicit_address);
        const auto connect_and_accept = [&](SRTSOCKET caller) {
            auto caller_destination = destination;
            if (mixed && caller != first) {
                caller_destination.address.fill(0);
                caller_destination.address[10] =
                    caller_destination.address[11] = 0xff;
                caller_destination.address[12] = 127;
                caller_destination.address[15] = 1;
            }
            sockaddr_storage native {};
            int size = sizeof(native);
            REQUIRE_EQ(write_ip_endpoint(caller_destination,
                           reinterpret_cast<sockaddr*>(&native), &size),
                0);
            REQUIRE_EQ(
                srt_connect(caller, reinterpret_cast<sockaddr*>(&native), size),
                0);
            const auto accepted = srt_accept(listener, nullptr, nullptr);
            REQUIRE(accepted != SRT_INVALID_SOCK);
            owned.sockets.push_back(accepted);
            const auto local = name(caller);
            REQUIRE_EQ(local.address, caller_destination.address);
            REQUIRE_EQ(local.family, family);
            REQUIRE_EQ(local.port, binding.port);
            const auto accepted_local = name(accepted);
            REQUIRE_EQ(accepted_local.address, caller_destination.address);
            REQUIRE_EQ(accepted_local.port, listener_binding.port);
            return accepted;
        };
        const auto first_accepted = connect_and_accept(first);
        REQUIRE_EQ(name(listener), listener_binding);
        // Binding again after connection publication must still find the
        // original wildcard channel, not the connection's route snapshot.
        const auto second = owned.create();
        bind(second, binding);
        REQUIRE_EQ(name(second), binding);
        const auto first_record = SocketRegistry::instance().find(first);
        const auto second_record = SocketRegistry::instance().find(second);
        REQUIRE_EQ(first_record->local_endpoint, binding);
        REQUIRE_EQ(first_record->channel, second_record->channel);
        REQUIRE_EQ(
            first_record->channel->socket.local_endpoint().endpoint, binding);
        const auto second_accepted = connect_and_accept(second);
        REQUIRE_EQ(name(first).address, concrete.address);
        const auto second_name = name(second);
        if (mixed)
            REQUIRE(second_name.address != name(first).address);
        for (const auto pair : {std::pair {first, first_accepted},
                 std::pair {second, second_accepted}}) {
            constexpr char payload[] = "shared local-name payload";
            REQUIRE_EQ(srt_sendmsg(pair.first, payload, sizeof(payload), -1, 1),
                static_cast<int>(sizeof(payload)));
            std::array<char, 1'500> received {};
            REQUIRE_EQ(
                srt_recvmsg(pair.second, received.data(), received.size()),
                static_cast<int>(sizeof(payload)));
            REQUIRE_EQ(
                std::memcmp(received.data(), payload, sizeof(payload)), 0);
        }
        REQUIRE_EQ(srt_close(first), 0);
        REQUIRE_EQ(name(second), second_name);
        constexpr char reverse_payload[] = "surviving reverse path";
        REQUIRE_EQ(srt_sendmsg(second_accepted, reverse_payload,
                       sizeof(reverse_payload), -1, 1),
            static_cast<int>(sizeof(reverse_payload)));
        std::array<char, 1'500> reverse_received {};
        REQUIRE_EQ(srt_recvmsg(second, reverse_received.data(),
                       reverse_received.size()),
            static_cast<int>(sizeof(reverse_payload)));
        REQUIRE_EQ(std::memcmp(reverse_received.data(), reverse_payload,
                       sizeof(reverse_payload)),
            0);
    }
}

} // namespace

TEST(srt_compat_connection_local_name_preserves_ipv4_shared_binding)
{
    check_connected_local_name(robotweax::srt::IpAddressFamily::ipv4, false);
}

TEST(srt_compat_connection_local_name_preserves_ipv6_shared_binding)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    check_connected_local_name(robotweax::srt::IpAddressFamily::ipv6, false);
}

TEST(srt_compat_connection_local_name_preserves_dual_stack_shared_binding)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    check_connected_local_name(robotweax::srt::IpAddressFamily::ipv6, true);
}

TEST(srt_compat_connection_local_name_is_per_connection_on_dual_stack_channel)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    check_connected_local_name(
        robotweax::srt::IpAddressFamily::ipv6, false, true);
}

namespace {

void check_rendezvous_local_name(robotweax::srt::IpAddressFamily family)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;
    struct Owned {
        SRTSOCKET left = srt_create_socket();
        SRTSOCKET right = srt_create_socket();
        ~Owned()
        {
            (void)srt_close(left);
            (void)srt_close(right);
            (void)srt_cleanup();
        }
    } owned;
    REQUIRE(owned.left != SRT_INVALID_SOCK && owned.right != SRT_INVALID_SOCK);
    std::array<sockaddr_storage, 2> destinations {};
    std::array<int, 2> sizes {};
    const std::array<SRTSOCKET, 2> handles {owned.left, owned.right};
    for (std::size_t i = 0; i < handles.size(); ++i) {
        const bool rendezvous = true;
        const std::int32_t timeout = 200;
        if (family == IpAddressFamily::ipv6) {
            const std::int32_t ipv6_only = 1;
            REQUIRE_EQ(srt_setsockflag(handles[i], SRTO_IPV6ONLY, &ipv6_only,
                           sizeof(ipv6_only)),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(handles[i], SRTO_RENDEZVOUS, &rendezvous,
                       sizeof(rendezvous)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       handles[i], SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        auto endpoint = family == IpAddressFamily::ipv4
            ? IpEndpoint::any()
            : IpEndpoint::ipv6_any();
        sizes[i] = sizeof(sockaddr_storage);
        REQUIRE_EQ(
            write_ip_endpoint(endpoint,
                reinterpret_cast<sockaddr*>(&destinations[i]), &sizes[i]),
            0);
        REQUIRE_EQ(srt_bind(handles[i],
                       reinterpret_cast<sockaddr*>(&destinations[i]), sizes[i]),
            0);
        REQUIRE_EQ(
            srt_getsockname(handles[i],
                reinterpret_cast<sockaddr*>(&destinations[i]), &sizes[i]),
            0);
        REQUIRE_EQ(
            decode_ip_endpoint(reinterpret_cast<sockaddr*>(&destinations[i]),
                sizes[i], endpoint, true),
            0);
        auto destination = family == IpAddressFamily::ipv4
            ? IpEndpoint::loopback(endpoint.port)
            : IpEndpoint::ipv6_loopback(endpoint.port);
        REQUIRE_EQ(
            write_ip_endpoint(destination,
                reinterpret_cast<sockaddr*>(&destinations[i]), &sizes[i]),
            0);
    }
    int left_result = SRT_ERROR;
    std::thread left([&] {
        left_result = srt_connect(owned.left,
            reinterpret_cast<sockaddr*>(&destinations[1]), sizes[1]);
    });
    const int right_result = srt_connect(
        owned.right, reinterpret_cast<sockaddr*>(&destinations[0]), sizes[0]);
    left.join();
    REQUIRE_EQ(left_result, 0);
    REQUIRE_EQ(right_result, 0);
    for (std::size_t i = 0; i < handles.size(); ++i) {
        sockaddr_storage name {};
        int size = sizeof(name);
        REQUIRE_EQ(srt_getsockname(
                       handles[i], reinterpret_cast<sockaddr*>(&name), &size),
            0);
        IpEndpoint actual;
        IpEndpoint expected;
        REQUIRE_EQ(decode_ip_endpoint(
                       reinterpret_cast<sockaddr*>(&name), size, actual, true),
            0);
        REQUIRE_EQ(
            decode_ip_endpoint(reinterpret_cast<sockaddr*>(&destinations[i]),
                sizes[i], expected, true),
            0);
        REQUIRE_EQ(actual, expected);
    }
}

} // namespace

TEST(srt_compat_connection_local_name_rendezvous_resolves_ipv4_wildcard)
{
    check_rendezvous_local_name(robotweax::srt::IpAddressFamily::ipv4);
}

TEST(srt_compat_connection_local_name_rendezvous_resolves_ipv6_wildcard)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    check_rendezvous_local_name(robotweax::srt::IpAddressFamily::ipv6);
}

TEST(srt_compat_connection_local_name_snapshot_requires_admitted_connection)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;
    SocketRecord socket;
    socket.channel = std::make_shared<DatagramChannel>();
    socket.has_local_endpoint = true;
    socket.local_endpoint = IpEndpoint::any(12'345);
    socket.has_connected_local_endpoint = true;
    socket.connected_local_endpoint = IpEndpoint::loopback(12'345);
    for (const auto state : {SRTS_OPENED, SRTS_CONNECTING, SRTS_LISTENING,
             SRTS_CONNECTED, SRTS_BROKEN, SRTS_CLOSING}) {
        socket.state = state;
        sockaddr_in address {};
        int size = sizeof(address);
        REQUIRE_EQ(get_socket_name(
                       socket, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        const bool admitted = state == SRTS_CONNECTED || state == SRTS_BROKEN
            || state == SRTS_CLOSING;
        REQUIRE_EQ(ntohl(address.sin_addr.s_addr),
            admitted ? INADDR_LOOPBACK : INADDR_ANY);
    }
    socket.has_connected_local_endpoint = false;
    socket.state = SRTS_CONNECTED;
    sockaddr_in address {};
    int size = sizeof(address);
    REQUIRE_EQ(
        get_socket_name(socket, reinterpret_cast<sockaddr*>(&address), &size),
        0);
    REQUIRE_EQ(ntohl(address.sin_addr.s_addr), INADDR_ANY);
    size = 1;
    REQUIRE_EQ(
        get_socket_name(socket, reinterpret_cast<sockaddr*>(&address), &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    socket.state = SRTS_CLOSED;
    size = sizeof(address);
    REQUIRE_EQ(
        get_socket_name(socket, reinterpret_cast<sockaddr*>(&address), &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
}

TEST(srt_compat_bind_and_local_name_follow_socket_state)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = 0;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    REQUIRE_EQ(srt_bind(987'654'321,
                   reinterpret_cast<const sockaddr*>(&address),
                   static_cast<int>(sizeof(address))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    REQUIRE_EQ(srt_bind(socket, nullptr, 0), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    sockaddr_in local{};
    int local_size = static_cast<int>(sizeof(local));
    REQUIRE_EQ(srt_getsockname(socket,
                   reinterpret_cast<sockaddr*>(&local), &local_size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOCONN);

    sockaddr_in unsupported = address;
    unsupported.sin_family = AF_UNSPEC;
    REQUIRE_EQ(srt_bind(socket,
                   reinterpret_cast<const sockaddr*>(&unsupported),
                   static_cast<int>(sizeof(unsupported))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    const int bind_result = srt_bind(socket,
        reinterpret_cast<const sockaddr*>(&address),
        static_cast<int>(sizeof(address)));
    if (bind_result == 0) {
        REQUIRE_EQ(srt_getsockstate(socket), SRTS_OPENED);
        local_size = static_cast<int>(sizeof(local));
        REQUIRE_EQ(srt_getsockname(socket,
                       reinterpret_cast<sockaddr*>(&local), &local_size),
            0);
        REQUIRE_EQ(local_size, static_cast<int>(sizeof(sockaddr_in)));
        REQUIRE_EQ(local.sin_family, AF_INET);
        REQUIRE(ntohs(local.sin_port) != 0);

        std::int32_t buffer_size = 1'000'000;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_SNDBUF,
                       &buffer_size, static_cast<int>(sizeof(buffer_size))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBOUNDSOCK);

        REQUIRE_EQ(srt_setsockflag(socket, SRTO_UDP_RCVBUF,
                       &buffer_size, static_cast<int>(sizeof(buffer_size))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBOUNDSOCK);

        REQUIRE_EQ(srt_bind(socket,
                       reinterpret_cast<const sockaddr*>(&address),
                       static_cast<int>(sizeof(address))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    } else {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_getsockstate(socket), SRTS_INIT);
    }

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_validates_ipv6only_and_dual_stack_bindings)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    REQUIRE_EQ(srt_startup(), 0);

    const SRTSOCKET unspecified = srt_create_socket();
    const SRTSOCKET dual_stack = srt_create_socket();
    const SRTSOCKET ipv4 = srt_create_socket();
    REQUIRE(unspecified != SRT_INVALID_SOCK);
    REQUIRE(dual_stack != SRT_INVALID_SOCK);
    REQUIRE(ipv4 != SRT_INVALID_SOCK);

    std::int32_t ipv6_only = 0;
    int ipv6_only_size = static_cast<int>(sizeof(ipv6_only));
    REQUIRE_EQ(srt_getsockflag(unspecified, SRTO_IPV6ONLY,
                   &ipv6_only, &ipv6_only_size),
        0);
    REQUIRE_EQ(ipv6_only, -1);
    REQUIRE_EQ(ipv6_only_size,
        static_cast<int>(sizeof(ipv6_only)));

    ipv6_only = -2;
    REQUIRE_EQ(srt_setsockflag(unspecified, SRTO_IPV6ONLY,
                   &ipv6_only,
                   static_cast<int>(sizeof(ipv6_only))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    ipv6_only = 2;
    REQUIRE_EQ(srt_setsockflag(unspecified, SRTO_IPV6ONLY,
                   &ipv6_only,
                   static_cast<int>(sizeof(ipv6_only))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    sockaddr_in6 wildcard{};
    wildcard.sin6_family = AF_INET6;
    wildcard.sin6_port = 0;
    wildcard.sin6_addr = in6addr_any;
    REQUIRE_EQ(srt_bind(unspecified,
                   reinterpret_cast<const sockaddr*>(&wildcard),
                   static_cast<int>(sizeof(wildcard))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    ipv6_only = 0;
    REQUIRE_EQ(srt_setsockflag(dual_stack, SRTO_IPV6ONLY,
                   &ipv6_only,
                   static_cast<int>(sizeof(ipv6_only))),
        0);
    if (srt_bind(dual_stack,
            reinterpret_cast<const sockaddr*>(&wildcard),
            static_cast<int>(sizeof(wildcard))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(
            srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(ipv4), 0);
        REQUIRE_EQ(srt_close(dual_stack), 0);
        REQUIRE_EQ(srt_close(unspecified), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    sockaddr_in6 dual_stack_name{};
    int dual_stack_name_size =
        static_cast<int>(sizeof(dual_stack_name));
    REQUIRE_EQ(srt_getsockname(dual_stack,
                   reinterpret_cast<sockaddr*>(
                       &dual_stack_name),
                   &dual_stack_name_size),
        0);
    REQUIRE(ntohs(dual_stack_name.sin6_port) != 0);

    sockaddr_in ipv4_name{};
    ipv4_name.sin_family = AF_INET;
    ipv4_name.sin_port = dual_stack_name.sin6_port;
    ipv4_name.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(ipv4,
                   reinterpret_cast<const sockaddr*>(&ipv4_name),
                   static_cast<int>(sizeof(ipv4_name))),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr), SRT_EBINDCONFLICT);

    ipv6_only = 1;
    REQUIRE_EQ(srt_setsockflag(dual_stack, SRTO_IPV6ONLY,
                   &ipv6_only,
                   static_cast<int>(sizeof(ipv6_only))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBOUNDSOCK);

    REQUIRE_EQ(srt_close(ipv4), 0);
    REQUIRE_EQ(srt_close(dual_stack), 0);
    REQUIRE_EQ(srt_close(unspecified), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_applies_and_reports_prebind_network_options)
{
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::int32_t value = 0;
    int size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_IPTTL, &value, &size), 0);
    REQUIRE_EQ(value, 64);
    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_IPTOS, &value, &size), 0);
    REQUIRE_EQ(value, 0xB8);

    value = 42;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPTTL, &value,
                   static_cast<int>(sizeof(value))),
        0);
    value = 0x88;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPTOS, &value,
                   static_cast<int>(sizeof(value))),
        0);
    value = 0;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPTTL, &value,
                   static_cast<int>(sizeof(value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    value = 256;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPTOS, &value,
                   static_cast<int>(sizeof(value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    char device[16]{};
    size = static_cast<int>(sizeof(device));
#if defined(__linux__)
    constexpr std::string_view loopback_device = "lo";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_BINDTODEVICE,
                   loopback_device.data(),
                   static_cast<int>(loopback_device.size())),
        0);
    size = static_cast<int>(sizeof(device) - 1U);
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_BINDTODEVICE, device, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    size = static_cast<int>(sizeof(device));
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_BINDTODEVICE, device, &size),
        0);
    REQUIRE_EQ(std::string_view(device, static_cast<std::size_t>(size)),
        loopback_device);
#else
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_BINDTODEVICE, "lo", 2),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_BINDTODEVICE, device, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
#endif

#if defined(__linux__)
    // Do not require interface-binding capabilities from the test runner.
    const char empty_device = '\0';
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_BINDTODEVICE, &empty_device, 0),
        0);
#endif
    sockaddr_in requested{};
    requested.sin_family = AF_INET;
    requested.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (srt_bind(socket,
            reinterpret_cast<const sockaddr*>(&requested),
            static_cast<int>(sizeof(requested))) == 0) {
        value = 0;
        size = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_IPTTL,
                       &value, &size),
            0);
        REQUIRE_EQ(value, 42);
        size = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_IPTOS,
                       &value, &size),
            0);
        REQUIRE_EQ(value, 0x88);
        value = 43;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPTTL, &value,
                       static_cast<int>(sizeof(value))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EBOUNDSOCK);
    }

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_rejects_explicit_ipv6_tos_on_winsock)
{
#if defined(_WIN32)
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::int32_t tos = 0x88;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_IPTOS, &tos,
                   static_cast<int>(sizeof(tos))),
        0);

    sockaddr_in6 requested{};
    requested.sin6_family = AF_INET6;
    requested.sin6_port = 0;
    requested.sin6_addr = in6addr_loopback;
    REQUIRE_EQ(srt_bind(socket,
                   reinterpret_cast<const sockaddr*>(&requested),
                   static_cast<int>(sizeof(requested))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
#else
    REQUIRE(true);
#endif
}

TEST(srt_compat_reuseaddr_shares_compatible_ipv4_bindings)
{
    sockaddr_in requested{};
    requested.sin_family = AF_INET;
    requested.sin_port = 0;
    requested.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET first = srt_create_socket();
    const SRTSOCKET second = srt_create_socket();
    const SRTSOCKET disabled = srt_create_socket();
    const SRTSOCKET incompatible = srt_create_socket();
    REQUIRE(first != SRT_INVALID_SOCK);
    REQUIRE(second != SRT_INVALID_SOCK);
    REQUIRE(disabled != SRT_INVALID_SOCK);
    REQUIRE(incompatible != SRT_INVALID_SOCK);

    bool reuse = false;
    int reuse_size = static_cast<int>(sizeof(reuse));
    REQUIRE_EQ(srt_getsockflag(
                   first, SRTO_REUSEADDR,
                   &reuse, &reuse_size),
        0);
    REQUIRE(reuse);
    REQUIRE_EQ(reuse_size, static_cast<int>(sizeof(reuse)));
    const std::int32_t invalid_boolean_value = 2;
    REQUIRE_EQ(srt_setsockflag(
                   disabled, SRTO_REUSEADDR,
                   &invalid_boolean_value,
                   static_cast<int>(
                       sizeof(invalid_boolean_value))),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr),
        SRT_EINVPARAM);

    const int first_bind = srt_bind(
        first,
        reinterpret_cast<const sockaddr*>(&requested),
        static_cast<int>(sizeof(requested)));
    if (first_bind == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(
            srt_getlasterror(&system_error),
            SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(incompatible), 0);
        REQUIRE_EQ(srt_close(disabled), 0);
        REQUIRE_EQ(srt_close(second), 0);
        REQUIRE_EQ(srt_close(first), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    sockaddr_in local{};
    int local_size = static_cast<int>(sizeof(local));
    REQUIRE_EQ(srt_getsockname(
                   first,
                   reinterpret_cast<sockaddr*>(&local),
                   &local_size),
        0);
    REQUIRE(ntohs(local.sin_port) != 0);

    REQUIRE_EQ(srt_bind(
                   second,
                   reinterpret_cast<const sockaddr*>(&local),
                   static_cast<int>(sizeof(local))),
        0);
    const auto first_record =
        robotweax::srt::compat::SocketRegistry::instance()
            .find(first);
    const auto second_record =
        robotweax::srt::compat::SocketRegistry::instance()
            .find(second);
    REQUIRE(first_record != nullptr);
    REQUIRE(second_record != nullptr);
    REQUIRE(first_record->channel != nullptr);
    REQUIRE(first_record->channel
        == second_record->channel);

    reuse = false;
    REQUIRE_EQ(srt_setsockflag(
                   disabled, SRTO_REUSEADDR,
                   &reuse,
                   static_cast<int>(sizeof(reuse))),
        0);
    REQUIRE_EQ(srt_bind(
                   disabled,
                   reinterpret_cast<const sockaddr*>(&local),
                   static_cast<int>(sizeof(local))),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr),
        SRT_EBINDCONFLICT);

    std::int32_t receive_buffer = 256'000;
    REQUIRE_EQ(srt_setsockflag(
                   incompatible, SRTO_UDP_RCVBUF,
                   &receive_buffer,
                   static_cast<int>(
                       sizeof(receive_buffer))),
        0);
    REQUIRE_EQ(srt_bind(
                   incompatible,
                   reinterpret_cast<const sockaddr*>(&local),
                   static_cast<int>(sizeof(local))),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr),
        SRT_EBINDCONFLICT);

    reuse = false;
    REQUIRE_EQ(srt_setsockflag(
                   second, SRTO_REUSEADDR,
                   &reuse,
                   static_cast<int>(sizeof(reuse))),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr),
        SRT_EBOUNDSOCK);

    REQUIRE_EQ(srt_listen(first, 1), 0);
    REQUIRE_EQ(srt_listen(second, 1), SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr),
        SRT_EDUPLISTEN);
    REQUIRE_EQ(srt_close(first), 0);

    local_size = static_cast<int>(sizeof(local));
    REQUIRE_EQ(srt_getsockname(
                   second,
                   reinterpret_cast<sockaddr*>(&local),
                   &local_size),
        0);
    REQUIRE_EQ(srt_listen(second, 1), 0);

    REQUIRE_EQ(srt_close(incompatible), 0);
    REQUIRE_EQ(srt_close(disabled), 0);
    REQUIRE_EQ(srt_close(second), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_bind_acquire_owns_a_bound_unconnected_udp_socket)
{
    const UDPSOCKET native_socket =
        create_udp_socket();
#if defined(_WIN32)
    REQUIRE(native_socket != INVALID_SOCKET);
#else
    REQUIRE(native_socket >= 0);
#endif

    sockaddr_in requested{};
    requested.sin_family = AF_INET;
    requested.sin_port = 0;
    requested.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int native_bind = ::bind(
        native_socket,
        reinterpret_cast<const sockaddr*>(&requested),
        static_cast<NativeSocketLength>(
            sizeof(requested)));
    if (native_bind != 0) {
        close_udp_socket(native_socket);
        return;
    }

    sockaddr_in expected{};
    NativeSocketLength expected_size =
        static_cast<NativeSocketLength>(
            sizeof(expected));
    REQUIRE_EQ(::getsockname(
                   native_socket,
                   reinterpret_cast<sockaddr*>(&expected),
                   &expected_size),
        0);
    REQUIRE(ntohs(expected.sin_port) != 0);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(
        srt_bind_acquire(socket, native_socket),
        0);
    REQUIRE_EQ(srt_getsockstate(socket), SRTS_OPENED);

    sockaddr_in actual{};
    int actual_size = static_cast<int>(sizeof(actual));
    REQUIRE_EQ(srt_getsockname(
                   socket,
                   reinterpret_cast<sockaddr*>(&actual),
                   &actual_size),
        0);
    REQUIRE_EQ(actual.sin_family, AF_INET);
    REQUIRE_EQ(actual.sin_port, expected.sin_port);
    REQUIRE_EQ(
        actual.sin_addr.s_addr,
        expected.sin_addr.s_addr);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE(udp_socket_is_closed(native_socket));
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_bind_acquire_owns_an_ipv6_udp_socket)
{
    const UDPSOCKET native_socket =
        create_udp_socket(AF_INET6);
#if defined(_WIN32)
    if (native_socket == INVALID_SOCKET) {
        return;
    }
#else
    if (native_socket < 0) {
        return;
    }
#endif

    sockaddr_in6 requested{};
    requested.sin6_family = AF_INET6;
    requested.sin6_port = 0;
    requested.sin6_addr = in6addr_loopback;
    if (::bind(native_socket,
            reinterpret_cast<const sockaddr*>(&requested),
            static_cast<NativeSocketLength>(
                sizeof(requested)))
        != 0) {
        close_udp_socket(native_socket);
        return;
    }

    sockaddr_in6 expected{};
    NativeSocketLength expected_size =
        static_cast<NativeSocketLength>(sizeof(expected));
    REQUIRE_EQ(::getsockname(native_socket,
                   reinterpret_cast<sockaddr*>(&expected),
                   &expected_size),
        0);
    REQUIRE(ntohs(expected.sin6_port) != 0U);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_bind_acquire(socket, native_socket), 0);
    REQUIRE_EQ(srt_getsockstate(socket), SRTS_OPENED);

    sockaddr_in6 actual{};
    int actual_size = static_cast<int>(sizeof(actual));
    REQUIRE_EQ(srt_getsockname(socket,
                   reinterpret_cast<sockaddr*>(&actual),
                   &actual_size),
        0);
    REQUIRE_EQ(actual_size,
        static_cast<int>(sizeof(sockaddr_in6)));
    REQUIRE_EQ(actual.sin6_family, AF_INET6);
    REQUIRE_EQ(actual.sin6_port, expected.sin6_port);
    REQUIRE_EQ(actual.sin6_scope_id, expected.sin6_scope_id);
    REQUIRE_EQ(std::memcmp(&actual.sin6_addr,
                   &expected.sin6_addr,
                   sizeof(actual.sin6_addr)),
        0);

    int native_ipv6_only = -1;
    NativeSocketLength native_ipv6_only_size =
        static_cast<NativeSocketLength>(
            sizeof(native_ipv6_only));
#if defined(_WIN32)
    REQUIRE_EQ(::getsockopt(native_socket, IPPROTO_IPV6,
                   IPV6_V6ONLY,
                   reinterpret_cast<char*>(&native_ipv6_only),
                   &native_ipv6_only_size),
        0);
#else
    REQUIRE_EQ(::getsockopt(native_socket, IPPROTO_IPV6,
                   IPV6_V6ONLY, &native_ipv6_only,
                   &native_ipv6_only_size),
        0);
#endif
    std::int32_t reported_ipv6_only = -1;
    int reported_ipv6_only_size =
        static_cast<int>(sizeof(reported_ipv6_only));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_IPV6ONLY,
                   &reported_ipv6_only,
                   &reported_ipv6_only_size),
        0);
    REQUIRE_EQ(reported_ipv6_only,
        native_ipv6_only != 0 ? 1 : 0);

    std::int32_t reported_tos = 0;
    int reported_tos_size = static_cast<int>(sizeof(reported_tos));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_IPTOS,
                   &reported_tos, &reported_tos_size),
        0);
    REQUIRE_EQ(reported_tos, 0xB8);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE(udp_socket_is_closed(native_socket));
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_bind_acquire_rejects_unbound_and_connected_udp)
{
    const UDPSOCKET unbound =
        create_udp_socket();
#if defined(_WIN32)
    REQUIRE(unbound != INVALID_SOCKET);
#else
    REQUIRE(unbound >= 0);
#endif
    const SRTSOCKET unbound_srt = srt_create_socket();
    REQUIRE(unbound_srt != SRT_INVALID_SOCK);
    REQUIRE_EQ(
        srt_bind_peerof(unbound_srt, unbound),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr),
        SRT_EINVPARAM);
    REQUIRE(!udp_socket_is_closed(unbound));
    close_udp_socket(unbound);
    REQUIRE_EQ(srt_close(unbound_srt), 0);

    const UDPSOCKET receiver =
        create_udp_socket();
    const UDPSOCKET connected =
        create_udp_socket();
#if defined(_WIN32)
    REQUIRE(receiver != INVALID_SOCKET);
    REQUIRE(connected != INVALID_SOCKET);
#else
    REQUIRE(receiver >= 0);
    REQUIRE(connected >= 0);
#endif

    sockaddr_in receiver_address{};
    receiver_address.sin_family = AF_INET;
    receiver_address.sin_port = 0;
    receiver_address.sin_addr.s_addr =
        htonl(INADDR_LOOPBACK);
    if (::bind(receiver,
            reinterpret_cast<const sockaddr*>(
                &receiver_address),
            static_cast<NativeSocketLength>(
                sizeof(receiver_address)))
        != 0) {
        close_udp_socket(connected);
        close_udp_socket(receiver);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    NativeSocketLength receiver_size =
        static_cast<NativeSocketLength>(
            sizeof(receiver_address));
    REQUIRE_EQ(::getsockname(
                   receiver,
                   reinterpret_cast<sockaddr*>(
                       &receiver_address),
                   &receiver_size),
        0);

    sockaddr_in connected_address{};
    connected_address.sin_family = AF_INET;
    connected_address.sin_port = 0;
    connected_address.sin_addr.s_addr =
        htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(::bind(
                   connected,
                   reinterpret_cast<const sockaddr*>(
                       &connected_address),
                   static_cast<NativeSocketLength>(
                       sizeof(connected_address))),
        0);
    REQUIRE_EQ(::connect(
                   connected,
                   reinterpret_cast<const sockaddr*>(
                       &receiver_address),
                   static_cast<NativeSocketLength>(
                       sizeof(receiver_address))),
        0);

    const SRTSOCKET connected_srt =
        srt_create_socket();
    REQUIRE(connected_srt != SRT_INVALID_SOCK);
    REQUIRE_EQ(
        srt_bind_acquire(connected_srt, connected),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr),
        SRT_EINVPARAM);
    REQUIRE(!udp_socket_is_closed(connected));

    close_udp_socket(connected);
    close_udp_socket(receiver);
    REQUIRE_EQ(srt_close(connected_srt), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_shared_binding_routes_sequential_connections)
{
    constexpr std::int32_t timeout_milliseconds = 2'000;
    sockaddr_in any_loopback{};
    any_loopback.sin_family = AF_INET;
    any_loopback.sin_port = 0;
    any_loopback.sin_addr.s_addr =
        htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    const SRTSOCKET first = srt_create_socket();
    const SRTSOCKET second = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE(first != SRT_INVALID_SOCK);
    REQUIRE(second != SRT_INVALID_SOCK);
    for (const SRTSOCKET socket :
        {listener, first, second}) {
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_CONNTIMEO,
                       &timeout_milliseconds,
                       static_cast<int>(
                           sizeof(timeout_milliseconds))),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_RCVTIMEO,
                       &timeout_milliseconds,
                       static_cast<int>(
                           sizeof(timeout_milliseconds))),
            0);
    }

    if (srt_bind(
            listener,
            reinterpret_cast<const sockaddr*>(
                &any_loopback),
            static_cast<int>(sizeof(any_loopback)))
        == SRT_ERROR) {
        REQUIRE_EQ(
            srt_getlasterror(nullptr),
            SRT_ESOCKFAIL);
        REQUIRE_EQ(srt_close(second), 0);
        REQUIRE_EQ(srt_close(first), 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 4), 0);
    sockaddr_in listener_name{};
    int listener_name_size =
        static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(
                   listener,
                   reinterpret_cast<sockaddr*>(
                       &listener_name),
                   &listener_name_size),
        0);

    REQUIRE_EQ(srt_bind(
                   first,
                   reinterpret_cast<const sockaddr*>(
                       &any_loopback),
                   static_cast<int>(
                       sizeof(any_loopback))),
        0);
    sockaddr_in shared_name{};
    int shared_name_size =
        static_cast<int>(sizeof(shared_name));
    REQUIRE_EQ(srt_getsockname(
                   first,
                   reinterpret_cast<sockaddr*>(
                       &shared_name),
                   &shared_name_size),
        0);
    REQUIRE_EQ(srt_bind(
                   second,
                   reinterpret_cast<const sockaddr*>(
                       &shared_name),
                   static_cast<int>(
                       sizeof(shared_name))),
        0);

    std::array<std::atomic<SRTSOCKET>, 2>
        accepted{
            SRT_INVALID_SOCK,
            SRT_INVALID_SOCK,
        };
    std::thread accept_thread([&] {
        for (auto& socket : accepted) {
            socket.store(
                srt_accept(listener, nullptr, nullptr));
            if (socket.load() == SRT_INVALID_SOCK) {
                break;
            }
        }
    });

    const int first_connect = srt_connect(
        first,
        reinterpret_cast<const sockaddr*>(
            &listener_name),
        static_cast<int>(sizeof(listener_name)));
    const int second_connect =
        first_connect == 0
        ? srt_connect(
              second,
              reinterpret_cast<const sockaddr*>(
                  &listener_name),
              static_cast<int>(
                  sizeof(listener_name)))
        : SRT_ERROR;
    if (first_connect == SRT_ERROR
        || second_connect == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();

    REQUIRE_EQ(first_connect, 0);
    REQUIRE_EQ(second_connect, 0);
    REQUIRE(
        accepted[0].load() != SRT_INVALID_SOCK);
    REQUIRE(
        accepted[1].load() != SRT_INVALID_SOCK);

    constexpr char first_payload[] = "first";
    constexpr char second_payload[] = "second";
    REQUIRE_EQ(srt_send(
                   first, first_payload,
                   static_cast<int>(
                       sizeof(first_payload))),
        static_cast<int>(sizeof(first_payload)));
    REQUIRE_EQ(srt_send(
                   second, second_payload,
                   static_cast<int>(
                       sizeof(second_payload))),
        static_cast<int>(sizeof(second_payload)));

    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recv(
                   accepted[0].load(),
                   received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(first_payload)));
    REQUIRE_EQ(std::memcmp(
                   received.data(),
                   first_payload,
                   sizeof(first_payload)),
        0);
    received.fill(0);
    REQUIRE_EQ(srt_recv(
                   accepted[1].load(),
                   received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(second_payload)));
    REQUIRE_EQ(std::memcmp(
                   received.data(),
                   second_payload,
                   sizeof(second_payload)),
        0);

    REQUIRE_EQ(srt_close(first), 0);
    const int eid = srt_epoll_create();
    REQUIRE(eid >= 0);
    int watched_events = SRT_EPOLL_IN;
    REQUIRE_EQ(srt_epoll_add_usock(
                   eid, accepted[1].load(),
                   &watched_events),
        0);
    constexpr char survivor_payload[] = "survivor";
    REQUIRE_EQ(srt_send(
                   second, survivor_payload,
                   static_cast<int>(
                       sizeof(survivor_payload))),
        static_cast<int>(
            sizeof(survivor_payload)));
    SRTSOCKET readable = SRT_INVALID_SOCK;
    int readable_count = 1;
    int writable_count = 0;
    REQUIRE_EQ(srt_epoll_wait(
                   eid,
                   &readable, &readable_count,
                   nullptr, &writable_count,
                   timeout_milliseconds,
                   nullptr, nullptr,
                   nullptr, nullptr),
        1);
    REQUIRE_EQ(readable_count, 1);
    REQUIRE_EQ(readable, accepted[1].load());
    received.fill(0);
    REQUIRE_EQ(srt_recv(
                   accepted[1].load(),
                   received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(
            sizeof(survivor_payload)));
    REQUIRE_EQ(std::memcmp(
                   received.data(),
                   survivor_payload,
                   sizeof(survivor_payload)),
        0);

    REQUIRE_EQ(srt_epoll_release(eid), 0);
    REQUIRE_EQ(srt_close(second), 0);
    REQUIRE_EQ(srt_close(accepted[1].load()), 0);
    REQUIRE_EQ(srt_close(accepted[0].load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_connection_api_validates_state_and_arguments)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(9'999);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    REQUIRE_EQ(srt_listen(987'654'321, 0), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(srt_listen(987'654'321, 1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_listen(socket, 1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EUNBOUNDSOCK);

    REQUIRE_EQ(srt_accept(socket, nullptr, nullptr), SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOLISTEN);

    sockaddr_in peer{};
    int peer_size = static_cast<int>(sizeof(peer));
    REQUIRE_EQ(srt_getpeername(socket,
                   reinterpret_cast<sockaddr*>(&peer), &peer_size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOCONN);

    REQUIRE_EQ(srt_connect(socket, nullptr, 0), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    std::array<char, 1'500> message_buffer{};
    REQUIRE_EQ(srt_send(987'654'321,
                   message_buffer.data(), 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_send(socket, message_buffer.data(), 1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOCONN);
    REQUIRE_EQ(srt_recv(socket, message_buffer.data(),
                   static_cast<int>(message_buffer.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOCONN);

    sockaddr_in zero_port = address;
    zero_port.sin_port = 0;
    REQUIRE_EQ(srt_connect(socket,
                   reinterpret_cast<const sockaddr*>(&zero_port),
                   static_cast<int>(sizeof(zero_port))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    const bool asynchronous = false;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVSYN,
                   &asynchronous, static_cast<int>(sizeof(asynchronous))),
        0);
    const int asynchronous_connect = srt_connect(socket,
        reinterpret_cast<const sockaddr*>(&address),
        static_cast<int>(sizeof(address)));
    if (asynchronous_connect == 0) {
        REQUIRE_EQ(srt_getsockstate(socket), SRTS_CONNECTING);
    } else {
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESOCKFAIL);
        REQUIRE_EQ(srt_getsockstate(socket), SRTS_INIT);
    }

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_listen(socket, 1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESCLOSED);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_broken_socket_cannot_be_reconnected)
{
    const SRTSOCKET broken = srt_create_socket();
    const SRTSOCKET replacement = srt_create_socket();
    REQUIRE(broken != SRT_INVALID_SOCK);
    REQUIRE(replacement != SRT_INVALID_SOCK);
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(broken);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_BROKEN;
    }

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(9'999);
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_connect(broken,
                   reinterpret_cast<const sockaddr*>(&peer),
                   static_cast<int>(sizeof(peer))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESCLOSED);
    REQUIRE_EQ(srt_getsockstate(broken), SRTS_BROKEN);
    REQUIRE_EQ(srt_getsockstate(replacement), SRTS_INIT);

    REQUIRE_EQ(srt_close(replacement), 0);
    REQUIRE_EQ(srt_close(broken), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

namespace {

void check_rendezvous_timeout(robotweax::srt::IpAddressFamily family)
{
    using namespace robotweax::srt;
    using namespace std::chrono;
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    const bool ipv6 = family == IpAddressFamily::ipv6;
    const auto loopback =
        ipv6 ? IpEndpoint::ipv6_loopback() : IpEndpoint::loopback();
    sockaddr_storage local {};
    int local_size = sizeof(local);
    REQUIRE_EQ(compat::write_ip_endpoint(
                   loopback, reinterpret_cast<sockaddr*>(&local), &local_size),
        0);

    // With the default 10x multiplier, 24 and 26 ms straddle the first
    // handshake retransmission at 250 ms. A bound UDP peer never replies.
    for (const int timeout_ms : {24, 26}) {
        UdpSocket peer {family};
        REQUIRE_EQ(peer.bind(loopback), Error::none);
        const auto destination = peer.local_endpoint();
        REQUIRE(destination);
        sockaddr_storage remote {};
        int remote_size = sizeof(remote);
        REQUIRE_EQ(compat::write_ip_endpoint(destination.endpoint,
                       reinterpret_cast<sockaddr*>(&remote), &remote_size),
            0);

        const SRTSOCKET socket = srt_create_socket();
        REQUIRE(socket != SRT_INVALID_SOCK);
        const bool rendezvous = true;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS, &rendezvous,
                       sizeof(rendezvous)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(
            srt_bind(socket, reinterpret_cast<sockaddr*>(&local), local_size),
            0);

        const auto start = steady_clock::now();
        const int result = srt_connect(
            socket, reinterpret_cast<sockaddr*>(&remote), remote_size);
        const auto elapsed = steady_clock::now() - start;
        REQUIRE_EQ(result, SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOSERVER);
        REQUIRE_EQ(srt_close(socket), 0);
        std::size_t handshakes = 0;
        std::array<std::byte, 1'500> datagram {};
        for (;;) {
            const auto pending = peer.wait_readable(0);
            REQUIRE(pending);
            if (!pending.ready)
                break;
            const auto received = peer.receive_from(datagram);
            REQUIRE(received);
            const auto handshake = decode_handshake_datagram(
                std::span {datagram}.first(received.bytes_transferred));
            REQUIRE(handshake);
            REQUIRE_EQ(handshake.message.packet.request,
                HandshakeRequest::wave_a_hand);
            ++handshakes;
        }

        const auto expected = milliseconds {10 * timeout_ms};
        std::clog << (ipv6 ? "IPv6" : "IPv4")
                  << " Rendezvous CONNTIMEO=" << timeout_ms << " ms, elapsed="
                  << duration_cast<milliseconds>(elapsed).count()
                  << " ms, handshakes=" << handshakes << "\n";
        // A 240 ms deadline precedes the first retry. At 260 ms one retry
        // is possible, but a delayed wake-up may miss it. Count the packets
        // at the silent peer because the waiting thread can also wake late.
        REQUIRE(elapsed >= expected - milliseconds {5});
        if (timeout_ms == 24) {
            REQUIRE_EQ(handshakes, 1U);
        } else {
            REQUIRE(handshakes == 1U || handshakes == 2U);
        }
        REQUIRE(elapsed <= expected + milliseconds {2'000});
    }
}

} // namespace

TEST(srt_compat_rendezvous_timeout_ipv4)
{
    check_rendezvous_timeout(robotweax::srt::IpAddressFamily::ipv4);
}

TEST(srt_compat_rendezvous_timeout_ipv6)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    check_rendezvous_timeout(robotweax::srt::IpAddressFamily::ipv6);
}

TEST(srt_compat_rendezvous_option_enforces_socket_lifecycle)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    const bool enabled = true;
    REQUIRE_EQ(srt_setsockflag(socket,
                   SRTO_RENDEZVOUS,
                   &enabled,
                   static_cast<int>(sizeof(enabled))),
        0);
    bool actual = false;
    int actual_size =
        static_cast<int>(sizeof(actual));
    REQUIRE_EQ(srt_getsockflag(socket,
                   SRTO_RENDEZVOUS,
                   &actual, &actual_size),
        0);
    REQUIRE(actual);

    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(9'999);
    peer.sin_addr.s_addr =
        htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_connect(socket,
                   reinterpret_cast<const sockaddr*>(&peer),
                   static_cast<int>(sizeof(peer))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_ERDVUNBOUND);
    REQUIRE_EQ(srt_listen(socket, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_ERDVNOSERV);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_sender_option_is_pre_connection_and_round_trips)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    bool actual = true;
    int actual_size = static_cast<int>(sizeof(actual));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_SENDER,
                   &actual, &actual_size),
        0);
    REQUIRE(!actual);

    const bool enabled = true;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_SENDER,
                   &enabled, static_cast<int>(sizeof(enabled))),
        0);
    actual = false;
    actual_size = static_cast<int>(sizeof(actual));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_SENDER,
                   &actual, &actual_size),
        0);
    REQUIRE(actual);

    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTING;
    }
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_SENDER,
                   &enabled, static_cast<int>(sizeof(enabled))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_tlpktdrop_and_boolean_options_accept_integer_abi)
{
    struct BooleanOptionCase {
        SRT_SOCKOPT option;
        int value;
    };
    constexpr std::array<BooleanOptionCase, 11> cases{{
        {SRTO_SNDSYN, 0},
        {SRTO_RCVSYN, 0},
        {SRTO_REUSEADDR, 0},
        {SRTO_SENDER, 1},
        {SRTO_TSBPDMODE, 0},
        {SRTO_TLPKTDROP, 0},
        {SRTO_NAKREPORT, 0},
        {SRTO_MESSAGEAPI, 0},
        {SRTO_RENDEZVOUS, 1},
        {SRTO_ENFORCEDENCRYPTION, 0},
        {SRTO_GROUPCONNECT, 1},
    }};

    for (const auto& test_case : cases) {
        const SRTSOCKET socket = srt_create_socket();
        REQUIRE(socket != SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_setsockflag(socket, test_case.option,
                       &test_case.value,
                       static_cast<int>(sizeof(test_case.value))),
            0);

        bool actual = test_case.value == 0;
        int actual_size = static_cast<int>(sizeof(actual));
        REQUIRE_EQ(srt_getsockflag(socket, test_case.option,
                       &actual, &actual_size),
            0);
        REQUIRE_EQ(actual, test_case.value != 0);
        REQUIRE_EQ(actual_size, static_cast<int>(sizeof(actual)));

        const int invalid_boolean = 2;
        REQUIRE_EQ(srt_setsockflag(socket, test_case.option,
                       &invalid_boolean,
                       static_cast<int>(sizeof(invalid_boolean))),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(srt_close(socket), 0);
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}

#ifdef ENABLE_AEAD_API_PREVIEW
TEST(srt_compat_crypto_mode_preview_matches_upstream_option_contract)
{
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    std::int32_t mode = -1;
    int size = static_cast<int>(sizeof(mode));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_CRYPTOMODE, &mode, &size), 0);
    REQUIRE_EQ(mode, 0);
    REQUIRE_EQ(size, static_cast<int>(sizeof(mode)));

    mode = 3;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CRYPTOMODE, &mode,
                   static_cast<int>(sizeof(mode))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    mode = 2;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CRYPTOMODE, &mode,
                   static_cast<int>(sizeof(mode))),
        0);
    const SRT_TRANSTYPE sensor_type = SRTT_SENSOR;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_TRANSTYPE, &sensor_type,
                   static_cast<int>(sizeof(sensor_type))),
        0);
    SRT_TRANSTYPE actual_type = SRTT_INVALID;
    size = static_cast<int>(sizeof(actual_type));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_TRANSTYPE, &actual_type, &size), 0);
    REQUIRE_EQ(actual_type, SRTT_SENSOR);
    const SRT_TRANSTYPE control_type = SRTT_CONTROL;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_TRANSTYPE, &control_type,
                   static_cast<int>(sizeof(control_type))),
        0);
    size = static_cast<int>(sizeof(actual_type));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_TRANSTYPE, &actual_type, &size), 0);
    REQUIRE_EQ(actual_type, SRTT_CONTROL);
    const SRT_TRANSTYPE live_type = SRTT_LIVE;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_TRANSTYPE, &live_type,
                   static_cast<int>(sizeof(live_type))),
        0);
    const bool rendezvous = true;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS, &rendezvous,
                   static_cast<int>(sizeof(rendezvous))),
        0);
    bool tsbpd = false;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_TSBPDMODE, &tsbpd,
                   static_cast<int>(sizeof(tsbpd))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    mode = -1;
    size = static_cast<int>(sizeof(mode));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_CRYPTOMODE, &mode, &size), 0);
    REQUIRE_EQ(mode, 2);

    const SRTSOCKET no_tsbpd = srt_create_socket();
    REQUIRE(no_tsbpd != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(no_tsbpd, SRTO_TSBPDMODE, &tsbpd,
                   static_cast<int>(sizeof(tsbpd))),
        0);
    mode = 2;
    REQUIRE_EQ(srt_setsockflag(no_tsbpd, SRTO_CRYPTOMODE, &mode,
                   static_cast<int>(sizeof(mode))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    const SRTSOCKET rendezvous_first = srt_create_socket();
    REQUIRE(rendezvous_first != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(rendezvous_first, SRTO_RENDEZVOUS, &rendezvous,
                   static_cast<int>(sizeof(rendezvous))),
        0);
    mode = 2;
    REQUIRE_EQ(srt_setsockflag(rendezvous_first, SRTO_CRYPTOMODE, &mode,
                   static_cast<int>(sizeof(mode))),
        0);

    const SRTSOCKET file_first = srt_create_socket();
    REQUIRE(file_first != SRT_INVALID_SOCK);
    const SRT_TRANSTYPE file_type = SRTT_FILE;
    REQUIRE_EQ(srt_setsockflag(file_first, SRTO_TRANSTYPE, &file_type,
                   static_cast<int>(sizeof(file_type))),
        0);
    REQUIRE_EQ(srt_setsockflag(file_first, SRTO_CRYPTOMODE, &mode,
                   static_cast<int>(sizeof(mode))),
        0);
    std::int32_t file_mode = -1;
    int file_mode_size = static_cast<int>(sizeof(file_mode));
    REQUIRE_EQ(srt_getsockflag(
                   file_first, SRTO_CRYPTOMODE, &file_mode, &file_mode_size),
        0);
    REQUIRE_EQ(file_mode, 2);

    const SRTSOCKET gcm_first = srt_create_socket();
    REQUIRE(gcm_first != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(gcm_first, SRTO_CRYPTOMODE, &mode,
                   static_cast<int>(sizeof(mode))),
        0);
    REQUIRE_EQ(srt_setsockflag(gcm_first, SRTO_TRANSTYPE, &file_type,
                   static_cast<int>(sizeof(file_type))),
        0);

    REQUIRE_EQ(srt_close(gcm_first), 0);
    REQUIRE_EQ(srt_close(file_first), 0);
    REQUIRE_EQ(srt_close(rendezvous_first), 0);
    REQUIRE_EQ(srt_close(no_tsbpd), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

static void exercise_gcm_profile_listener_isolation(bool sensor)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    const auto set_integer = [](SRTSOCKET socket, SRT_SOCKOPT option,
                                 std::int32_t value) {
        REQUIRE_EQ(srt_setsockflag(socket, option, &value, sizeof(value)), 0);
    };
    const auto configure = [&](SRTSOCKET socket, bool gcm_first) {
        if (gcm_first) {
            set_integer(socket, SRTO_CRYPTOMODE, 2);
        }
        const SRT_TRANSTYPE type = sensor ? SRTT_SENSOR : SRTT_CONTROL;
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_TRANSTYPE, &type, sizeof(type)), 0);
        set_integer(socket, SRTO_CRYPTOMODE, 2);
        constexpr char secret[] = "public-control-gcm-test-fixture";
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_PASSPHRASE, secret, sizeof(secret) - 1),
            0);
        set_integer(socket, SRTO_CONNTIMEO, 3'000);
        set_integer(socket, SRTO_RCVTIMEO, 3'000);
        set_integer(socket, SRTO_SNDTIMEO, 3'000);
        set_integer(socket, SRTO_KMREFRESHRATE, 16);
        set_integer(socket, SRTO_KMPREANNOUNCE, 4);
    };
    for (const int key_length : {16, 24, 32}) {
        const SRTSOCKET listener = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        configure(listener, false);
        set_integer(listener, SRTO_PBKEYLEN, key_length);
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
        REQUIRE_EQ(srt_listen(listener, 3), 0);
        std::array<SRTSOCKET, 3> callers {};
        std::array<SRTSOCKET, 3> accepted {};
        for (std::size_t index = 0; index < callers.size(); ++index) {
            callers[index] = srt_create_socket();
            REQUIRE(callers[index] != SRT_INVALID_SOCK);
            configure(callers[index], true);
            set_integer(callers[index], SRTO_PBKEYLEN, key_length);
            REQUIRE_EQ(srt_connect(callers[index],
                           reinterpret_cast<const sockaddr*>(&address), size),
                0);
            accepted[index] = srt_accept(listener, nullptr, nullptr);
            REQUIRE(accepted[index] != SRT_INVALID_SOCK);
        }
        for (int round = 0; round < 40; ++round) {
            for (std::size_t index = 0; index < callers.size(); ++index) {
                // Include a fragmented command as well as the consumer's 1316-byte carrier.
                std::vector<char> command(
                    round == 0 && !sensor ? 20'000U : 1'316U);
                for (std::size_t byte = 0; byte < command.size(); ++byte) {
                    command[byte] = static_cast<char>(
                        (byte + index * 71U + round * 13U) & 255U);
                }
                std::vector<char> received(command.size());
                for (const bool reverse : {false, true}) {
                    const auto sender =
                        reverse ? accepted[index] : callers[index];
                    const auto receiver =
                        reverse ? callers[index] : accepted[index];
                    SRT_MSGCTRL control = srt_msgctrl_default;
                    if (sensor) {
                        control.msgttl = 10'000;
                        if (round == 0) {
                            const std::array<char, 1'317> oversized {};
                            REQUIRE_EQ(srt_sendmsg2(sender, oversized.data(),
                                           oversized.size(), &control),
                                SRT_ERROR);
                            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
                        }
                    }
                    if (round == 0 && !sensor) {
                        control.msgttl = 1;
                        REQUIRE_EQ(srt_sendmsg2(sender, command.data(),
                                       command.size(), &control),
                            SRT_ERROR);
                        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
                        control.msgttl = SRT_MSGTTL_INF;
                    }
                    REQUIRE_EQ(srt_sendmsg2(sender, command.data(),
                                   command.size(), &control),
                        static_cast<int>(command.size()));
                    REQUIRE_EQ(srt_recvmsg2(receiver, received.data(),
                                   received.size(), nullptr),
                        static_cast<int>(command.size()));
                    REQUIRE_EQ(received, command);
                }
            }
        }
        for (std::size_t index = 0; index < callers.size(); ++index) {
            for (const auto socket : {callers[index], accepted[index]}) {
                for (const auto option :
                    {SRTO_CRYPTOMODE, SRTO_SNDKMSTATE, SRTO_RCVKMSTATE}) {
                    std::int32_t value = -1;
                    int value_size = sizeof(value);
                    REQUIRE_EQ(
                        srt_getsockflag(socket, option, &value, &value_size),
                        0);
                    REQUIRE_EQ(value,
                        option == SRTO_CRYPTOMODE
                            ? 2
                            : static_cast<int>(SRT_KM_S_SECURED));
                }
                const bool asynchronous = false;
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVSYN, &asynchronous,
                               sizeof(asynchronous)),
                    0);
                std::array<char, 20'000> extra {};
                REQUIRE_EQ(
                    srt_recvmsg(socket, extra.data(), extra.size()), SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
            }
        }
        for (std::size_t index = 0; index < callers.size(); ++index) {
            REQUIRE_EQ(srt_close(callers[index]), 0);
            REQUIRE_EQ(srt_close(accepted[index]), 0);
        }
        // Reconnect while the same listener and UDP port remain alive.
        const auto reconnected = srt_create_socket();
        REQUIRE(reconnected != SRT_INVALID_SOCK);
        configure(reconnected, true);
        set_integer(reconnected, SRTO_PBKEYLEN, key_length);
        REQUIRE_EQ(srt_connect(reconnected,
                       reinterpret_cast<const sockaddr*>(&address), size),
            0);
        const auto fresh = srt_accept(listener, nullptr, nullptr);
        REQUIRE(fresh != SRT_INVALID_SOCK);
        constexpr char fresh_command[] = "fresh-connection-command";
        REQUIRE_EQ(srt_sendmsg(reconnected, fresh_command,
                       sizeof(fresh_command), -1, 0),
            static_cast<int>(sizeof(fresh_command)));
        std::array<char, sizeof(fresh_command)> fresh_received {};
        REQUIRE_EQ(
            srt_recvmsg(fresh, fresh_received.data(), fresh_received.size()),
            static_cast<int>(sizeof(fresh_command)));
        REQUIRE(std::equal(
            fresh_received.begin(), fresh_received.end(), fresh_command));
        REQUIRE_EQ(srt_close(reconnected), 0);
        REQUIRE_EQ(srt_close(fresh), 0);
        REQUIRE_EQ(srt_close(listener), 0);
    }
}

TEST(srt_compat_gcm_control_bidirectional_rotation_and_listener_isolation)
{
    exercise_gcm_profile_listener_isolation(false);
}
TEST(srt_compat_gcm_sensor_bidirectional_rotation_and_listener_isolation)
{
    exercise_gcm_profile_listener_isolation(true);
}

static void exercise_gcm_profile_fail_closed(bool sensor)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    for (int mismatch = 0; mismatch < 6; ++mismatch) {
        const SRTSOCKET listener = srt_create_socket();
        const SRTSOCKET caller = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        REQUIRE(caller != SRT_INVALID_SOCK);
        for (const auto socket : {listener, caller}) {
            const SRT_TRANSTYPE type = socket == listener && mismatch == 3
                ? SRTT_LIVE
                : sensor ? SRTT_SENSOR
                         : SRTT_CONTROL;
            REQUIRE_EQ(
                srt_setsockflag(socket, SRTO_TRANSTYPE, &type, sizeof(type)),
                0);
            const std::int32_t mode = socket == listener && mismatch == 0 ? 1
                : socket == listener && mismatch == 1                     ? 0
                                                                          : 2;
            REQUIRE_EQ(
                srt_setsockflag(socket, SRTO_CRYPTOMODE, &mode, sizeof(mode)),
                0);
            const std::int32_t timeout = 1'500;
            REQUIRE_EQ(srt_setsockflag(
                           socket, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
                0);
            if (!(socket == listener && (mismatch == 1 || mismatch == 4))
                && !(socket == caller && mismatch == 5)) {
                const std::string_view secret =
                    socket == listener && mismatch == 2
                    ? "wrong-control-fixture-secret"
                    : "public-control-fixture-secret";
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE,
                               secret.data(), secret.size()),
                    0);
            }
        }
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
        REQUIRE_EQ(srt_listen(listener, 1), 0);
        REQUIRE_EQ(srt_connect(caller,
                       reinterpret_cast<const sockaddr*>(&address), size),
            SRT_ERROR);
        REQUIRE(srt_getsockstate(caller) != SRTS_CONNECTED);
        constexpr char command[] = "must not escape";
        REQUIRE_EQ(
            srt_sendmsg(caller, command, sizeof(command), -1, 0), SRT_ERROR);
        const bool asynchronous = false;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN, &asynchronous,
                       sizeof(asynchronous)),
            0);
        REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
        REQUIRE_EQ(srt_close(caller), 0);
        REQUIRE_EQ(srt_close(listener), 0);
    }
}

TEST(srt_compat_gcm_control_fails_closed_before_payload)
{
    exercise_gcm_profile_fail_closed(false);
}
TEST(srt_compat_gcm_sensor_fails_closed_before_payload)
{
    exercise_gcm_profile_fail_closed(true);
}

static void exercise_gcm_sensor_bounded_sample_stream(std::int32_t key_length)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    constexpr std::uint32_t samples = 400;
    const auto listener = srt_create_socket();
    const auto caller = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK && caller != SRT_INVALID_SOCK);
    const auto set = [](SRTSOCKET socket, SRT_SOCKOPT option, auto value) {
        REQUIRE_EQ(srt_setsockflag(socket, option, &value, sizeof(value)), 0);
    };
    for (const auto socket : {listener, caller}) {
        set(socket, SRTO_TRANSTYPE, SRTT_SENSOR);
        set(socket, SRTO_CRYPTOMODE, std::int32_t {2});
        set(socket, SRTO_PBKEYLEN, key_length);
        set(socket, SRTO_KMREFRESHRATE, std::int32_t {16});
        set(socket, SRTO_KMPREANNOUNCE, std::int32_t {4});
        set(socket, SRTO_CONNTIMEO, std::int32_t {3000});
        set(socket, SRTO_SNDBUF, std::int32_t {65536});
        set(socket, SRTO_RCVBUF, std::int32_t {65536});
        constexpr char secret[] = "bounded-sensor-gcm-test-fixture";
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_PASSPHRASE, secret, sizeof(secret) - 1),
            0);
    }
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)),
        0);
    int size = sizeof(address);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    REQUIRE_EQ(
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&address), size),
        0);
    const auto accepted = srt_accept(listener, nullptr, nullptr);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    const std::array<SRTSOCKET, 2> sockets {caller, accepted};
    for (const auto socket : sockets) {
        set(socket, SRTO_SNDSYN, false);
        set(socket, SRTO_RCVSYN, false);
    }
    std::array<std::array<bool, samples>, 2> seen {};
    std::array<std::uint32_t, 2> delivered {};
    std::array<std::uint32_t, 2> newest {};
    const auto drain = [&] {
        for (std::size_t direction = 0; direction < sockets.size();
            ++direction) {
            for (std::size_t budget = 0; budget < 64; ++budget) {
                std::array<char, 1316> received {};
                const int count = srt_recvmsg(
                    sockets[1 - direction], received.data(), received.size());
                if (count == SRT_ERROR) {
                    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
                    break;
                }
                REQUIRE_EQ(count, static_cast<int>(received.size()));
                std::uint32_t identity = 0;
                for (std::size_t byte = 0; byte < 4; ++byte) {
                    identity |= static_cast<std::uint32_t>(
                                    static_cast<unsigned char>(received[byte]))
                        << (byte * 8U);
                }
                REQUIRE(identity >= 1 && identity <= samples);
                REQUIRE(!seen[direction][identity - 1]);
                seen[direction][identity - 1] = true;
                for (std::size_t byte = 4; byte < received.size(); ++byte) {
                    REQUIRE_EQ(static_cast<unsigned char>(received[byte]),
                        static_cast<unsigned char>(
                            (identity + byte * 29U + direction * 93U) & 255U));
                }
                ++delivered[direction];
                newest[direction] = std::max(newest[direction], identity);
            }
        }
    };
    for (std::uint32_t identity = 1; identity <= samples; ++identity) {
        for (std::size_t direction = 0; direction < sockets.size();
            ++direction) {
            std::array<char, 1316> payload {};
            for (std::size_t byte = 0; byte < 4; ++byte) {
                payload[byte] = static_cast<char>(identity >> (byte * 8U));
            }
            for (std::size_t byte = 4; byte < payload.size(); ++byte) {
                payload[byte] = static_cast<char>(
                    (identity + byte * 29U + direction * 93U) & 255U);
            }
            const int sent = srt_sendmsg(
                sockets[direction], payload.data(), payload.size(), 50, 0);
            if (sent == SRT_ERROR) {
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCSND);
            } else {
                REQUIRE_EQ(sent, static_cast<int>(payload.size()));
            }
        }
        drain();
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    for (int attempt = 0; attempt < 40; ++attempt) {
        drain();
        std::this_thread::sleep_for(std::chrono::milliseconds {5});
    }
    for (std::size_t direction = 0; direction < sockets.size(); ++direction) {
        REQUIRE(delivered[direction] > samples / 2);
        REQUIRE(newest[direction] > samples - 50);
        SRT_TRACEBSTATS statistics {};
        REQUIRE_EQ(srt_bstats(sockets[direction], &statistics, 0), 0);
        REQUIRE_EQ(statistics.pktRetransTotal, 0);
        std::int32_t mode = 0;
        int mode_size = sizeof(mode);
        REQUIRE_EQ(srt_getsockflag(
                       sockets[direction], SRTO_CRYPTOMODE, &mode, &mode_size),
            0);
        REQUIRE_EQ(mode, 2);
        std::cout << "sensor key_bytes=" << key_length
                  << " direction=" << direction
                  << " delivered=" << delivered[direction]
                  << " newest=" << newest[direction]
                  << " retransmissions=" << statistics.pktRetransTotal
                  << " fec_supply=" << statistics.pktRcvFilterSupplyTotal
                  << " undecryptable=" << statistics.pktRcvUndecryptTotal
                  << '\n';
    }
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted), 0);
    REQUIRE_EQ(srt_close(listener), 0);
}

TEST(srt_compat_sensor_gcm_bounded_sample_stream_aes128)
{
    exercise_gcm_sensor_bounded_sample_stream(16);
}
TEST(srt_compat_sensor_gcm_bounded_sample_stream_aes192)
{
    exercise_gcm_sensor_bounded_sample_stream(24);
}
TEST(srt_compat_sensor_gcm_bounded_sample_stream_aes256)
{
    exercise_gcm_sensor_bounded_sample_stream(32);
}

TEST(srt_compat_crypto_mode_reports_auto_on_unencrypted_connections)
{
    // Applications confirm authenticated encryption by requiring
    // SRTO_CRYPTOMODE == 2 after connecting. A connection that ends up without
    // encryption must therefore not echo the configured GCM request.
    for (const bool caller_has_passphrase : {false, true}) {
        REQUIRE_EQ(srt_startup(), 0);
        constexpr std::int32_t gcm = 2;
        constexpr bool optional = false;
        constexpr std::int32_t timeout_milliseconds = 3'000;
        const SRTSOCKET listener = srt_create_socket();
        const SRTSOCKET caller = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        REQUIRE(caller != SRT_INVALID_SOCK);
        for (const SRTSOCKET socket : {listener, caller}) {
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_CRYPTOMODE, &gcm,
                           static_cast<int>(sizeof(gcm))),
                0);
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_ENFORCEDENCRYPTION,
                           &optional, static_cast<int>(sizeof(optional))),
                0);
            REQUIRE_EQ(
                srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout_milliseconds,
                    static_cast<int>(sizeof(timeout_milliseconds))),
                0);
        }
        if (caller_has_passphrase) {
            // The listener has no secret: optional encryption falls back.
            constexpr char passphrase[] = "robotweax-optional-gcm-fallback";
            REQUIRE_EQ(srt_setsockflag(caller, SRTO_PASSPHRASE, passphrase,
                           static_cast<int>(sizeof(passphrase) - 1U)),
                0);
        }

        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       static_cast<int>(sizeof(address))),
            0);
        int address_size = static_cast<int>(sizeof(address));
        REQUIRE_EQ(srt_getsockname(listener,
                       reinterpret_cast<sockaddr*>(&address), &address_size),
            0);
        REQUIRE_EQ(srt_listen(listener, 1), 0);

        std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
        std::thread accept_thread([&] {
            accepted.store(srt_accept(listener, nullptr, nullptr));
        });
        const int connected =
            srt_connect(caller, reinterpret_cast<const sockaddr*>(&address),
                static_cast<int>(sizeof(address)));
        if (connected == SRT_ERROR) {
            (void)srt_close(listener);
        }
        accept_thread.join();
        REQUIRE_EQ(connected, 0);
        REQUIRE(accepted.load() != SRT_INVALID_SOCK);

        for (const SRTSOCKET socket : {caller, accepted.load()}) {
            std::int32_t mode = -1;
            int mode_size = static_cast<int>(sizeof(mode));
            REQUIRE_EQ(
                srt_getsockflag(socket, SRTO_CRYPTOMODE, &mode, &mode_size), 0);
            REQUIRE_EQ(mode, 0);
        }
        REQUIRE_EQ(srt_close(caller), 0);
        REQUIRE_EQ(srt_close(accepted.load()), 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
    }
}
#endif

namespace {

// The reference implementation leaves the handshake encryption field at 0
// ("no encryption advertised") unless SRTO_PBKEYLEN is set; the key material
// alone carries the key length. Clearing the field on every handshake
// reproduces that default between two Robotweax peers.
void clear_advertised_key_length(std::span<std::byte> datagram) noexcept
{
    constexpr std::size_t encryption_field_offset = 16U + 4U;
    if (datagram.size() < encryption_field_offset + 2U
        || (std::to_integer<unsigned>(datagram[0]) & 0x80U) == 0U
        || (std::to_integer<unsigned>(datagram[0]) & 0x7fU) != 0U
        || datagram[1] != std::byte {0}) {
        return;
    }
    datagram[encryption_field_offset] = std::byte {0};
    datagram[encryption_field_offset + 1U] = std::byte {0};
}

} // namespace

TEST(srt_compat_encryption_works_without_an_advertised_key_length)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    robotweax::srt::UdpSocket front;
    robotweax::srt::UdpSocket back;
    if (!front.valid() || !back.valid()
        || front.bind(robotweax::srt::IpEndpoint::loopback())
            != robotweax::srt::Error::none
        || back.bind(robotweax::srt::IpEndpoint::loopback())
            != robotweax::srt::Error::none) {
        return;
    }
    const auto front_endpoint = front.local_endpoint();
    REQUIRE(front_endpoint);

    constexpr char passphrase[] = "robotweax-unadvertised-key-length";
    constexpr std::int32_t timeout = 3'000;
    const SRTSOCKET listener = srt_create_socket();
    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE(caller != SRT_INVALID_SOCK);
    for (const SRTSOCKET socket : {listener, caller}) {
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, passphrase,
                       static_cast<int>(sizeof(passphrase) - 1U)),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout,
                       static_cast<int>(sizeof(timeout))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout,
                       static_cast<int>(sizeof(timeout))),
            0);
    }
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                   static_cast<int>(sizeof(address))),
        0);
    int address_size = static_cast<int>(sizeof(address));
    REQUIRE_EQ(srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                   &address_size),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    const auto listener_endpoint =
        robotweax::srt::IpEndpoint::loopback(ntohs(address.sin_port));

    std::atomic<bool> stop {false};
    std::thread relay([&] {
        std::array<std::byte, 1'600> datagram {};
        robotweax::srt::IpEndpoint caller_endpoint {};
        bool caller_known = false;
        while (!stop.load()) {
            for (auto* socket : {&front, &back}) {
                const auto ready = socket->wait_readable(5);
                if (!ready || !ready.ready) {
                    continue;
                }
                const auto received = socket->receive_from(datagram);
                if (!received) {
                    continue;
                }
                auto bytes =
                    std::span {datagram}.first(received.bytes_transferred);
                clear_advertised_key_length(bytes);
                if (socket == &front) {
                    caller_endpoint = received.peer;
                    caller_known = true;
                    (void)back.send_to(bytes, listener_endpoint);
                } else if (caller_known) {
                    (void)front.send_to(bytes, caller_endpoint);
                }
            }
        }
    });

    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    sockaddr_in relay_address {};
    relay_address.sin_family = AF_INET;
    relay_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    relay_address.sin_port = htons(front_endpoint.endpoint.port);
    const auto* target = reinterpret_cast<const sockaddr*>(&relay_address);
    const int connected =
        srt_connect(caller, target, static_cast<int>(sizeof(relay_address)));
    if (connected == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();

    bool delivered = false;
    std::int32_t receive_state = -1;
    if (connected == 0 && accepted.load() != SRT_INVALID_SOCK) {
        constexpr std::string_view message {"encrypted, not advertised"};
        const int message_size = static_cast<int>(message.size());
        const int sent = srt_send(caller, message.data(), message_size);
        std::array<char, 1'500> received {};
        const int length = srt_recvmsg(accepted.load(), received.data(),
            static_cast<int>(received.size()));
        const auto received_size =
            length > 0 ? static_cast<std::size_t>(length) : 0U;
        const std::string_view text {received.data(), received_size};
        delivered = sent == message_size && text == message;
        int size = static_cast<int>(sizeof(receive_state));
        (void)srt_getsockflag(
            accepted.load(), SRTO_RCVKMSTATE, &receive_state, &size);
    }
    stop.store(true);
    relay.join();

    REQUIRE_EQ(connected, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);
    REQUIRE(delivered);
    REQUIRE_EQ(receive_state, static_cast<std::int32_t>(SRT_KM_S_SECURED));
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
}

TEST(srt_compat_caller_distinguishes_missing_and_wrong_peer_secrets)
{
    for (const bool synchronous : {true, false}) {
        for (int variant = 0; variant < 3; ++variant) {
            ScopedSrtRuntime runtime;
            REQUIRE_EQ(runtime.startup_result, 0);
            const SRTSOCKET listener = srt_create_socket();
            const SRTSOCKET caller = srt_create_socket();
            REQUIRE(listener != SRT_INVALID_SOCK);
            REQUIRE(caller != SRT_INVALID_SOCK);
            constexpr char secret[] = "robotweax-rejection-fixture";
            for (const auto socket : {listener, caller}) {
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, secret,
                               static_cast<int>(sizeof(secret) - 1U)),
                    0);
            }
            REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN, &synchronous,
                           static_cast<int>(sizeof(synchronous))),
                0);
            sockaddr_in address {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                           static_cast<int>(sizeof(address))),
                0);
            int size = static_cast<int>(sizeof(address));
            REQUIRE_EQ(srt_getsockname(listener,
                           reinterpret_cast<sockaddr*>(&address), &size),
                0);
            REQUIRE_EQ(srt_listen(listener, 4), 0);
            const auto record =
                robotweax::srt::compat::SocketRegistry::instance().find(
                    listener);
            REQUIRE(record != nullptr);
            ReplacedKeyResponse replacement {record->channel, variant};
            replacement.channel->set_send_hook_for_testing(
                replace_key_response, &replacement);
            const int poll = srt_epoll_create();
            REQUIRE(poll >= 0);
            const int events = SRT_EPOLL_ERR;
            REQUIRE_EQ(srt_epoll_add_usock(poll, caller, &events), 0);
            const int result = srt_connect(
                caller, reinterpret_cast<sockaddr*>(&address), size);
            if (synchronous) {
                REQUIRE_EQ(result, SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
            } else {
                REQUIRE_EQ(result, 0);
                std::array<SRT_EPOLL_EVENT, 1> ready {};
                REQUIRE_EQ(srt_epoll_uwait(poll, ready.data(), 1, 5'000), 1);
                REQUIRE_EQ(ready[0].events, SRT_EPOLL_ERR);
            }
            REQUIRE(replacement.replacements.load() > 0);
            REQUIRE_EQ(srt_getrejectreason(caller),
                variant == 2 ? SRT_REJ_BADSECRET : SRT_REJ_UNSECURE);
            REQUIRE_EQ(srt_epoll_release(poll), 0);
            REQUIRE_EQ(srt_close(caller), 0);
            REQUIRE_EQ(srt_close(listener), 0);
        }
    }
}

TEST(srt_compat_listener_reports_key_state_under_optional_encryption)
{
    // Reference behaviour with SRTO_ENFORCEDENCRYPTION=false: a listener that
    // cannot use the caller's key material answers with a four-byte KMRSP and
    // reports SRTO_RCVKMSTATE NOSECRET (no passphrase) or BADSECRET (a
    // different passphrase). SRTO_KMSTATE follows the receiving direction on a
    // socket that is not marked with SRTO_SENDER.
#ifdef ENABLE_AEAD_API_PREVIEW
    constexpr int scenario_count = 4;
#else
    constexpr int scenario_count = 2;
#endif
    for (int scenario = 0; scenario < scenario_count; ++scenario) {
        const bool listener_has_passphrase = scenario != 0;
        const bool mode_mismatch = scenario >= 2;
        REQUIRE_EQ(srt_startup(), 0);
        constexpr bool optional = false;
        constexpr std::int32_t timeout = 3'000;
        const SRTSOCKET listener = srt_create_socket();
        const SRTSOCKET caller = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        REQUIRE(caller != SRT_INVALID_SOCK);
        for (const SRTSOCKET socket : {listener, caller}) {
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_ENFORCEDENCRYPTION,
                           &optional, static_cast<int>(sizeof(optional))),
                0);
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout,
                           static_cast<int>(sizeof(timeout))),
                0);
        }
        constexpr char caller_secret[] = "robotweax-caller-secret";
        REQUIRE_EQ(srt_setsockflag(caller, SRTO_PASSPHRASE, caller_secret,
                       static_cast<int>(sizeof(caller_secret) - 1U)),
            0);
        if (listener_has_passphrase) {
            const std::string_view listener_secret =
                mode_mismatch ? caller_secret : "robotweax-other-secret";
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE,
                           listener_secret.data(),
                           static_cast<int>(listener_secret.size())),
                0);
        }

#ifdef ENABLE_AEAD_API_PREVIEW
        if (mode_mismatch) {
            const std::int32_t caller_mode = scenario == 2 ? 2 : 1;
            const std::int32_t listener_mode = scenario == 2 ? 1 : 2;
            REQUIRE_EQ(srt_setsockflag(caller, SRTO_CRYPTOMODE, &caller_mode,
                           static_cast<int>(sizeof(caller_mode))),
                0);
            REQUIRE_EQ(
                srt_setsockflag(listener, SRTO_CRYPTOMODE, &listener_mode,
                    static_cast<int>(sizeof(listener_mode))),
                0);
        }
#endif
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       static_cast<int>(sizeof(address))),
            0);
        int address_size = static_cast<int>(sizeof(address));
        REQUIRE_EQ(srt_getsockname(listener,
                       reinterpret_cast<sockaddr*>(&address), &address_size),
            0);
        REQUIRE_EQ(srt_listen(listener, 1), 0);

        std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
        std::thread accept_thread([&] {
            accepted.store(srt_accept(listener, nullptr, nullptr));
        });
        const auto* target = reinterpret_cast<const sockaddr*>(&address);
        const int connected =
            srt_connect(caller, target, static_cast<int>(sizeof(address)));
        if (connected == SRT_ERROR) {
            (void)srt_close(listener);
        }
        accept_thread.join();
        REQUIRE_EQ(connected, 0);
        REQUIRE(accepted.load() != SRT_INVALID_SOCK);

        const auto state_of = [](SRTSOCKET socket, SRT_SOCKOPT option) {
            std::int32_t state = -1;
            int size = static_cast<int>(sizeof(state));
            REQUIRE_EQ(srt_getsockflag(socket, option, &state, &size), 0);
            return state;
        };
        const std::int32_t expected = mode_mismatch
            ? static_cast<std::int32_t>(SRT_KM_S_BADCRYPTOMODE)
            : listener_has_passphrase
            ? static_cast<std::int32_t>(SRT_KM_S_BADSECRET)
            : static_cast<std::int32_t>(SRT_KM_S_NOSECRET);
        REQUIRE_EQ(state_of(accepted.load(), SRTO_RCVKMSTATE), expected);
        // A listener with a passphrase keeps encrypting and preserves the
        // precise failure (wrong secret or incompatible cipher).
        const std::int32_t listener_sends = listener_has_passphrase
            ? expected
            : static_cast<std::int32_t>(SRT_KM_S_UNSECURED);
        REQUIRE_EQ(state_of(accepted.load(), SRTO_SNDKMSTATE), listener_sends);
        REQUIRE_EQ(state_of(accepted.load(), SRTO_KMSTATE), expected);
        // The caller keeps encrypting and reports what the listener answered.
        REQUIRE_EQ(state_of(caller, SRTO_SNDKMSTATE), expected);

        REQUIRE_EQ(srt_close(caller), 0);
        REQUIRE_EQ(srt_close(accepted.load()), 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
    }
}

TEST(srt_compat_optional_encryption_never_sends_the_secret_side_in_clear)
{
    // Reference behaviour with SRTO_ENFORCEDENCRYPTION=false and a passphrase
    // on one side only: that side keeps encrypting, so the peer cannot read
    // (and never receives in clear) what it sends; the other direction flows
    // in clear; the connection stays up.
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    constexpr bool optional = false;
    constexpr std::int32_t timeout = 1'000;
    const SRTSOCKET listener = srt_create_socket();
    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE(caller != SRT_INVALID_SOCK);
    for (const SRTSOCKET socket : {listener, caller}) {
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ENFORCEDENCRYPTION, &optional,
                       static_cast<int>(sizeof(optional))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout,
                       static_cast<int>(sizeof(timeout))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout,
                       static_cast<int>(sizeof(timeout))),
            0);
    }
    constexpr char secret[] = "robotweax-one-sided-secret";
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PASSPHRASE, secret,
                   static_cast<int>(sizeof(secret) - 1U)),
        0);

    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                   static_cast<int>(sizeof(address))),
        0);
    int address_size = static_cast<int>(sizeof(address));
    REQUIRE_EQ(srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                   &address_size),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    const auto* target = reinterpret_cast<const sockaddr*>(&address);
    const int connected =
        srt_connect(caller, target, static_cast<int>(sizeof(address)));
    if (connected == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();
    REQUIRE_EQ(connected, 0);
    const SRTSOCKET peer = accepted.load();
    REQUIRE(peer != SRT_INVALID_SOCK);

    std::int32_t caller_sends = -1;
    int state_size = static_cast<int>(sizeof(caller_sends));
    REQUIRE_EQ(
        srt_getsockflag(caller, SRTO_SNDKMSTATE, &caller_sends, &state_size),
        0);
    REQUIRE_EQ(caller_sends, static_cast<std::int32_t>(SRT_KM_S_NOSECRET));

    constexpr std::string_view secret_text {"must never arrive in clear"};
    const int secret_size = static_cast<int>(secret_text.size());
    REQUIRE_EQ(srt_send(caller, secret_text.data(), secret_size), secret_size);
    std::array<char, 1'500> received {};
    const int buffer_size = static_cast<int>(received.size());
    REQUIRE_EQ(srt_recvmsg(peer, received.data(), buffer_size), SRT_ERROR);
    const int timed_out = srt_getlasterror(nullptr);
    REQUIRE(timed_out == SRT_ETIMEOUT || timed_out == SRT_EASYNCRCV);
    SRT_TRACEBSTATS statistics {};
    REQUIRE_EQ(srt_bstats(peer, &statistics, 0), 0);
    REQUIRE(statistics.pktRcvUndecryptTotal >= 1);

    constexpr std::string_view reply {"clear from the side without a secret"};
    const int reply_size = static_cast<int>(reply.size());
    REQUIRE_EQ(srt_send(peer, reply.data(), reply_size), reply_size);
    const int length = srt_recvmsg(caller, received.data(), buffer_size);
    REQUIRE_EQ(length, reply_size);
    const std::string_view text {
        received.data(), static_cast<std::size_t>(length)};
    REQUIRE(text == reply);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(peer), SRTS_CONNECTED);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(peer), 0);
    REQUIRE_EQ(srt_close(listener), 0);
}

TEST(srt_compat_file_type_exposes_the_implemented_reference_option_bundle)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const SRT_TRANSTYPE type = SRTT_FILE;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_TRANSTYPE,
                   &type, static_cast<int>(sizeof(type))),
        0);

    SRT_TRANSTYPE actual_type = SRTT_INVALID;
    int size = static_cast<int>(sizeof(actual_type));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_TRANSTYPE,
                   &actual_type, &size),
        0);
    REQUIRE_EQ(actual_type, SRTT_FILE);

    bool enabled = true;
    size = static_cast<int>(sizeof(enabled));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_MESSAGEAPI,
                   &enabled, &size),
        0);
    REQUIRE(!enabled);
    size = static_cast<int>(sizeof(enabled));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_TSBPDMODE,
                   &enabled, &size),
        0);
    REQUIRE(!enabled);
    size = static_cast<int>(sizeof(enabled));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_TLPKTDROP,
                   &enabled, &size),
        0);
    REQUIRE(!enabled);
    size = static_cast<int>(sizeof(enabled));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_NAKREPORT,
                   &enabled, &size),
        0);
    REQUIRE(!enabled);

    std::int32_t value = 0;
    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_PAYLOADSIZE,
                   &value, &size),
        0);
    REQUIRE_EQ(value, SRT_LIVE_MAX_PLSIZE);
    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_RETRANSMITALGO,
                   &value, &size),
        0);
    REQUIRE_EQ(value, 0);
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    const auto advertises_retransmit = [&] {
        std::lock_guard lock(record->mutex);
        return (record->native_options.handshake_parameters().flags
                   & static_cast<std::uint32_t>(
                       robotweax::srt::HandshakeExtensionFlag::retransmit_flag))
            != 0U;
    };
    REQUIRE(advertises_retransmit());
    value = 1;
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_RETRANSMITALGO, &value, sizeof(value)), 0);
    REQUIRE(advertises_retransmit());
    size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_RETRANSMITALGO, &value, &size), 0);
    REQUIRE_EQ(value, 1);
    value = 0;
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_RETRANSMITALGO, &value, sizeof(value)), 0);
    REQUIRE(advertises_retransmit());
    size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_RETRANSMITALGO, &value, &size), 0);
    REQUIRE_EQ(value, 0);
    size = static_cast<int>(sizeof(value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_SNDDROPDELAY,
                   &value, &size),
        0);
    REQUIRE_EQ(value, -1);

    linger linger_value{};
    size = static_cast<int>(sizeof(linger_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_LINGER,
                   &linger_value, &size),
        0);
    REQUIRE_EQ(linger_value.l_onoff, 1);
    REQUIRE_EQ(linger_value.l_linger, 180);

    linger_value = {
        .l_onoff = 1,
        .l_linger = 7,
    };
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_LINGER,
                   &linger_value,
                   static_cast<int>(sizeof(linger_value))),
        0);
    linger_value = {};
    size = static_cast<int>(sizeof(linger_value));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_LINGER,
                   &linger_value, &size),
        0);
    REQUIRE_EQ(linger_value.l_onoff, 1);
    REQUIRE_EQ(linger_value.l_linger, 7);

#if !defined(_WIN32)
    linger_value.l_linger = -1;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_LINGER,
                   &linger_value,
                   static_cast<int>(sizeof(linger_value))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
#endif

    const bool message_api = true;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_MESSAGEAPI,
                   &message_api,
                   static_cast<int>(sizeof(message_api))),
        0);
    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_sensor_type_selects_and_leaves_the_versioned_filter)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    const auto set_type = [&](SRT_TRANSTYPE type) {
        return srt_setsockflag(
            socket, SRTO_TRANSTYPE, &type, static_cast<int>(sizeof(type)));
    };
    const auto get_type = [&] {
        SRT_TRANSTYPE type = SRTT_INVALID;
        int size = static_cast<int>(sizeof(type));
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_TRANSTYPE, &type, &size), 0);
        return type;
    };
    const auto get_filter = [&] {
        std::array<char, 96> filter {};
        int size = static_cast<int>(filter.size());
        REQUIRE_EQ(
            srt_getsockflag(socket, SRTO_PACKETFILTER, filter.data(), &size),
            0);
        return std::string {filter.data(), static_cast<std::size_t>(size)};
    };

    constexpr std::string_view sensor_filter =
        "fec-sensor-v1,cols:4,rows:1,arq:never";
    REQUIRE_EQ(set_type(SRTT_SENSOR), 0);
    REQUIRE_EQ(get_type(), SRTT_SENSOR);
    REQUIRE_EQ(get_filter(), sensor_filter);
    for (const SRT_SOCKOPT option :
        {SRTO_TSBPDMODE, SRTO_TLPKTDROP, SRTO_NAKREPORT}) {
        bool enabled = true;
        int size = static_cast<int>(sizeof(enabled));
        REQUIRE_EQ(srt_getsockflag(socket, option, &enabled, &size), 0);
        REQUIRE(!enabled);
    }
    bool message_api = false;
    int size = static_cast<int>(sizeof(message_api));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_MESSAGEAPI, &message_api, &size), 0);
    REQUIRE(message_api);
    std::int32_t retransmission = -1;
    size = static_cast<int>(sizeof(retransmission));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_RETRANSMITALGO, &retransmission, &size),
        0);
    REQUIRE_EQ(retransmission, 0);

    constexpr std::string_view generic_filter = "fec,cols:4";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PACKETFILTER, generic_filter.data(),
                   static_cast<int>(generic_filter.size())),
        SRT_ERROR);
    REQUIRE_EQ(get_type(), SRTT_SENSOR);
    REQUIRE_EQ(get_filter(), sensor_filter);

    REQUIRE_EQ(set_type(SRTT_LIVE), 0);
    REQUIRE_EQ(get_type(), SRTT_LIVE);
    REQUIRE(get_filter().empty());
    REQUIRE_EQ(set_type(SRTT_FILE), 0);
    REQUIRE_EQ(get_type(), SRTT_FILE);
    REQUIRE_EQ(set_type(SRTT_SENSOR), 0);
    REQUIRE_EQ(get_type(), SRTT_SENSOR);
    REQUIRE_EQ(get_filter(), sensor_filter);
    REQUIRE_EQ(set_type(SRTT_FILE), 0);
    REQUIRE(get_filter().empty());

    REQUIRE_EQ(set_type(SRTT_INVALID), SRT_ERROR);
    REQUIRE_EQ(get_type(), SRTT_FILE);
    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_control_type_sets_a_distinct_reliable_message_bundle)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const auto set_type = [&](SRT_TRANSTYPE type) {
        return srt_setsockflag(
            socket, SRTO_TRANSTYPE, &type, static_cast<int>(sizeof(type)));
    };
    const auto get_type = [&] {
        SRT_TRANSTYPE actual = SRTT_INVALID;
        int size = static_cast<int>(sizeof(actual));
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_TRANSTYPE, &actual, &size), 0);
        return actual;
    };
    REQUIRE_EQ(set_type(SRTT_CONTROL), 0);
    REQUIRE_EQ(get_type(), SRTT_CONTROL);
    for (const SRT_SOCKOPT option :
        {SRTO_TSBPDMODE, SRTO_TLPKTDROP, SRTO_NAKREPORT}) {
        bool enabled = true;
        int size = static_cast<int>(sizeof(enabled));
        REQUIRE_EQ(srt_getsockflag(socket, option, &enabled, &size), 0);
        REQUIRE(!enabled);
    }
    bool message_api = false;
    int size = static_cast<int>(sizeof(message_api));
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_MESSAGEAPI, &message_api, &size), 0);
    REQUIRE(message_api);
    const bool disabled = false;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_MESSAGEAPI, &disabled,
                   static_cast<int>(sizeof(disabled))),
        SRT_ERROR);
    constexpr char fec[] = "fec,cols:4";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PACKETFILTER, fec,
                   static_cast<int>(sizeof(fec) - 1U)),
        SRT_ERROR);
    REQUIRE_EQ(get_type(), SRTT_CONTROL);

    REQUIRE_EQ(set_type(SRTT_FILE), 0);
    REQUIRE_EQ(get_type(), SRTT_FILE);
    REQUIRE_EQ(set_type(SRTT_CONTROL), 0);
    REQUIRE_EQ(set_type(SRTT_LIVE), 0);
    REQUIRE_EQ(get_type(), SRTT_LIVE);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PACKETFILTER, fec,
                   static_cast<int>(sizeof(fec) - 1U)),
        0);
    REQUIRE_EQ(set_type(SRTT_CONTROL), 0);
    std::array<char, 64> filter {};
    size = static_cast<int>(filter.size());
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_PACKETFILTER, filter.data(), &size), 0);
    REQUIRE_EQ(size, 0);
    REQUIRE_EQ(set_type(SRTT_SENSOR), 0);
    REQUIRE_EQ(set_type(SRTT_CONTROL), 0);
    REQUIRE_EQ(get_type(), SRTT_CONTROL);
    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_congestion_option_selects_a_controller_without_a_mode_bundle)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);

    constexpr char file_controller[] = "file";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONGESTION,
                   file_controller,
                   static_cast<int>(
                       sizeof(file_controller) - 1U)),
        0);
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance()
            .find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE_EQ(record->native_options
                .congestion_controller(),
            robotweax::srt::CongestionController::file);
        REQUIRE_EQ(record->native_options
                .transmission_type(),
            robotweax::srt::TransmissionType::live);
        REQUIRE(record->native_options.message_api());
        record->state = SRTS_OPENED;
    }

    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONGESTION, "", 0), 0);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE_EQ(record->native_options.congestion_controller(),
            robotweax::srt::CongestionController::live);
    }
    constexpr char live_controller[] = "live";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONGESTION,
                   live_controller,
                   static_cast<int>(
                       sizeof(live_controller) - 1U)),
        0);
    constexpr char unknown_controller[] = "cubic";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONGESTION,
                   unknown_controller,
                   static_cast<int>(
                       sizeof(unknown_controller) - 1U)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_EINVPARAM);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONGESTION,
                   live_controller,
                   static_cast<int>(
                       sizeof(live_controller))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_EINVPARAM);

    char controller[8]{};
    int controller_size =
        static_cast<int>(sizeof(controller));
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_CONGESTION,
                   controller, &controller_size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_EINVOP);

    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTING;
    }
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONGESTION,
                   live_controller,
                   static_cast<int>(
                       sizeof(live_controller) - 1U)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_ECONNSOCK);

    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_INIT;
    }
    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_nonblocking_rendezvous_uses_an_affinity_actor)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);

    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET left = srt_create_socket();
    const SRTSOCKET right = srt_create_socket();
    REQUIRE(left != SRT_INVALID_SOCK);
    REQUIRE(right != SRT_INVALID_SOCK);
    const bool enabled = true;
    const bool asynchronous = false;
    constexpr std::int32_t connection_timeout = 500;
    constexpr std::int32_t receive_timeout = 1'000;
    ConnectCallbackObservation left_callback;
    ConnectCallbackObservation right_callback;
    for (const SRTSOCKET socket : {left, right}) {
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS, &enabled,
                       static_cast<int>(sizeof(enabled))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVSYN, &asynchronous,
                       static_cast<int>(sizeof(asynchronous))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &connection_timeout,
                       static_cast<int>(sizeof(connection_timeout))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO, &receive_timeout,
                       static_cast<int>(sizeof(receive_timeout))),
            0);
    }
    REQUIRE_EQ(
        srt_connect_callback(left, observe_connect_result, &left_callback), 0);
    REQUIRE_EQ(
        srt_connect_callback(right, observe_connect_result, &right_callback),
        0);

    if (srt_bind(left, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESOCKFAIL);
        REQUIRE_EQ(srt_close(left), 0);
        REQUIRE_EQ(srt_close(right), 0);
        return;
    }
    if (srt_bind(right, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESOCKFAIL);
        REQUIRE_EQ(srt_close(left), 0);
        REQUIRE_EQ(srt_close(right), 0);
        return;
    }

    sockaddr_in left_name {};
    sockaddr_in right_name {};
    int left_name_size = static_cast<int>(sizeof(left_name));
    int right_name_size = static_cast<int>(sizeof(right_name));
    REQUIRE_EQ(srt_getsockname(left, reinterpret_cast<sockaddr*>(&left_name),
                   &left_name_size),
        0);
    REQUIRE_EQ(srt_getsockname(right, reinterpret_cast<sockaddr*>(&right_name),
                   &right_name_size),
        0);

    REQUIRE_EQ(srt_connect(left, reinterpret_cast<const sockaddr*>(&right_name),
                   static_cast<int>(sizeof(right_name))),
        0);
    const auto left_record =
        robotweax::srt::compat::SocketRegistry::instance().find(left);
    REQUIRE(left_record != nullptr);
    {
        std::lock_guard lock(left_record->mutex);
        REQUIRE(!left_record->connect_worker.joinable());
        REQUIRE(left_record->connect_handshake_operation != nullptr);
    }
    REQUIRE_EQ(srt_getsockstate(left), SRTS_CONNECTING);

    REQUIRE_EQ(srt_connect(right, reinterpret_cast<const sockaddr*>(&left_name),
                   static_cast<int>(sizeof(left_name))),
        0);
    REQUIRE(wait_for_connected_state(left));
    REQUIRE(wait_for_connected_state(right));
    REQUIRE_EQ(left_callback.calls.load(), 0);
    REQUIRE_EQ(right_callback.calls.load(), 0);
    REQUIRE_EQ(srt_getsockstate(left), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(right), SRTS_CONNECTED);

    const auto right_record =
        robotweax::srt::compat::SocketRegistry::instance().find(right);
    REQUIRE(right_record != nullptr);
    REQUIRE(wait_for_connect_cleanup(left_record, std::chrono::seconds {5}));
    REQUIRE(wait_for_connect_cleanup(right_record, std::chrono::seconds {5}));
    {
        std::lock_guard left_lock(left_record->mutex);
        REQUIRE(!left_record->connect_worker.joinable());
        REQUIRE(left_record->connect_handshake_operation == nullptr);
    }
    {
        std::lock_guard right_lock(right_record->mutex);
        REQUIRE(!right_record->connect_worker.joinable());
        REQUIRE(right_record->connect_handshake_operation == nullptr);
    }

    // RCVSYN=false selected the asynchronous connect contract and also leaves
    // application receives nonblocking. Restore a bounded blocking receive so
    // this transport assertion waits for packet readiness instead of racing
    // the loopback dispatcher immediately after srt_send returns.
    REQUIRE_EQ(srt_setsockflag(right, SRTO_RCVSYN, &enabled,
                   static_cast<int>(sizeof(enabled))),
        0);
    constexpr char payload[] = "asynchronous rendezvous actor";
    REQUIRE_EQ(srt_send(left, payload, static_cast<int>(sizeof(payload))),
        static_cast<int>(sizeof(payload)));
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(
        srt_recv(right, received.data(), static_cast<int>(received.size())),
        static_cast<int>(sizeof(payload)));
    REQUIRE_EQ(std::memcmp(received.data(), payload, sizeof(payload)), 0);

    REQUIRE_EQ(srt_close(left), 0);
    REQUIRE_EQ(srt_close(right), 0);
}

TEST(srt_compat_nonblocking_rendezvous_actor_closes_while_pending)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);

    const UDPSOCKET sink = create_udp_socket();
#if defined(_WIN32)
    if (sink == INVALID_SOCKET) {
#else
    if (sink < 0) {
#endif
        return;
    }
    sockaddr_in sink_address {};
    sink_address.sin_family = AF_INET;
    sink_address.sin_port = 0;
    sink_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(sink, reinterpret_cast<const sockaddr*>(&sink_address),
            static_cast<NativeSocketLength>(sizeof(sink_address)))
        != 0) {
        close_udp_socket(sink);
        return;
    }
    NativeSocketLength sink_address_size =
        static_cast<NativeSocketLength>(sizeof(sink_address));
    REQUIRE_EQ(::getsockname(sink, reinterpret_cast<sockaddr*>(&sink_address),
                   &sink_address_size),
        0);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const bool enabled = true;
    const bool asynchronous = false;
    constexpr std::int32_t connection_timeout = 30'000;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS, &enabled,
                   static_cast<int>(sizeof(enabled))),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &connection_timeout,
                   static_cast<int>(sizeof(connection_timeout))),
        0);
    ConnectCallbackObservation callback;
    REQUIRE_EQ(
        srt_connect_callback(socket, observe_connect_result, &callback), 0);

    sockaddr_in local_address {};
    local_address.sin_family = AF_INET;
    local_address.sin_port = 0;
    local_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (srt_bind(socket, reinterpret_cast<const sockaddr*>(&local_address),
            static_cast<int>(sizeof(local_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESOCKFAIL);
        REQUIRE_EQ(srt_close(socket), 0);
        close_udp_socket(sink);
        return;
    }
    REQUIRE_EQ(
        srt_connect(socket, reinterpret_cast<const sockaddr*>(&sink_address),
            static_cast<int>(sizeof(sink_address))),
        0);
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE(!record->connect_worker.joinable());
        REQUIRE(record->connect_handshake_operation != nullptr);
    }
    REQUIRE_EQ(srt_getsockstate(socket), SRTS_CONNECTING);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(callback.calls.load(), 0);
    close_udp_socket(sink);
}

TEST(srt_compat_early_source_time_does_not_stall_delivery)
{
    // A source time before srt_connection_time is rejected, as in Haivision
    // SRT 1.5.7. One at that time precedes the timestamp origin (connection
    // start); it must not wrap to a large 32-bit timestamp and stall every
    // later packet on the receiver.
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);

    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    if (srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE(false);
    }
    REQUIRE_EQ(srt_listen(listener, 4), 0);
    sockaddr_in listener_name {};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&listener_name),
            &listener_name_size),
        0);

    constexpr std::int32_t connection_timeout_milliseconds = 3'000;
    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &connection_timeout_milliseconds,
                   static_cast<int>(sizeof(connection_timeout_milliseconds))),
        0);
    const auto before_connect = srt_time_now();
    while (srt_time_now() <= before_connect)
        std::this_thread::yield();
    // Start the accept thread only after all fallible setup assertions.
    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&listener_name), listener_name_size);
    // Closing the listener wakes accept if connection setup failed. Do not
    // assert or unwind while a joinable thread is still alive.
    if (connect_result != 0) {
        (void)srt_close(listener);
    }
    accept_thread.join();
    if (connect_result != 0) {
        (void)srt_close(caller);
        if (accepted.load() != SRT_INVALID_SOCK) {
            (void)srt_close(accepted.load());
        }
    }
    REQUIRE_EQ(connect_result, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);

    // Bound the receive so a stalled clock surfaces as a timeout, not a hang.
    constexpr std::int32_t receive_timeout_milliseconds = 2'000;
    REQUIRE_EQ(srt_setsockflag(accepted.load(), SRTO_RCVTIMEO,
                   &receive_timeout_milliseconds,
                   static_cast<int>(sizeof(receive_timeout_milliseconds))),
        0);

    const std::int64_t connection_time = srt_connection_time(caller);
    REQUIRE(connection_time > before_connect);

    // A source time captured after creation and before implicit bind fails.
    SRT_MSGCTRL early_control = srt_msgctrl_default;
    early_control.srctime = before_connect;
    constexpr char first_payload[] = "cached-frame";
    REQUIRE_EQ(srt_sendmsg2(caller, first_payload,
                   static_cast<int>(sizeof(first_payload)), &early_control),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);

    // First message: the reported start time, before the timestamp origin.
    early_control = srt_msgctrl_default;
    early_control.srctime = connection_time;
    REQUIRE_EQ(srt_sendmsg2(caller, first_payload,
                   static_cast<int>(sizeof(first_payload)), &early_control),
        static_cast<int>(sizeof(first_payload)));

    // Later messages use the default (current) source time.
    constexpr char later_payload[] = "live-frame";
    for (int index = 0; index < 3; ++index) {
        REQUIRE_EQ(srt_sendmsg(caller, later_payload,
                       static_cast<int>(sizeof(later_payload)), -1, true),
            static_cast<int>(sizeof(later_payload)));
    }

    // Every message must be delivered; the poisoned-clock bug times these out.
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recvmsg(accepted.load(), received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(first_payload)));
    for (int index = 0; index < 3; ++index) {
        REQUIRE_EQ(srt_recvmsg(accepted.load(), received.data(),
                       static_cast<int>(received.size())),
            static_cast<int>(sizeof(later_payload)));
    }

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
}

TEST(srt_compat_encrypted_rendezvous_peers_exchange_a_message)
{
    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr =
        htonl(INADDR_LOOPBACK);

    const SRTSOCKET left = srt_create_socket();
    const SRTSOCKET right = srt_create_socket();
    REQUIRE(left != SRT_INVALID_SOCK);
    REQUIRE(right != SRT_INVALID_SOCK);
    constexpr std::int32_t left_flow_window = 111;
    constexpr std::int32_t right_flow_window = 222;
    REQUIRE_EQ(srt_setsockflag(left, SRTO_FC, &left_flow_window,
                   static_cast<int>(sizeof(left_flow_window))),
        0);
    REQUIRE_EQ(srt_setsockflag(right, SRTO_FC, &right_flow_window,
                   static_cast<int>(sizeof(right_flow_window))),
        0);
    constexpr std::int32_t left_receive_packets = 48;
    constexpr std::int32_t right_receive_packets = 64;
    constexpr std::int32_t left_receive_bytes =
        left_receive_packets * (1'500 - 28);
    constexpr std::int32_t right_receive_bytes =
        right_receive_packets * (1'500 - 28);
    REQUIRE_EQ(srt_setsockflag(left, SRTO_RCVBUF, &left_receive_bytes,
                   static_cast<int>(sizeof(left_receive_bytes))),
        0);
    REQUIRE_EQ(srt_setsockflag(right, SRTO_RCVBUF, &right_receive_bytes,
                   static_cast<int>(sizeof(right_receive_bytes))),
        0);
    std::int32_t left_initial_sequence = -1;
    int left_initial_sequence_size =
        static_cast<int>(sizeof(left_initial_sequence));
    REQUIRE_EQ(srt_getsockflag(left, SRTO_ISN,
                   &left_initial_sequence,
                   &left_initial_sequence_size),
        0);
    std::int32_t right_initial_sequence = -1;
    int right_initial_sequence_size =
        static_cast<int>(sizeof(right_initial_sequence));
    REQUIRE_EQ(srt_getsockflag(right, SRTO_ISN,
                   &right_initial_sequence,
                   &right_initial_sequence_size),
        0);
    const bool enabled = true;
    REQUIRE_EQ(srt_setsockflag(left,
                   SRTO_RENDEZVOUS,
                   &enabled,
                   static_cast<int>(sizeof(enabled))),
        0);
    REQUIRE_EQ(srt_setsockflag(right,
                   SRTO_RENDEZVOUS,
                   &enabled,
                   static_cast<int>(sizeof(enabled))),
        0);
    constexpr char passphrase[] =
        "robotweax-rendezvous-integration";
    for (const SRTSOCKET socket : {left, right}) {
        REQUIRE_EQ(srt_setsockflag(socket,
                       SRTO_PASSPHRASE,
                       passphrase,
                       static_cast<int>(
                           sizeof(passphrase) - 1U)),
            0);
        const std::int32_t key_length = 32;
        REQUIRE_EQ(srt_setsockflag(socket,
                       SRTO_PBKEYLEN,
                       &key_length,
                       static_cast<int>(
                           sizeof(key_length))),
            0);
#ifdef ENABLE_AEAD_API_PREVIEW
        const std::int32_t crypto_mode = 2;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_CRYPTOMODE, &crypto_mode,
                       static_cast<int>(sizeof(crypto_mode))),
            0);
#endif
    }
    std::int32_t connection_timeout = 500;
    REQUIRE_EQ(srt_setsockflag(left,
                   SRTO_CONNTIMEO,
                   &connection_timeout,
                   static_cast<int>(
                       sizeof(connection_timeout))),
        0);
    REQUIRE_EQ(srt_setsockflag(right,
                   SRTO_CONNTIMEO,
                   &connection_timeout,
                   static_cast<int>(
                       sizeof(connection_timeout))),
        0);
    std::int32_t receive_timeout = 1'000;
    REQUIRE_EQ(srt_setsockflag(right,
                   SRTO_RCVTIMEO,
                   &receive_timeout,
                   static_cast<int>(
                       sizeof(receive_timeout))),
        0);

    if (srt_bind(left,
            reinterpret_cast<const sockaddr*>(
                &bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_getlasterror(nullptr),
            SRT_ESOCKFAIL);
        REQUIRE_EQ(srt_close(left), 0);
        REQUIRE_EQ(srt_close(right), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    if (srt_bind(right,
            reinterpret_cast<const sockaddr*>(
                &bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_getlasterror(nullptr),
            SRT_ESOCKFAIL);
        REQUIRE_EQ(srt_close(left), 0);
        REQUIRE_EQ(srt_close(right), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    sockaddr_in left_name{};
    sockaddr_in right_name{};
    int left_name_size =
        static_cast<int>(sizeof(left_name));
    int right_name_size =
        static_cast<int>(sizeof(right_name));
    REQUIRE_EQ(srt_getsockname(left,
                   reinterpret_cast<sockaddr*>(
                       &left_name),
                   &left_name_size),
        0);
    REQUIRE_EQ(srt_getsockname(right,
                   reinterpret_cast<sockaddr*>(
                       &right_name),
                   &right_name_size),
        0);

    std::atomic<int> left_result{SRT_ERROR};
    std::atomic<int> right_result{SRT_ERROR};
    std::thread left_thread([&] {
        left_result.store(srt_connect(left,
            reinterpret_cast<const sockaddr*>(
                &right_name),
            static_cast<int>(sizeof(right_name))));
    });
    std::thread right_thread([&] {
        right_result.store(srt_connect(right,
            reinterpret_cast<const sockaddr*>(
                &left_name),
            static_cast<int>(sizeof(left_name))));
    });
    left_thread.join();
    right_thread.join();

    REQUIRE_EQ(left_result.load(), 0);
    REQUIRE_EQ(right_result.load(), 0);
    REQUIRE_EQ(srt_getsockstate(left), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(right), SRTS_CONNECTED);
#ifdef ENABLE_AEAD_API_PREVIEW
    for (const SRTSOCKET socket : {left, right}) {
        std::int32_t crypto_mode = 0;
        int crypto_mode_size = static_cast<int>(sizeof(crypto_mode));
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_CRYPTOMODE, &crypto_mode,
                       &crypto_mode_size),
            0);
        REQUIRE_EQ(crypto_mode, 2);
    }
#endif

    std::int32_t connected_flow_window = 0;
    int connected_flow_window_size =
        static_cast<int>(sizeof(connected_flow_window));
    REQUIRE_EQ(srt_getsockflag(left, SRTO_FC, &connected_flow_window,
                   &connected_flow_window_size),
        0);
    REQUIRE_EQ(connected_flow_window, left_flow_window);
    connected_flow_window_size =
        static_cast<int>(sizeof(connected_flow_window));
    REQUIRE_EQ(srt_getsockflag(right, SRTO_FC, &connected_flow_window,
                   &connected_flow_window_size),
        0);
    REQUIRE_EQ(connected_flow_window, right_flow_window);
    SRT_TRACEBSTATS left_statistics {};
    SRT_TRACEBSTATS right_statistics {};
    REQUIRE_EQ(srt_bstats(left, &left_statistics, 0), 0);
    REQUIRE_EQ(srt_bstats(right, &right_statistics, 0), 0);
    REQUIRE_EQ(left_statistics.pktFlowWindow, right_receive_packets);
    REQUIRE_EQ(right_statistics.pktFlowWindow, left_receive_packets);

    std::int32_t connected_left_initial_sequence = -1;
    left_initial_sequence_size =
        static_cast<int>(sizeof(connected_left_initial_sequence));
    REQUIRE_EQ(srt_getsockflag(left, SRTO_ISN,
                   &connected_left_initial_sequence,
                   &left_initial_sequence_size),
        0);
    REQUIRE_EQ(
        connected_left_initial_sequence, left_initial_sequence);
    std::int32_t connected_right_initial_sequence = -1;
    right_initial_sequence_size =
        static_cast<int>(sizeof(connected_right_initial_sequence));
    REQUIRE_EQ(srt_getsockflag(right, SRTO_ISN,
                   &connected_right_initial_sequence,
                   &right_initial_sequence_size),
        0);
    REQUIRE_EQ(
        connected_right_initial_sequence, right_initial_sequence);

    constexpr char payload[] =
        "rendezvous works";
    REQUIRE_EQ(srt_sendmsg(left, payload,
                   static_cast<int>(sizeof(payload)),
                   -1, 1),
        static_cast<int>(sizeof(payload)));
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recvmsg(right,
                   received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(payload)));
    REQUIRE_EQ(std::memcmp(received.data(),
                   payload, sizeof(payload)),
        0);

    REQUIRE_EQ(srt_close(left), 0);
    REQUIRE_EQ(srt_close(right), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_ipv6_rendezvous_peers_exchange_a_message)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    sockaddr_in6 bind_address{};
    bind_address.sin6_family = AF_INET6;
    bind_address.sin6_port = 0;
    bind_address.sin6_addr = in6addr_loopback;

    const SRTSOCKET left = srt_create_socket();
    const SRTSOCKET right = srt_create_socket();
    REQUIRE(left != SRT_INVALID_SOCK);
    REQUIRE(right != SRT_INVALID_SOCK);

    const bool enabled = true;
    constexpr std::int32_t connection_timeout = 500;
    constexpr std::int32_t receive_timeout = 1'000;
    for (const SRTSOCKET socket : {left, right}) {
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS,
                       &enabled, static_cast<int>(sizeof(enabled))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO,
                       &connection_timeout,
                       static_cast<int>(sizeof(connection_timeout))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO,
                       &receive_timeout,
                       static_cast<int>(sizeof(receive_timeout))),
            0);
    }

    if (srt_bind(left,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(left), 0);
        REQUIRE_EQ(srt_close(right), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_bind(right,
                   reinterpret_cast<const sockaddr*>(&bind_address),
                   static_cast<int>(sizeof(bind_address))),
        0);

    sockaddr_in6 left_name{};
    sockaddr_in6 right_name{};
    int left_name_size = static_cast<int>(sizeof(left_name));
    int right_name_size = static_cast<int>(sizeof(right_name));
    REQUIRE_EQ(srt_getsockname(left,
                   reinterpret_cast<sockaddr*>(&left_name),
                   &left_name_size),
        0);
    REQUIRE_EQ(srt_getsockname(right,
                   reinterpret_cast<sockaddr*>(&right_name),
                   &right_name_size),
        0);
    REQUIRE_EQ(left_name.sin6_family, AF_INET6);
    REQUIRE_EQ(right_name.sin6_family, AF_INET6);

    std::atomic<int> left_result{SRT_ERROR};
    std::atomic<int> right_result{SRT_ERROR};
    std::thread left_thread([&] {
        left_result.store(srt_connect(left,
            reinterpret_cast<const sockaddr*>(&right_name),
            static_cast<int>(sizeof(right_name))));
    });
    std::thread right_thread([&] {
        right_result.store(srt_connect(right,
            reinterpret_cast<const sockaddr*>(&left_name),
            static_cast<int>(sizeof(left_name))));
    });
    left_thread.join();
    right_thread.join();

    REQUIRE_EQ(left_result.load(), 0);
    REQUIRE_EQ(right_result.load(), 0);
    REQUIRE_EQ(srt_getsockstate(left), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(right), SRTS_CONNECTED);

    constexpr char payload[] = "ipv6 rendezvous works";
    REQUIRE_EQ(srt_send(left, payload,
                   static_cast<int>(sizeof(payload))),
        static_cast<int>(sizeof(payload)));
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recv(right, received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(payload)));
    REQUIRE_EQ(std::memcmp(received.data(), payload,
                   sizeof(payload)),
        0);

    REQUIRE_EQ(srt_close(left), 0);
    REQUIRE_EQ(srt_close(right), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_blocking_caller_and_listener_complete_an_ipv4_handshake)
{
    constexpr std::int32_t connection_timeout_milliseconds = 2'000;
    constexpr std::int32_t receive_timeout_milliseconds = 2'000;
    constexpr std::int32_t udp_receive_buffer_bytes = 1'048'576;
    constexpr std::int32_t listener_flow_window = 222;
    constexpr std::int32_t caller_flow_window = 111;
    constexpr std::int32_t listener_peer_idle_milliseconds = 6'000;

    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    constexpr char caller_stream_id[] =
        "#!::r=live/robotweax,m=request";
    ListenCallbackObservation callback_observation;

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    constexpr std::int32_t listener_receive_latency = 300;
    constexpr std::int32_t listener_peer_latency = 400;
    const bool listener_too_late_drop = false;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVLATENCY,
                   &listener_receive_latency, sizeof(listener_receive_latency)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PEERLATENCY,
                   &listener_peer_latency, sizeof(listener_peer_latency)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_TLPKTDROP,
                   &listener_too_late_drop, sizeof(listener_too_late_drop)),
        0);
    constexpr char listener_stream_id[] = "must-not-be-inherited";
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_STREAMID, listener_stream_id,
                   static_cast<int>(sizeof(listener_stream_id) - 1U)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO,
                   &connection_timeout_milliseconds,
                   static_cast<int>(
                       sizeof(connection_timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVTIMEO,
                   &receive_timeout_milliseconds,
                   static_cast<int>(
                       sizeof(receive_timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_UDP_RCVBUF,
                   &udp_receive_buffer_bytes,
                   static_cast<int>(sizeof(udp_receive_buffer_bytes))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_FC, &listener_flow_window,
                   static_cast<int>(sizeof(listener_flow_window))),
        0);
    constexpr std::int32_t listener_receive_packets = 48;
    constexpr std::int32_t caller_receive_packets = 64;
    constexpr std::int32_t listener_receive_bytes =
        listener_receive_packets * (1'500 - 28);
    constexpr std::int32_t caller_receive_bytes =
        caller_receive_packets * (1'500 - 28);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVBUF, &listener_receive_bytes,
                   static_cast<int>(sizeof(listener_receive_bytes))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PEERIDLETIMEO,
                   &listener_peer_idle_milliseconds,
                   static_cast<int>(sizeof(listener_peer_idle_milliseconds))),
        0);
    REQUIRE_EQ(srt_listen_callback(listener,
                   observe_listener_connection,
                   &callback_observation),
        0);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    REQUIRE_EQ(srt_listen(listener, 4), 0);
    REQUIRE_EQ(srt_getsockstate(listener), SRTS_LISTENING);
    REQUIRE_EQ(srt_listen_callback(listener, nullptr, nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);
    constexpr std::int32_t changed_peer_idle_milliseconds = 7'000;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PEERIDLETIMEO,
                   &changed_peer_idle_milliseconds,
                   static_cast<int>(sizeof(changed_peer_idle_milliseconds))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNSOCK);

    sockaddr_in listener_name{};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listener_name),
                   &listener_name_size),
        0);

    std::atomic<SRTSOCKET> accepted{SRT_INVALID_SOCK};
    std::atomic<int> accept_error{SRT_SUCCESS};
    sockaddr_in accepted_peer{};
    std::thread accept_thread([&] {
        int accepted_peer_size = static_cast<int>(sizeof(accepted_peer));
        accepted.store(srt_accept(listener,
            reinterpret_cast<sockaddr*>(&accepted_peer), &accepted_peer_size));
        accept_error.store(srt_getlasterror(nullptr));
    });

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    constexpr std::int32_t caller_receive_latency = 100;
    constexpr std::int32_t caller_peer_latency = 80;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVLATENCY, &caller_receive_latency,
                   sizeof(caller_receive_latency)),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PEERLATENCY, &caller_peer_latency,
                   sizeof(caller_peer_latency)),
        0);
    const auto latency = [](SRTSOCKET socket, SRT_SOCKOPT option) {
        std::int32_t actual = -1;
        int size = sizeof(actual);
        REQUIRE_EQ(srt_getsockflag(socket, option, &actual, &size), 0);
        REQUIRE_EQ(size, static_cast<int>(sizeof(actual)));
        return actual;
    };
    const auto too_late_drop = [](SRTSOCKET socket) {
        bool actual = false;
        int size = sizeof(actual);
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_TLPKTDROP, &actual, &size), 0);
        REQUIRE_EQ(size, static_cast<int>(sizeof(actual)));
        return actual;
    };
    REQUIRE_EQ(latency(caller, SRTO_LATENCY), caller_receive_latency);
    REQUIRE_EQ(latency(caller, SRTO_RCVLATENCY), caller_receive_latency);
    REQUIRE_EQ(latency(caller, SRTO_PEERLATENCY), caller_peer_latency);
    REQUIRE(too_late_drop(caller));
    REQUIRE_EQ(latency(listener, SRTO_LATENCY), listener_receive_latency);
    REQUIRE_EQ(latency(listener, SRTO_PEERLATENCY), listener_peer_latency);
    REQUIRE(!too_late_drop(listener));
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_STREAMID, caller_stream_id,
                   static_cast<int>(sizeof(caller_stream_id) - 1U)),
        0);
    std::int32_t caller_initial_sequence = -1;
    int caller_initial_sequence_size =
        static_cast<int>(sizeof(caller_initial_sequence));
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_ISN,
                   &caller_initial_sequence,
                   &caller_initial_sequence_size),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &connection_timeout_milliseconds,
                   static_cast<int>(
                       sizeof(connection_timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVTIMEO,
                   &receive_timeout_milliseconds,
                   static_cast<int>(
                       sizeof(receive_timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_FC, &caller_flow_window,
                   static_cast<int>(sizeof(caller_flow_window))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVBUF, &caller_receive_bytes,
                   static_cast<int>(sizeof(caller_receive_bytes))),
        0);
    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&listener_name),
        static_cast<int>(sizeof(listener_name)));
    if (connect_result == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();

    REQUIRE_EQ(connect_result, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);
    REQUIRE_EQ(accept_error.load(), SRT_SUCCESS);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(accepted.load()), SRTS_CONNECTED);
    REQUIRE_EQ(latency(caller, SRTO_LATENCY), listener_peer_latency);
    REQUIRE_EQ(latency(caller, SRTO_RCVLATENCY), listener_peer_latency);
    REQUIRE_EQ(latency(caller, SRTO_PEERLATENCY), listener_receive_latency);
    REQUIRE(too_late_drop(caller));
    REQUIRE_EQ(
        latency(accepted.load(), SRTO_LATENCY), listener_receive_latency);
    REQUIRE_EQ(
        latency(accepted.load(), SRTO_RCVLATENCY), listener_receive_latency);
    REQUIRE_EQ(
        latency(accepted.load(), SRTO_PEERLATENCY), listener_peer_latency);
    REQUIRE(!too_late_drop(accepted.load()));
    std::int32_t connected_flow_window = 0;
    int connected_flow_window_size =
        static_cast<int>(sizeof(connected_flow_window));
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_FC, &connected_flow_window,
                   &connected_flow_window_size),
        0);
    REQUIRE_EQ(connected_flow_window, caller_flow_window);
    connected_flow_window_size =
        static_cast<int>(sizeof(connected_flow_window));
    REQUIRE_EQ(srt_getsockflag(accepted.load(), SRTO_FC, &connected_flow_window,
                   &connected_flow_window_size),
        0);
    REQUIRE_EQ(connected_flow_window, listener_flow_window);
    std::int32_t accepted_peer_idle_milliseconds = 0;
    int accepted_peer_idle_size =
        static_cast<int>(sizeof(accepted_peer_idle_milliseconds));
    REQUIRE_EQ(srt_getsockflag(accepted.load(), SRTO_PEERIDLETIMEO,
                   &accepted_peer_idle_milliseconds, &accepted_peer_idle_size),
        0);
    REQUIRE_EQ(
        accepted_peer_idle_milliseconds, listener_peer_idle_milliseconds);
    SRT_TRACEBSTATS caller_statistics {};
    SRT_TRACEBSTATS listener_statistics {};
    REQUIRE_EQ(srt_bstats(caller, &caller_statistics, 0), 0);
    REQUIRE_EQ(srt_bstats(accepted.load(), &listener_statistics, 0), 0);
    REQUIRE_EQ(caller_statistics.pktFlowWindow, listener_receive_packets);
    REQUIRE_EQ(listener_statistics.pktFlowWindow, caller_receive_packets);
    REQUIRE_EQ(callback_observation.calls, 1);
    REQUIRE_EQ(callback_observation.socket, accepted.load());
    REQUIRE_EQ(callback_observation.handshake_version, 5);
    REQUIRE_EQ(callback_observation.peer_family, AF_INET);
    REQUIRE_EQ(callback_observation.argument_stream_id,
        std::string{caller_stream_id});
    REQUIRE_EQ(callback_observation.socket_stream_id,
        std::string{caller_stream_id});
    REQUIRE(callback_observation.peer_metadata_observed);
    REQUIRE_EQ(callback_observation.peer_version, 0);
    REQUIRE_EQ(callback_observation.incoming_group_type,
        SRT_GTYPE_UNDEFINED);
    REQUIRE(callback_observation.option_update_succeeded);

    for (const SRTSOCKET connected : {caller, accepted.load()}) {
        std::int32_t peer_version = 0;
        int peer_version_size = static_cast<int>(sizeof(peer_version));
        REQUIRE_EQ(srt_getsockflag(connected, SRTO_PEERVERSION,
                       &peer_version, &peer_version_size),
            0);
        REQUIRE_EQ(peer_version,
            static_cast<std::int32_t>(SRT_VERSION_VALUE));
        std::int32_t group_type = SRT_GTYPE_E_END;
        int group_type_size = static_cast<int>(sizeof(group_type));
        REQUIRE_EQ(srt_getsockflag(connected, SRTO_GROUPTYPE,
                       &group_type, &group_type_size),
            0);
        REQUIRE_EQ(group_type,
            static_cast<std::int32_t>(SRT_GTYPE_UNDEFINED));
    }

    std::int32_t callback_connection_timeout = 0;
    int callback_connection_timeout_size =
        static_cast<int>(sizeof(callback_connection_timeout));
    REQUIRE_EQ(srt_getsockflag(accepted.load(), SRTO_CONNTIMEO,
                   &callback_connection_timeout,
                   &callback_connection_timeout_size),
        0);
    REQUIRE_EQ(callback_connection_timeout, 2'347);

    std::array<char,
        robotweax::srt::maximum_stream_id_size + 1U>
        accepted_stream_id{};
    int accepted_stream_id_size =
        static_cast<int>(accepted_stream_id.size());
    REQUIRE_EQ(srt_getsockflag(accepted.load(), SRTO_STREAMID,
                   accepted_stream_id.data(),
                   &accepted_stream_id_size),
        0);
    REQUIRE_EQ(accepted_stream_id_size,
        static_cast<int>(sizeof(caller_stream_id) - 1U));
    REQUIRE(std::strcmp(accepted_stream_id.data(),
                caller_stream_id)
        == 0);

    std::int32_t accepted_initial_sequence = -1;
    int accepted_initial_sequence_size =
        static_cast<int>(sizeof(accepted_initial_sequence));
    REQUIRE_EQ(srt_getsockflag(accepted.load(), SRTO_ISN,
                   &accepted_initial_sequence,
                   &accepted_initial_sequence_size),
        0);
    REQUIRE_EQ(accepted_initial_sequence, caller_initial_sequence);

    std::int32_t inherited_udp_receive_buffer = 0;
    int inherited_udp_receive_buffer_size =
        static_cast<int>(sizeof(inherited_udp_receive_buffer));
    REQUIRE_EQ(srt_getsockflag(
                   accepted.load(), SRTO_UDP_RCVBUF,
                   &inherited_udp_receive_buffer,
                   &inherited_udp_receive_buffer_size),
        0);
    REQUIRE_EQ(inherited_udp_receive_buffer, udp_receive_buffer_bytes);

    sockaddr_in caller_local{};
    int caller_local_size = static_cast<int>(sizeof(caller_local));
    REQUIRE_EQ(srt_getsockname(caller,
                   reinterpret_cast<sockaddr*>(&caller_local),
                   &caller_local_size),
        0);
    REQUIRE_EQ(accepted_peer.sin_family, AF_INET);
    REQUIRE_EQ(accepted_peer.sin_port, caller_local.sin_port);

    sockaddr_in caller_peer{};
    int caller_peer_size = static_cast<int>(sizeof(caller_peer));
    REQUIRE_EQ(srt_getpeername(caller,
                   reinterpret_cast<sockaddr*>(&caller_peer),
                   &caller_peer_size),
        0);
    REQUIRE_EQ(caller_peer.sin_port, listener_name.sin_port);

    sockaddr_in accepted_local{};
    int accepted_local_size = static_cast<int>(sizeof(accepted_local));
    REQUIRE_EQ(srt_getsockname(accepted.load(),
                   reinterpret_cast<sockaddr*>(&accepted_local),
                   &accepted_local_size),
        0);
    REQUIRE_EQ(accepted_local.sin_port, listener_name.sin_port);

    constexpr char caller_payload[] = "robotweax caller payload";
    SRT_MSGCTRL caller_send_control = srt_msgctrl_default;
    REQUIRE_EQ(srt_sendmsg2(caller, caller_payload,
                   static_cast<int>(sizeof(caller_payload)),
                   &caller_send_control),
        static_cast<int>(sizeof(caller_payload)));
    REQUIRE(caller_send_control.msgno > 0);

    std::array<char, 1'500> received_payload{};
    SRT_MSGCTRL accepted_receive_control = srt_msgctrl_default;
    REQUIRE_EQ(srt_recvmsg2(accepted.load(), received_payload.data(),
                   static_cast<int>(received_payload.size()),
                   &accepted_receive_control),
        static_cast<int>(sizeof(caller_payload)));
    REQUIRE(std::memcmp(received_payload.data(), caller_payload,
                sizeof(caller_payload))
        == 0);
    REQUIRE(accepted_receive_control.msgno > 0);
    REQUIRE(accepted_receive_control.pktseq >= 0);
    REQUIRE(accepted_receive_control.srctime > 0);

    constexpr char listener_payload[] = "robotweax listener payload";
    REQUIRE_EQ(srt_send(accepted.load(), listener_payload,
                   static_cast<int>(sizeof(listener_payload))),
        static_cast<int>(sizeof(listener_payload)));
    received_payload.fill(0);
    REQUIRE_EQ(srt_recv(caller, received_payload.data(),
                   static_cast<int>(received_payload.size())),
        static_cast<int>(sizeof(listener_payload)));
    REQUIRE(std::memcmp(received_payload.data(), listener_payload,
                sizeof(listener_payload))
        == 0);

    const bool receive_asynchronously = false;
    REQUIRE_EQ(srt_setsockflag(accepted.load(), SRTO_RCVSYN,
                   &receive_asynchronously,
                   static_cast<int>(sizeof(receive_asynchronously))),
        0);
    REQUIRE_EQ(srt_recv(accepted.load(), received_payload.data(),
                   static_cast<int>(received_payload.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);

    std::array<char, SRT_LIVE_DEF_PLSIZE + 1> oversized{};
    REQUIRE_EQ(srt_send(caller, oversized.data(),
                   static_cast<int>(oversized.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_live_listener_replies_with_requested_tsbpd_directions)
{
    using namespace robotweax::srt;
    ScopedSrtRuntime startup;
    REQUIRE_EQ(startup.startup_result, 0);
    constexpr auto send =
        static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_send);
    constexpr auto receive =
        static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive);

    constexpr std::array cases {
        std::array {0U, 0U, 0U},
        std::array {send, 0U, receive},
        std::array {receive, send, send},
        std::array {send | receive, send, send | receive},
    };

    for (const bool listener_tsbpd : {false, true}) {
        const auto listener = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        constexpr int receive_timeout = 2'000;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVTIMEO, &receive_timeout,
                       sizeof(receive_timeout)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_TSBPDMODE, &listener_tsbpd,
                       sizeof(listener_tsbpd)),
            0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int size = sizeof(address);
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<sockaddr*>(&address), size), 0);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        REQUIRE_EQ(srt_listen(listener, 2), 0);
        const auto endpoint = IpEndpoint::loopback(ntohs(address.sin_port));

        for (const auto& [caller_flags, response_disabled, response_enabled] :
            cases) {
            UdpSocket peer;
            REQUIRE(peer.valid());
            REQUIRE_EQ(peer.bind(IpEndpoint::loopback()), Error::none);
            SocketOptions options;
            const bool caller_tsbpd = caller_flags != 0U;
            REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, caller_tsbpd),
                Error::none);
            REQUIRE_EQ(
                options.set(SocketOption::receiver_latency_milliseconds, 200),
                Error::none);
            HandshakeMachine caller {{.role = ConnectionRole::caller,
                .local_socket_id = 100U,
                .initial_sequence = SequenceNumber {123U},
                .extension_parameters = options.handshake_parameters()}};
            std::array<std::byte, 1'500> datagram {};
            const auto exchange = [&](const HandshakeAction& action,
                                      std::uint32_t destination) {
                const auto encoded = encode_handshake_datagram(
                    action, PacketTimestamp {1U}, destination, datagram);
                REQUIRE(encoded);
                REQUIRE(peer.send_to(
                    std::span {datagram}.first(encoded.bytes_written),
                    endpoint));
                const auto ready = peer.wait_readable(receive_timeout);
                REQUIRE(ready);
                REQUIRE(ready.ready);
                const auto received = peer.receive_from(datagram);
                REQUIRE(received);
                const auto decoded = decode_handshake_datagram(
                    std::span {datagram}.first(received.bytes_transferred));
                REQUIRE(decoded);
                return decoded.message;
            };
            const auto induction = exchange(caller.start().values[0], 0U);
            auto request = caller.receive(induction).values[0];
            REQUIRE_EQ(request.extension_type,
                HandshakeExtensionType::handshake_request);
            REQUIRE_EQ(request.extension_parameters.flags & (send | receive),
                caller_tsbpd ? (send | receive) : 0U);
            // Exercise peers that request only one direction as well.
            request.extension_parameters.flags &= ~(send | receive);
            request.extension_parameters.flags |= caller_flags;
            const auto response = exchange(request, induction.packet.socket_id);
            REQUIRE(response.has_handshake_extension);
            REQUIRE_EQ(response.extension_type,
                HandshakeExtensionType::handshake_response);
            const auto expected =
                listener_tsbpd ? response_enabled : response_disabled;
            REQUIRE_EQ(response.extension_parameters.flags & (send | receive),
                expected);
            if ((expected & send) != 0U) {
                REQUIRE_EQ(response.extension_parameters
                               .sender_tsbpd_delay_milliseconds,
                    200U);
            }
            const auto accepted = srt_accept(listener, nullptr, nullptr);
            REQUIRE(accepted != SRT_INVALID_SOCK);
            SRT_TRACEBSTATS stats {};
            REQUIRE_EQ(srt_bstats(accepted, &stats, 0), 0);
            REQUIRE_EQ(
                stats.msSndTsbPdDelay, (expected & send) != 0U ? 200 : 0);
            REQUIRE_EQ(
                stats.msRcvTsbPdDelay, (expected & receive) != 0U ? 120 : 0);
            REQUIRE_EQ(srt_close(accepted), 0);
        }
        REQUIRE_EQ(srt_close(listener), 0);
    }
}

TEST(srt_compat_caller_receives_from_the_conclusion_peer_initial_sequence)
{
    ScopedSrtRuntime startup;
    REQUIRE_EQ(startup.startup_result, 0);
    constexpr std::int32_t timeout_milliseconds = 2'000;
    constexpr bool tsbpd = false;
    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_TSBPDMODE, &tsbpd,
                   static_cast<int>(sizeof(tsbpd))),
        0);
    if (srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_close(listener), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    sockaddr_in listener_name {};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&listener_name),
            &listener_name_size),
        0);

    const auto listener_record =
        robotweax::srt::compat::SocketRegistry::instance().find(listener);
    REQUIRE(listener_record != nullptr);
    DistinctPeerInitialSequence altered;
    {
        std::lock_guard lock(listener_record->mutex);
        altered.channel = listener_record->channel;
    }
    REQUIRE(altered.channel != nullptr);
    altered.channel->set_send_hook_for_testing(
        send_distinct_peer_initial_sequence, &altered);

    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_TSBPDMODE, &tsbpd,
                   static_cast<int>(sizeof(tsbpd))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO, &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVTIMEO, &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    const int connect_result =
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&listener_name),
            static_cast<int>(sizeof(listener_name)));
    if (connect_result == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();
    altered.channel->set_send_hook_for_testing(nullptr, nullptr);

    REQUIRE_EQ(connect_result, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);
    const auto peer_initial_sequence = altered.sequence.load();
    REQUIRE(peer_initial_sequence != 0U);
    const auto caller_record =
        robotweax::srt::compat::SocketRegistry::instance().find(caller);
    REQUIRE(caller_record != nullptr);
    std::shared_ptr<robotweax::srt::compat::ConnectionRuntime> caller_runtime;
    {
        std::lock_guard lock(caller_record->mutex);
        REQUIRE_EQ(caller_record->peer_connection_initial_sequence,
            peer_initial_sequence);
        caller_runtime = caller_record->runtime;
    }
    REQUIRE(caller_runtime != nullptr);

    constexpr std::array<std::byte, 4> payload {
        std::byte {'d'}, std::byte {'a'}, std::byte {'t'}, std::byte {'a'}};
    robotweax::srt::PacketView packet;
    packet.kind = robotweax::srt::PacketKind::data;
    packet.data.sequence =
        robotweax::srt::SequenceNumber {peer_initial_sequence};
    packet.data.message_number = 1;
    packet.data.boundary = robotweax::srt::MessageBoundary::solo;
    packet.data.in_order = true;
    packet.payload = payload;
    caller_runtime->process_packet(packet,
        robotweax::srt::IpEndpoint::loopback(ntohs(listener_name.sin_port)));
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(
        srt_recv(caller, received.data(), static_cast<int>(received.size())),
        static_cast<int>(payload.size()));
    REQUIRE(std::memcmp(received.data(), payload.data(), payload.size()) == 0);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
}

TEST(srt_compat_listener_discards_oversized_udp_before_valid_handshake)
{
    constexpr std::int32_t timeout_milliseconds = 2'000;
    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO, &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    if (srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);

    sockaddr_in listener_name {};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&listener_name),
            &listener_name_size),
        0);

    robotweax::srt::UdpSocket injector;
    REQUIRE(injector.valid());
    REQUIRE_EQ(injector.bind(robotweax::srt::IpEndpoint::loopback()),
        robotweax::srt::Error::none);
    std::array<std::byte, 1'501> oversized {};
    REQUIRE(injector.send_to(oversized,
        robotweax::srt::IpEndpoint::loopback(ntohs(listener_name.sin_port))));

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO, &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);

    std::atomic<SRTSOCKET> accepted {SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });
    const int connected =
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&listener_name),
            static_cast<int>(sizeof(listener_name)));
    if (connected == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();

    REQUIRE_EQ(connected, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_CONNECTED);
    REQUIRE_EQ(srt_getsockstate(accepted.load()), SRTS_CONNECTED);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(
    srt_compat_blocking_caller_rejects_hsv4_message_and_stream_without_downgrade)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    constexpr std::int32_t timeout_milliseconds = 2'000;

    for (const SRT_TRANSTYPE transmission_type : {SRTT_LIVE, SRTT_FILE}) {
        robotweax::srt::UdpSocket peer;
        if (!peer.valid()
            || peer.bind(robotweax::srt::IpEndpoint::loopback())
                != robotweax::srt::Error::none) {
            return;
        }
        const auto endpoint = peer.local_endpoint();
        REQUIRE(endpoint);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_port = htons(endpoint.endpoint.port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

        const SRTSOCKET caller = srt_create_socket();
        REQUIRE(caller != SRT_INVALID_SOCK);
        REQUIRE_EQ(
            srt_setsockflag(caller, SRTO_CONNTIMEO, &timeout_milliseconds,
                static_cast<int>(sizeof(timeout_milliseconds))),
            0);
        REQUIRE_EQ(srt_setsockflag(caller, SRTO_TRANSTYPE, &transmission_type,
                       static_cast<int>(sizeof(transmission_type))),
            0);

        UnsupportedHsv4PeerObservation observation;
        std::thread peer_thread([&] {
            answer_with_unsupported_hsv4_induction(peer, observation);
        });
        const int result =
            srt_connect(caller, reinterpret_cast<const sockaddr*>(&address),
                static_cast<int>(sizeof(address)));
        const int error = srt_getlasterror(nullptr);
        peer_thread.join();

        REQUIRE(observation.induction_received);
        REQUIRE(observation.response_sent);
        REQUIRE_EQ(result, SRT_ERROR);
        REQUIRE_EQ(error, SRT_ECONNREJ);
        REQUIRE_EQ(srt_getrejectreason(caller), SRT_REJ_VERSION);
        REQUIRE_EQ(srt_getsockstate(caller), SRTS_BROKEN);
        REQUIRE_EQ(srt_close(caller), 0);
    }
}

TEST(srt_compat_async_caller_reports_hsv4_rejection_to_epoll_and_callback)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    robotweax::srt::UdpSocket peer;
    if (!peer.valid()
        || peer.bind(robotweax::srt::IpEndpoint::loopback())
            != robotweax::srt::Error::none) {
        return;
    }
    const auto endpoint = peer.local_endpoint();
    REQUIRE(endpoint);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_port = htons(endpoint.endpoint.port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    constexpr bool asynchronous = false;
    constexpr std::int32_t timeout_milliseconds = 2'000;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO, &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    ConnectCallbackObservation callback;
    REQUIRE_EQ(
        srt_connect_callback(caller, observe_connect_result, &callback), 0);
    const int poll = srt_epoll_create();
    REQUIRE(poll >= 0);
    const int events = SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(poll, caller, &events), 0);

    UnsupportedHsv4PeerObservation observation;
    std::thread peer_thread([&] {
        answer_with_unsupported_hsv4_induction(peer, observation);
    });
    REQUIRE_EQ(srt_connect(caller, reinterpret_cast<const sockaddr*>(&address),
                   static_cast<int>(sizeof(address))),
        0);
    std::array<SRT_EPOLL_EVENT, 1> ready {};
    REQUIRE_EQ(srt_epoll_uwait(
                   poll, ready.data(), static_cast<int>(ready.size()), 5'000),
        1);
    peer_thread.join();

    REQUIRE(observation.induction_received);
    REQUIRE(observation.response_sent);
    REQUIRE_EQ(ready[0].fd, caller);
    REQUIRE_EQ(ready[0].events, SRT_EPOLL_OUT | SRT_EPOLL_ERR);
    REQUIRE(wait_for_connect_callback(callback, std::chrono::seconds {5}));
    REQUIRE_EQ(callback.calls.load(), 1);
    REQUIRE_EQ(callback.socket.load(), caller);
    REQUIRE_EQ(callback.error_code.load(), SRT_ECONNREJ);
    REQUIRE_EQ(callback.socket_state.load(), SRTS_BROKEN);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_BROKEN);
    REQUIRE_EQ(srt_getrejectreason(caller), SRT_REJ_VERSION);

    REQUIRE_EQ(srt_epoll_release(poll), 0);
    REQUIRE_EQ(srt_close(caller), 0);
}

TEST(
    srt_compat_listener_routes_ambiguous_udt_discovery_as_hsv5_without_allocation)
{
    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    constexpr std::int32_t receive_packets = 64;
    constexpr std::int32_t receive_bytes = receive_packets * (1'500 - 28);
    ListenCallbackObservation callback_observation;
    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVBUF, &receive_bytes,
                   static_cast<int>(sizeof(receive_bytes))),
        0);
    REQUIRE_EQ(srt_listen_callback(listener, observe_listener_connection,
                   &callback_observation),
        0);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    const std::size_t registered_sockets =
        robotweax::srt::compat::SocketRegistry::instance().size();

    sockaddr_in listener_name{};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listener_name),
                   &listener_name_size),
        0);
    robotweax::srt::IpEndpoint listener_endpoint;
    REQUIRE_EQ(robotweax::srt::compat::decode_ip_endpoint(
                   reinterpret_cast<const sockaddr*>(&listener_name),
                   listener_name_size, listener_endpoint, false),
        0);

    robotweax::srt::UdpSocket peer;
    if (!peer.valid()
        || peer.bind(robotweax::srt::IpEndpoint::loopback())
            != robotweax::srt::Error::none) {
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    robotweax::srt::HandshakeAction induction;
    induction.kind = robotweax::srt::HandshakeActionKind::send;
    induction.packet.version = robotweax::srt::handshake_version_4;
    // UDT_DGRAM is the ambiguous discovery value shared by HSv4 and HSv5.
    induction.packet.extension_field = 2U;
    induction.packet.initial_sequence =
        robotweax::srt::SequenceNumber{123U};
    induction.packet.maximum_transmission_unit = 1'500U;
    // This is the exact discovery shape used by a deployed Haivision HSv5
    // caller. It is indistinguishable from a genuine legacy HSv4 induction.
    induction.packet.flow_window = 8'192U;
    induction.packet.request =
        robotweax::srt::HandshakeRequest::induction;
    induction.packet.socket_id = 0x1234U;
    std::array<std::byte, 1'500> datagram{};
    const auto encoded = robotweax::srt::encode_handshake_datagram(
        induction, robotweax::srt::PacketTimestamp{0U}, 0U, datagram);
    REQUIRE(encoded);
    REQUIRE(peer.send_to(
        std::span{datagram}.first(encoded.bytes_written),
        listener_endpoint));
    const auto ready = peer.wait_readable(2'000);
    REQUIRE(ready);
    REQUIRE(ready.ready);
    const auto received = peer.receive_from(datagram);
    REQUIRE(received);
    const auto response = robotweax::srt::decode_handshake_datagram(
        std::span{datagram}.first(received.bytes_transferred));
    REQUIRE(response);
    REQUIRE_EQ(response.message.packet.version,
        robotweax::srt::handshake_version_5);
    REQUIRE_EQ(response.message.packet.extension_field,
        robotweax::srt::handshake_srt_magic);
    REQUIRE_EQ(response.message.packet.socket_id,
        static_cast<std::uint32_t>(listener));
    REQUIRE(response.message.packet.syn_cookie != 0U);
    REQUIRE_EQ(response.message.packet.flow_window,
        static_cast<std::uint32_t>(receive_packets));

    // Once the peer commits to genuine HSv4, reject it canonically without
    // admission, callback publication, or an accepted socket allocation.
    robotweax::srt::HandshakeAction conclusion = induction;
    conclusion.packet.request = robotweax::srt::HandshakeRequest::conclusion;
    conclusion.packet.syn_cookie = response.message.packet.syn_cookie;
    const auto encoded_conclusion = robotweax::srt::encode_handshake_datagram(
        conclusion, robotweax::srt::PacketTimestamp {1U},
        response.message.packet.socket_id, datagram);
    REQUIRE(encoded_conclusion);
    REQUIRE(peer.send_to(
        std::span {datagram}.first(encoded_conclusion.bytes_written),
        listener_endpoint));
    const auto rejection_ready = peer.wait_readable(2'000);
    REQUIRE(rejection_ready);
    REQUIRE(rejection_ready.ready);
    const auto rejection_datagram = peer.receive_from(datagram);
    REQUIRE(rejection_datagram);
    const auto rejection = robotweax::srt::decode_handshake_datagram(
        std::span {datagram}.first(rejection_datagram.bytes_transferred));
    REQUIRE(rejection);
    REQUIRE_EQ(
        rejection.message.packet.version, robotweax::srt::handshake_version_5);
    REQUIRE_EQ(static_cast<std::int32_t>(rejection.message.packet.request),
        SRT_REJC_PREDEFINED + SRT_REJ_VERSION);
    REQUIRE_EQ(rejection.message.packet.syn_cookie,
        response.message.packet.syn_cookie);
    REQUIRE_EQ(callback_observation.calls, 0);

    constexpr bool asynchronous = false;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    const int poll = srt_epoll_create();
    REQUIRE(poll >= 0);
    const int events = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(poll, listener, &events), 0);
    std::array<SRT_EPOLL_EVENT, 1> ready_events {};
    REQUIRE_EQ(srt_epoll_uwait(poll, ready_events.data(),
                   static_cast<int>(ready_events.size()), 50),
        0);

    // UDT_STREAM is an unambiguous legacy discovery shape. It is dropped
    // without amplification and without allocating listener-side state.
    robotweax::srt::HandshakeAction stream_induction = induction;
    stream_induction.packet.extension_field = 1U; // UDT_STREAM
    ++stream_induction.packet.socket_id;
    const auto encoded_stream = robotweax::srt::encode_handshake_datagram(
        stream_induction, robotweax::srt::PacketTimestamp {2U}, 0U, datagram);
    REQUIRE(encoded_stream);
    REQUIRE(
        peer.send_to(std::span {datagram}.first(encoded_stream.bytes_written),
            listener_endpoint));
    const auto stream_ready = peer.wait_readable(100);
    REQUIRE(stream_ready);
    REQUIRE(!stream_ready.ready);
    REQUIRE_EQ(callback_observation.calls, 0);

    const auto listener_record =
        robotweax::srt::compat::SocketRegistry::instance().find(listener);
    REQUIRE(listener_record != nullptr);
    {
        std::lock_guard lock(listener_record->mutex);
        REQUIRE(std::any_of(
            listener_record->listener_cookie_secret.begin(),
            listener_record->listener_cookie_secret.end(),
            [](std::byte value) {
                return value != std::byte{0};
            }));
    }

    REQUIRE_EQ(robotweax::srt::compat::SocketRegistry::instance().size(),
        registered_sockets);
    REQUIRE_EQ(srt_epoll_release(poll), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    {
        std::lock_guard lock(listener_record->mutex);
        REQUIRE(std::none_of(
            listener_record->listener_cookie_secret.begin(),
            listener_record->listener_cookie_secret.end(),
            [](std::byte value) {
                return value != std::byte{0};
            }));
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_listener_survives_an_induction_flood)
{
    // Integration smoke test: submit a complete INDUCTION burst and then
    // accept a genuine caller. Kernel delivery and actor queue pressure are
    // scheduling-dependent; the actor test forces overflow deterministically.
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    if (srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE(false);
    }
    REQUIRE_EQ(srt_listen(listener, 5), 0);
    sockaddr_in listener_name {};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&listener_name),
            &listener_name_size),
        0);
    // Check every native send; successful submission does not guarantee
    // delivery through the receiver's UDP buffer.
    const UDPSOCKET flooder = create_udp_socket();
#if defined(_WIN32)
    const bool flooder_valid = flooder != INVALID_SOCKET;
#else
    const bool flooder_valid = flooder >= 0;
#endif
    if (!flooder_valid) {
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE(false);
    }
    robotweax::srt::HandshakeAction induction;
    induction.kind = robotweax::srt::HandshakeActionKind::send;
    induction.packet.version = robotweax::srt::handshake_version_4;
    induction.packet.extension_field = 2U;
    induction.packet.maximum_transmission_unit = 1'500U;
    induction.packet.flow_window = 8'192U;
    induction.packet.request = robotweax::srt::HandshakeRequest::induction;
    std::array<std::byte, 1'500> datagram {};
    bool burst_submitted = true;
    for (std::uint32_t index = 0; index < 5'000U; ++index) {
        induction.packet.initial_sequence =
            robotweax::srt::SequenceNumber {1'000U + index};
        induction.packet.socket_id = 0x10'0000U + index;
        const auto encoded = robotweax::srt::encode_handshake_datagram(
            induction, robotweax::srt::PacketTimestamp {index}, 0U, datagram);
        REQUIRE(encoded);
        const auto sent =
            ::sendto(flooder, reinterpret_cast<const char*>(datagram.data()),
                static_cast<int>(encoded.bytes_written), 0,
                reinterpret_cast<const sockaddr*>(&listener_name),
                static_cast<NativeSocketLength>(listener_name_size));
        if (sent != static_cast<int>(encoded.bytes_written)) {
            burst_submitted = false;
            break;
        }
    }
    close_udp_socket(flooder);
    if (!burst_submitted) {
        REQUIRE_EQ(srt_close(listener), 0);
    }
    REQUIRE(burst_submitted);

    constexpr std::int32_t connection_timeout_milliseconds = 3'000;
    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &connection_timeout_milliseconds,
                   static_cast<int>(sizeof(connection_timeout_milliseconds))),
        0);
    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&listener_name), listener_name_size);
    REQUIRE_EQ(connect_result, 0);
    const SRTSOCKET accepted = srt_accept(listener, nullptr, nullptr);
    REQUIRE(accepted != SRT_INVALID_SOCK);

    REQUIRE_EQ(srt_close(accepted), 0);
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(listener), 0);
}

TEST(srt_compat_listener_callback_rejects_before_accept)
{
    constexpr std::int32_t timeout_milliseconds = 2'000;
    constexpr char stream_id[] = "#!::r=private,m=request";

    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    RejectCallbackObservation callback_observation;
    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_listen_callback(listener,
                   reject_listener_connection,
                   &callback_observation),
        0);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);

    sockaddr_in listener_name{};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listener_name),
                   &listener_name_size),
        0);

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_STREAMID,
                   stream_id,
                   static_cast<int>(sizeof(stream_id) - 1U)),
        0);
    REQUIRE_EQ(srt_connect(caller,
                   reinterpret_cast<const sockaddr*>(&listener_name),
                   static_cast<int>(sizeof(listener_name))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNREJ);
    REQUIRE_EQ(srt_getrejectreason(caller), SRT_REJX_OVERLOAD);
    REQUIRE_EQ(callback_observation.calls, 1);
    REQUIRE(callback_observation.socket != SRT_INVALID_SOCK);
    REQUIRE_EQ(callback_observation.stream_id,
        std::string{stream_id});
    REQUIRE(callback_observation.reason_update_succeeded);

    const bool receive_asynchronously = false;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN,
                   &receive_asynchronously,
                   static_cast<int>(sizeof(receive_asynchronously))),
        0);
    REQUIRE_EQ(srt_accept(listener, nullptr, nullptr),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_ipv6_caller_listener_names_and_payload_are_end_to_end)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    constexpr std::int32_t timeout_milliseconds = 2'000;
    constexpr std::int32_t listener_mss = 1'280;
    constexpr std::int32_t caller_mss = 1'400;

    sockaddr_in6 bind_address{};
    bind_address.sin6_family = AF_INET6;
    bind_address.sin6_port = 0;
    bind_address.sin6_addr = in6addr_loopback;

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_MSS,
                   &listener_mss,
                   static_cast<int>(sizeof(listener_mss))),
        0);
#ifdef ENABLE_AEAD_API_PREVIEW
    constexpr char passphrase[] = "robotweax-ipv6-gcm-boundary";
    constexpr std::int32_t key_length = 16;
    constexpr std::int32_t crypto_mode = 2;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE, passphrase,
                   static_cast<int>(sizeof(passphrase) - 1U)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PBKEYLEN, &key_length,
                   static_cast<int>(sizeof(key_length))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CRYPTOMODE, &crypto_mode,
                   static_cast<int>(sizeof(crypto_mode))),
        0);
#endif
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    sockaddr_in too_small{};
    int too_small_size = static_cast<int>(sizeof(too_small));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&too_small),
                   &too_small_size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    sockaddr_in6 listener_name{};
    int listener_name_size =
        static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listener_name),
                   &listener_name_size),
        0);
    REQUIRE_EQ(listener_name_size,
        static_cast<int>(sizeof(sockaddr_in6)));
    REQUIRE_EQ(listener_name.sin6_family, AF_INET6);
    REQUIRE_EQ(std::memcmp(&listener_name.sin6_addr,
                   &in6addr_loopback,
                   sizeof(in6addr_loopback)),
        0);
    REQUIRE(ntohs(listener_name.sin6_port) != 0U);
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    std::atomic<SRTSOCKET> accepted{SRT_INVALID_SOCK};
    std::atomic<int> accept_error{SRT_SUCCESS};
    sockaddr_in6 accepted_peer{};
    int accepted_peer_size =
        static_cast<int>(sizeof(accepted_peer));
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener,
            reinterpret_cast<sockaddr*>(&accepted_peer),
            &accepted_peer_size));
        accept_error.store(srt_getlasterror(nullptr));
    });

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_MSS,
                   &caller_mss,
                   static_cast<int>(sizeof(caller_mss))),
        0);
#ifdef ENABLE_AEAD_API_PREVIEW
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PASSPHRASE, passphrase,
                   static_cast<int>(sizeof(passphrase) - 1U)),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PBKEYLEN, &key_length,
                   static_cast<int>(sizeof(key_length))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CRYPTOMODE, &crypto_mode,
                   static_cast<int>(sizeof(crypto_mode))),
        0);
#endif
    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&listener_name),
        static_cast<int>(sizeof(listener_name)));
    if (connect_result == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();

    REQUIRE_EQ(connect_result, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);
    REQUIRE_EQ(accept_error.load(), SRT_SUCCESS);
    REQUIRE_EQ(accepted_peer_size,
        static_cast<int>(sizeof(sockaddr_in6)));
    REQUIRE_EQ(accepted_peer.sin6_family, AF_INET6);

    for (const SRTSOCKET connected :
         {caller, accepted.load()}) {
        std::int32_t negotiated_mss = 0;
        int negotiated_mss_size =
            static_cast<int>(sizeof(negotiated_mss));
        REQUIRE_EQ(srt_getsockflag(
                       connected, SRTO_MSS,
                       &negotiated_mss,
                       &negotiated_mss_size),
            0);
        REQUIRE_EQ(negotiated_mss, listener_mss);
    }

    for (const SRTSOCKET connected :
         {caller, accepted.load()}) {
        std::int32_t maximum_payload = 0;
        int maximum_payload_size =
            static_cast<int>(sizeof(maximum_payload));
        REQUIRE_EQ(srt_getsockflag(
                       connected, SRTO_PAYLOADSIZE,
                       &maximum_payload,
                       &maximum_payload_size),
            0);
#ifdef ENABLE_AEAD_API_PREVIEW
        REQUIRE_EQ(maximum_payload, 1'200);
        std::int32_t connected_crypto_mode = 0;
        int connected_crypto_mode_size =
            static_cast<int>(sizeof(connected_crypto_mode));
        REQUIRE_EQ(srt_getsockflag(connected, SRTO_CRYPTOMODE,
                       &connected_crypto_mode, &connected_crypto_mode_size),
            0);
        REQUIRE_EQ(connected_crypto_mode, crypto_mode);
#else
        REQUIRE_EQ(maximum_payload, 1'216);
#endif
    }

    std::int32_t caller_ipv6_only = -1;
    int caller_ipv6_only_size =
        static_cast<int>(sizeof(caller_ipv6_only));
    REQUIRE_EQ(srt_getsockflag(caller, SRTO_IPV6ONLY,
                   &caller_ipv6_only,
                   &caller_ipv6_only_size),
        0);
    REQUIRE(caller_ipv6_only == 0
        || caller_ipv6_only == 1);
    std::int32_t accepted_ipv6_only = -1;
    int accepted_ipv6_only_size =
        static_cast<int>(sizeof(accepted_ipv6_only));
    REQUIRE_EQ(srt_getsockflag(accepted.load(), SRTO_IPV6ONLY,
                   &accepted_ipv6_only,
                   &accepted_ipv6_only_size),
        0);
    REQUIRE(accepted_ipv6_only == 0
        || accepted_ipv6_only == 1);

    sockaddr_in6 caller_local{};
    int caller_local_size =
        static_cast<int>(sizeof(caller_local));
    REQUIRE_EQ(srt_getsockname(caller,
                   reinterpret_cast<sockaddr*>(&caller_local),
                   &caller_local_size),
        0);
    REQUIRE_EQ(caller_local.sin6_family, AF_INET6);
    REQUIRE_EQ(accepted_peer.sin6_port, caller_local.sin6_port);

    sockaddr_in6 caller_peer{};
    int caller_peer_size =
        static_cast<int>(sizeof(caller_peer));
    REQUIRE_EQ(srt_getpeername(caller,
                   reinterpret_cast<sockaddr*>(&caller_peer),
                   &caller_peer_size),
        0);
    REQUIRE_EQ(caller_peer.sin6_family, AF_INET6);
    REQUIRE_EQ(caller_peer.sin6_port, listener_name.sin6_port);

    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
#ifdef ENABLE_AEAD_API_PREVIEW
    std::array<char, 1'201> oversized_request {};
    REQUIRE_EQ(srt_send(caller, oversized_request.data(),
                   static_cast<int>(oversized_request.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
    std::array<char, 1'200> request {};
    for (std::size_t index = 0; index < request.size(); ++index) {
        request[index] = static_cast<char>(index % 251U);
    }
#else
    constexpr auto request = std::to_array("robotweax ipv6 request");
#endif
    REQUIRE_EQ(
        srt_send(caller, request.data(), static_cast<int>(request.size())),
        static_cast<int>(request.size()));
    REQUIRE_EQ(srt_recv(accepted.load(), received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(request.size()));
    REQUIRE_EQ(std::memcmp(received.data(), request.data(), request.size()), 0);

    constexpr char response[] = "robotweax ipv6 response";
    REQUIRE_EQ(srt_send(accepted.load(), response,
                   static_cast<int>(sizeof(response))),
        static_cast<int>(sizeof(response)));
    received.fill(0);
    REQUIRE_EQ(srt_recv(caller, received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(response)));
    REQUIRE_EQ(std::memcmp(received.data(), response,
                   sizeof(response)),
        0);

    SRT_TRACEBSTATS caller_statistics{};
    SRT_TRACEBSTATS accepted_statistics{};
    REQUIRE_EQ(srt_bstats(
                   caller, &caller_statistics, 0),
        0);
    REQUIRE_EQ(srt_bstats(
                   accepted.load(), &accepted_statistics, 0),
        0);
    REQUIRE_EQ(caller_statistics.byteMSS, listener_mss);
    REQUIRE_EQ(accepted_statistics.byteMSS, listener_mss);
    REQUIRE_EQ(caller_statistics.pktSentUniqueTotal, 1);
    REQUIRE_EQ(accepted_statistics.pktRecvUniqueTotal, 1);
    REQUIRE_EQ(caller_statistics.byteSentUniqueTotal,
        request.size()
            + robotweax::srt::compat::ipv6_statistics_packet_header_bytes);
    REQUIRE_EQ(accepted_statistics.byteRecvUniqueTotal,
        request.size()
            + robotweax::srt::compat::ipv6_statistics_packet_header_bytes);
    // A delayed ACK can cause a tail probe. Count every wire copy exactly,
    // while the unique counters still describe the single original message.
    REQUIRE_EQ(caller_statistics.byteSentTotal,
        caller_statistics.pktSentTotal * caller_statistics.byteSentUniqueTotal);
    REQUIRE_EQ(caller_statistics.pktRetransTotal,
        caller_statistics.pktSentTotal - caller_statistics.pktSentUniqueTotal);
    REQUIRE_EQ(caller_statistics.byteRetransTotal,
        caller_statistics.pktRetransTotal
            * caller_statistics.byteSentUniqueTotal);
    REQUIRE_EQ(accepted_statistics.byteRecvTotal,
        accepted_statistics.pktRecvTotal
            * accepted_statistics.byteRecvUniqueTotal);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_dual_stack_ipv6_caller_connects_to_ipv4_listener)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    constexpr std::int32_t timeout_milliseconds = 2'000;

    sockaddr_in listener_bind{};
    listener_bind.sin_family = AF_INET;
    listener_bind.sin_port = 0;
    listener_bind.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&listener_bind),
            static_cast<int>(sizeof(listener_bind))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(
            srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);

    sockaddr_in listener_name{};
    int listener_name_size =
        static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listener_name),
                   &listener_name_size),
        0);

    std::atomic<SRTSOCKET> accepted{SRT_INVALID_SOCK};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
    });

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    std::int32_t ipv6_only = 0;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_IPV6ONLY,
                   &ipv6_only,
                   static_cast<int>(sizeof(ipv6_only))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);

    sockaddr_in6 caller_bind{};
    caller_bind.sin6_family = AF_INET6;
    caller_bind.sin6_port = 0;
    caller_bind.sin6_addr = in6addr_any;
    const int caller_bind_result = srt_bind(caller,
        reinterpret_cast<const sockaddr*>(&caller_bind),
        static_cast<int>(sizeof(caller_bind)));
    if (caller_bind_result == SRT_ERROR) {
        (void)srt_close(listener);
        accept_thread.join();
        int system_error = 0;
        REQUIRE_EQ(
            srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(caller), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&listener_name),
        static_cast<int>(sizeof(listener_name)));
    if (connect_result == SRT_ERROR) {
        (void)srt_close(listener);
    }
    accept_thread.join();

    REQUIRE_EQ(connect_result, 0);
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);

    sockaddr_in6 caller_peer{};
    int caller_peer_size = static_cast<int>(sizeof(caller_peer));
    REQUIRE_EQ(srt_getpeername(caller,
                   reinterpret_cast<sockaddr*>(&caller_peer),
                   &caller_peer_size),
        0);
    REQUIRE_EQ(caller_peer.sin6_family, AF_INET6);
    const auto* peer_bytes =
        caller_peer.sin6_addr.s6_addr;
    REQUIRE_EQ(peer_bytes[10], 0xffU);
    REQUIRE_EQ(peer_bytes[11], 0xffU);
    REQUIRE_EQ(peer_bytes[12], 127U);
    REQUIRE_EQ(peer_bytes[15], 1U);

    constexpr char payload[] = "dual-stack caller";
    REQUIRE_EQ(srt_send(caller, payload,
                   static_cast<int>(sizeof(payload))),
        static_cast<int>(sizeof(payload)));
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recv(accepted.load(), received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(payload)));
    REQUIRE_EQ(std::memcmp(received.data(), payload,
                   sizeof(payload)),
        0);

    SRT_TRACEBSTATS caller_statistics{};
    SRT_TRACEBSTATS accepted_statistics{};
    REQUIRE_EQ(srt_bstats(caller, &caller_statistics, 0), 0);
    REQUIRE_EQ(
        srt_bstats(accepted.load(), &accepted_statistics, 0),
        0);
    REQUIRE_EQ(caller_statistics.pktSentUniqueTotal, 1);
    REQUIRE_EQ(accepted_statistics.pktRecvUniqueTotal, 1);
    REQUIRE_EQ(caller_statistics.byteSentUniqueTotal,
        sizeof(payload)
            + robotweax::srt::compat::ipv4_statistics_packet_header_bytes);
    REQUIRE_EQ(accepted_statistics.byteRecvUniqueTotal,
        sizeof(payload)
            + robotweax::srt::compat::ipv4_statistics_packet_header_bytes);
    REQUIRE_EQ(caller_statistics.byteSentTotal,
        caller_statistics.pktSentTotal * caller_statistics.byteSentUniqueTotal);
    REQUIRE_EQ(caller_statistics.pktRetransTotal,
        caller_statistics.pktSentTotal - caller_statistics.pktSentUniqueTotal);
    REQUIRE_EQ(caller_statistics.byteRetransTotal,
        caller_statistics.pktRetransTotal
            * caller_statistics.byteSentUniqueTotal);
    REQUIRE_EQ(accepted_statistics.byteRecvTotal,
        accepted_statistics.pktRecvTotal
            * accepted_statistics.byteRecvUniqueTotal);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_rejects_mixed_address_families_for_rendezvous)
{
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_port = 0;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const bool enabled = true;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS,
                   &enabled, static_cast<int>(sizeof(enabled))),
        0);
    if (srt_bind(socket,
            reinterpret_cast<const sockaddr*>(&local),
            static_cast<int>(sizeof(local))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(socket), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }

    sockaddr_in6 peer{};
    peer.sin6_family = AF_INET6;
    peer.sin6_port = htons(9'999);
    peer.sin6_addr = in6addr_loopback;
    REQUIRE_EQ(srt_connect(socket,
                   reinterpret_cast<const sockaddr*>(&peer),
                   static_cast<int>(sizeof(peer))),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_encrypted_callers_ignore_stale_induction_before_crypto_policy)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    for (const bool blocking : {true, false}) {
        for (unsigned variant = 0; variant < 3; ++variant) {
            const auto listener = srt_create_socket();
            const auto caller = srt_create_socket();
            REQUIRE(listener != SRT_INVALID_SOCK && caller != SRT_INVALID_SOCK);
            constexpr int timeout = 2000;
            constexpr int key_length = 16;
            constexpr bool enforced = true;
            constexpr char secret[] = "synthetic-replay-test-secret";
            for (const auto socket : {listener, caller}) {
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, secret,
                               sizeof(secret) - 1),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_PBKEYLEN, &key_length,
                               sizeof(key_length)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_ENFORCEDENCRYPTION,
                               &enforced, sizeof(enforced)),
                    0);
            }
            sockaddr_in address {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(
                srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address)),
                0);
            REQUIRE_EQ(srt_listen(listener, 4), 0);
            int address_size = sizeof(address);
            REQUIRE_EQ(
                srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address),
                    &address_size),
                0);
            const auto record =
                robotweax::srt::compat::SocketRegistry::instance().find(
                    listener);
            InductionReplay replay;
            {
                std::lock_guard lock(record->mutex);
                replay.channel = record->channel;
            }
            replay.variant = variant;
            replay.channel->set_send_hook_for_testing(
                replay_induction_before_conclusion, &replay);
            REQUIRE_EQ(srt_setsockflag(
                           caller, SRTO_RCVSYN, &blocking, sizeof(blocking)),
                0);
            ConnectCallbackObservation callback;
            REQUIRE_EQ(
                srt_connect_callback(caller, observe_connect_result, &callback),
                0);
            SRTSOCKET accepted = SRT_INVALID_SOCK;
            std::jthread accept_thread([&] {
                accepted = srt_accept(listener, nullptr, nullptr);
            });
            const int connected = srt_connect(caller,
                reinterpret_cast<const sockaddr*>(&address), sizeof(address));
            accept_thread.join();
            replay.channel->set_send_hook_for_testing(nullptr, nullptr);
            REQUIRE_EQ(connected, 0);
            REQUIRE(wait_for_connected_state(caller));
            REQUIRE_EQ(callback.calls.load(), 0);
            REQUIRE(replay.injected);
            REQUIRE_EQ(srt_getsockstate(caller), SRTS_CONNECTED);
            REQUIRE(accepted != SRT_INVALID_SOCK);
            constexpr char payload[] = "encrypted after replay";
            REQUIRE_EQ(
                srt_send(caller, payload, sizeof(payload)), sizeof(payload));
            std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
            REQUIRE_EQ(srt_recv(accepted, received.data(), received.size()),
                sizeof(payload));
            REQUIRE_EQ(
                std::memcmp(received.data(), payload, sizeof(payload)), 0);
            REQUIRE_EQ(srt_close(caller), 0);
            REQUIRE_EQ(srt_close(accepted), 0);
            REQUIRE_EQ(srt_close(listener), 0);
        }
    }
}

TEST(srt_compat_listener_routes_data_before_sending_final_kmrsp)
{
    constexpr std::int32_t timeout_milliseconds = 2'000;
    constexpr std::int32_t key_length = 16;
    constexpr char passphrase[] = "handoff-race-secret";

    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE,
                   passphrase,
                   static_cast<int>(sizeof(passphrase) - 1U)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PBKEYLEN,
                   &key_length,
                   static_cast<int>(sizeof(key_length))),
        0);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    sockaddr_in listener_name{};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listener_name),
                   &listener_name_size),
        0);

    const auto listener_record =
        robotweax::srt::compat::SocketRegistry::instance().find(listener);
    REQUIRE(listener_record != nullptr);
    std::shared_ptr<robotweax::srt::compat::DatagramChannel>
        listener_channel;
    {
        std::lock_guard lock(listener_record->mutex);
        listener_channel = listener_record->channel;
    }
    REQUIRE(listener_channel != nullptr);
    FinalHandshakeGate gate{.channel = listener_channel};
    listener_channel->set_send_hook_for_testing(
        gate_final_handshake_response, &gate);

    std::atomic<SRTSOCKET> accepted{SRT_INVALID_SOCK};
    std::atomic<int> accept_error{SRT_SUCCESS};
    std::thread accept_thread([&] {
        accepted.store(srt_accept(listener, nullptr, nullptr));
        accept_error.store(srt_getlasterror(nullptr));
    });

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PASSPHRASE,
                   passphrase,
                   static_cast<int>(sizeof(passphrase) - 1U)),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_PBKEYLEN,
                   &key_length,
                   static_cast<int>(sizeof(key_length))),
        0);

    const int connect_result = srt_connect(caller,
        reinterpret_cast<const sockaddr*>(&listener_name),
        static_cast<int>(sizeof(listener_name)));
    constexpr char payload[] = "first encrypted packet";
    const int send_result = connect_result == 0
        ? srt_send(caller, payload,
              static_cast<int>(sizeof(payload)))
        : SRT_ERROR;
    std::this_thread::sleep_for(std::chrono::milliseconds{50});
    gate.release_response.store(true);
    accept_thread.join();
    listener_channel->set_send_hook_for_testing(nullptr, nullptr);

    REQUIRE_EQ(connect_result, 0);
    REQUIRE(gate.response_observed.load());
    REQUIRE_EQ(send_result, static_cast<int>(sizeof(payload)));
    REQUIRE(accepted.load() != SRT_INVALID_SOCK);
    REQUIRE_EQ(accept_error.load(), SRT_SUCCESS);

    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recv(accepted.load(), received.data(),
                   static_cast<int>(received.size())),
        static_cast<int>(sizeof(payload)));
    REQUIRE_EQ(std::memcmp(
                   received.data(), payload, sizeof(payload)),
        0);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(accepted.load()), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_epoll_drives_nonblocking_connect_and_accept)
{
    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    const bool asynchronous = false;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    const int listener_poll = srt_epoll_create();
    REQUIRE(listener_poll >= 0);
    const int accept_events = SRT_EPOLL_IN | SRT_EPOLL_ERR | SRT_EPOLL_ET;
    REQUIRE_EQ(srt_epoll_add_usock(listener_poll, listener, &accept_events), 0);

    sockaddr_in listener_name {};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&listener_name),
            &listener_name_size),
        0);

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_SNDSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    const int caller_poll = srt_epoll_create();
    REQUIRE(caller_poll >= 0);
    const int connect_events = SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    REQUIRE_EQ(srt_epoll_add_usock(caller_poll, caller, &connect_events), 0);

    REQUIRE_EQ(
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&listener_name),
            static_cast<int>(sizeof(listener_name))),
        0);
    const SRT_SOCKSTATUS initial_caller_state = srt_getsockstate(caller);
    REQUIRE(initial_caller_state == SRTS_CONNECTING
        || initial_caller_state == SRTS_CONNECTED);

    std::array<SRT_EPOLL_EVENT, 2> ready {};
    REQUIRE_EQ(srt_epoll_uwait(caller_poll, ready.data(),
                   static_cast<int>(ready.size()), 5'000),
        1);
    REQUIRE_EQ(ready[0].fd, caller);
    REQUIRE_EQ(ready[0].events, SRT_EPOLL_OUT);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_CONNECTED);

    REQUIRE_EQ(srt_epoll_uwait(listener_poll, ready.data(),
                   static_cast<int>(ready.size()), 5'000),
        1);
    REQUIRE_EQ(ready[0].fd, listener);
    REQUIRE_EQ(ready[0].events, SRT_EPOLL_IN);

    const SRTSOCKET accepted = srt_accept(listener, nullptr, nullptr);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getsockstate(accepted), SRTS_CONNECTED);
    REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);

    // Accept drained the queue, then another connection arrived before the
    // next poll. The second IN edge belongs to this listener subscription.
    const SRTSOCKET second_caller = srt_create_socket();
    REQUIRE(second_caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_setsockflag(second_caller, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    REQUIRE_EQ(srt_setsockflag(second_caller, SRTO_SNDSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    REQUIRE_EQ(srt_connect(second_caller,
                   reinterpret_cast<const sockaddr*>(&listener_name),
                   static_cast<int>(sizeof(listener_name))),
        0);
    REQUIRE_EQ(srt_epoll_uwait(listener_poll, ready.data(),
                   static_cast<int>(ready.size()), 5'000),
        1);
    REQUIRE_EQ(ready[0].fd, listener);
    REQUIRE_EQ(ready[0].events, SRT_EPOLL_IN);
    const SRTSOCKET second_accepted = srt_accept(listener, nullptr, nullptr);
    REQUIRE(second_accepted != SRT_INVALID_SOCK);

    REQUIRE_EQ(srt_epoll_release(caller_poll), 0);
    REQUIRE_EQ(srt_epoll_release(listener_poll), 0);
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(second_caller), 0);
    REQUIRE_EQ(srt_close(accepted), 0);
    REQUIRE_EQ(srt_close(second_accepted), 0);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_connect_callback_reports_remote_close_without_locks)
{
    constexpr std::int32_t timeout_milliseconds = 2'000;
    sockaddr_in bind_address{};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    if (srt_bind(listener,
            reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address))) == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 4), 0);

    sockaddr_in listener_name{};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(srt_getsockname(listener,
                   reinterpret_cast<sockaddr*>(&listener_name),
                   &listener_name_size),
        0);

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    const bool asynchronous = false;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN,
                   &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_CONNTIMEO,
                   &timeout_milliseconds,
                   static_cast<int>(sizeof(timeout_milliseconds))),
        0);
    ConnectCallbackObservation observation;
    observation.throw_after_callback = true;
    REQUIRE_EQ(srt_connect_callback(caller,
                   observe_connect_result, &observation),
        0);
    REQUIRE_EQ(srt_connect(caller,
                   reinterpret_cast<const sockaddr*>(&listener_name),
                   static_cast<int>(sizeof(listener_name))),
        0);
    REQUIRE(wait_for_connected_state(caller));
    const auto caller_record =
        robotweax::srt::compat::SocketRegistry::instance().find(caller);
    REQUIRE(caller_record != nullptr);
    REQUIRE(wait_for_connect_cleanup(caller_record, std::chrono::seconds {5}));
    {
        std::lock_guard lock(caller_record->mutex);
        REQUIRE(!caller_record->connect_worker.joinable());
        REQUIRE(caller_record->connect_handshake_operation == nullptr);
    }

    const SRTSOCKET accepted = srt_accept(listener, nullptr, nullptr);
    REQUIRE(accepted != SRT_INVALID_SOCK);
    REQUIRE_EQ(observation.calls.load(), 0);
    REQUIRE_EQ(srt_close(accepted), 0);
    REQUIRE(wait_for_connect_callback(observation, std::chrono::seconds {5}));
    REQUIRE_EQ(observation.calls.load(), 1);
    REQUIRE_EQ(observation.socket.load(), caller);
    REQUIRE_EQ(observation.error_code.load(), SRT_ECONNLOST);
    REQUIRE_EQ(observation.peer_family.load(), AF_INET);
    REQUIRE_EQ(observation.peer_port.load(), ntohs(listener_name.sin_port));
    REQUIRE_EQ(observation.token.load(), -1);
    REQUIRE_EQ(observation.socket_state.load(), SRTS_BROKEN);

    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(observation.calls.load(), 1);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_external_close_waits_for_caller_actor_callback)
{
    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    if (srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_close(listener), 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    sockaddr_in listener_name {};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&listener_name),
            &listener_name_size),
        0);

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    const bool asynchronous = false;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    ConnectCallbackObservation observation;
    observation.block_callback = true;
    REQUIRE_EQ(
        srt_connect_callback(caller, observe_connect_result, &observation), 0);
    REQUIRE_EQ(
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&listener_name),
            static_cast<int>(sizeof(listener_name))),
        0);
    REQUIRE(wait_for_connected_state(caller));
    const auto peer = srt_accept(listener, nullptr, nullptr);
    REQUIRE(peer != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_close(peer), 0);
    {
        std::unique_lock lock(observation.callback_mutex);
        REQUIRE(observation.callback_changed.wait_for(
            lock, std::chrono::seconds {5}, [&observation] {
                return observation.callback_entered;
            }));
    }

    std::atomic_bool close_finished = false;
    std::atomic_int close_result = SRT_ERROR;
    std::thread closer([&] {
        close_result.store(srt_close(caller));
        close_finished.store(true, std::memory_order_release);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds {25});
    const bool closed_before_release =
        close_finished.load(std::memory_order_acquire);
    {
        std::lock_guard lock(observation.callback_mutex);
        observation.release_callback = true;
    }
    observation.callback_changed.notify_all();
    closer.join();

    REQUIRE(!closed_before_release);
    REQUIRE_EQ(close_result.load(), 0);
    REQUIRE(close_finished.load(std::memory_order_acquire));
    REQUIRE_EQ(observation.calls.load(), 1);
    REQUIRE_EQ(observation.error_code.load(), SRT_ECONNLOST);
    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_caller_actor_callback_can_perform_final_cleanup)
{
    REQUIRE_EQ(srt_startup(), 0);
    sockaddr_in bind_address {};
    bind_address.sin_family = AF_INET;
    bind_address.sin_port = 0;
    bind_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    if (srt_bind(listener, reinterpret_cast<const sockaddr*>(&bind_address),
            static_cast<int>(sizeof(bind_address)))
        == SRT_ERROR) {
        int system_error = 0;
        REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
        REQUIRE(system_error != 0);
        REQUIRE_EQ(srt_cleanup(), 0);
        return;
    }
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    sockaddr_in listener_name {};
    int listener_name_size = static_cast<int>(sizeof(listener_name));
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&listener_name),
            &listener_name_size),
        0);

    const SRTSOCKET caller = srt_create_socket();
    REQUIRE(caller != SRT_INVALID_SOCK);
    const bool asynchronous = false;
    REQUIRE_EQ(srt_setsockflag(caller, SRTO_RCVSYN, &asynchronous,
                   static_cast<int>(sizeof(asynchronous))),
        0);
    CallbackCleanupObservation observation;
    REQUIRE_EQ(srt_connect_callback(
                   caller, cleanup_from_connect_callback, &observation),
        0);
    REQUIRE_EQ(
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&listener_name),
            static_cast<int>(sizeof(listener_name))),
        0);

    REQUIRE(wait_for_connected_state(caller));
    const auto peer = srt_accept(listener, nullptr, nullptr);
    REQUIRE(peer != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_close(peer), 0);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {5};
    while (!observation.finished.load(std::memory_order_acquire)
        && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    REQUIRE(observation.finished.load(std::memory_order_acquire));
    REQUIRE_EQ(observation.result.load(), 0);
    REQUIRE_EQ(srt_getsockstate(caller), SRTS_NONEXIST);
    REQUIRE_EQ(srt_getsockstate(listener), SRTS_NONEXIST);
}

TEST(srt_compat_connect_callback_reports_timeout_and_close_cancellation)
{
    const UDPSOCKET sink = create_udp_socket();
#if defined(_WIN32)
    if (sink == INVALID_SOCKET) {
#else
    if (sink < 0) {
#endif
        return;
    }
    sockaddr_in sink_address{};
    sink_address.sin_family = AF_INET;
    sink_address.sin_port = 0;
    sink_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(sink,
            reinterpret_cast<const sockaddr*>(&sink_address),
            static_cast<NativeSocketLength>(sizeof(sink_address))) != 0) {
        close_udp_socket(sink);
        return;
    }
    NativeSocketLength sink_address_size =
        static_cast<NativeSocketLength>(sizeof(sink_address));
    REQUIRE_EQ(::getsockname(sink,
                   reinterpret_cast<sockaddr*>(&sink_address),
                   &sink_address_size),
        0);

    const bool asynchronous = false;
    const auto start_connect = [&](std::int32_t timeout,
                                   ConnectCallbackObservation& observation) {
        const SRTSOCKET socket = srt_create_socket();
        REQUIRE(socket != SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVSYN,
                       &asynchronous,
                       static_cast<int>(sizeof(asynchronous))),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO,
                       &timeout, static_cast<int>(sizeof(timeout))),
            0);
        REQUIRE_EQ(srt_connect_callback(socket,
                       observe_connect_result, &observation),
            0);
        if (srt_connect(socket,
                reinterpret_cast<const sockaddr*>(&sink_address),
                static_cast<int>(sizeof(sink_address))) == SRT_ERROR) {
            int system_error = 0;
            REQUIRE_EQ(srt_getlasterror(&system_error), SRT_ESOCKFAIL);
            REQUIRE(system_error != 0);
            REQUIRE_EQ(srt_close(socket), 0);
            return SRT_INVALID_SOCK;
        }
        return socket;
    };

    ConnectCallbackObservation timeout_observation;
    const SRTSOCKET timed_out =
        start_connect(350, timeout_observation);
    if (timed_out != SRT_INVALID_SOCK) {
        const auto record =
            robotweax::srt::compat::SocketRegistry::instance().find(timed_out);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            REQUIRE(!record->connect_worker.joinable());
            REQUIRE(record->connect_handshake_operation != nullptr);
        }
        REQUIRE(wait_for_connect_callback(
            timeout_observation, std::chrono::seconds{3}));
        REQUIRE_EQ(timeout_observation.calls.load(), 1);
        REQUIRE_EQ(timeout_observation.socket.load(), timed_out);
        REQUIRE_EQ(timeout_observation.error_code.load(), SRT_ENOSERVER);
        REQUIRE_EQ(timeout_observation.peer_family.load(), AF_INET);
        REQUIRE_EQ(timeout_observation.peer_port.load(),
            ntohs(sink_address.sin_port));
        REQUIRE_EQ(timeout_observation.socket_state.load(), SRTS_BROKEN);
        REQUIRE_EQ(srt_getsockstate(timed_out), SRTS_BROKEN);
        REQUIRE_EQ(srt_getrejectreason(timed_out), SRT_REJ_TIMEOUT);
        REQUIRE_EQ(timeout_observation.token.load(), -1);
        REQUIRE(!timeout_observation.peer_name_available.load());
        REQUIRE_EQ(srt_close(timed_out), 0);
    }

    ConnectCallbackObservation close_observation;
    const SRTSOCKET cancelled =
        start_connect(30'000, close_observation);
    if (cancelled != SRT_INVALID_SOCK) {
        REQUIRE_EQ(srt_close(cancelled), 0);
        REQUIRE_EQ(close_observation.calls.load(), 0);
    }

    close_udp_socket(sink);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_last_error_is_thread_local)
{
    srt_clearlasterror();
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_SUCCESS);

    int worker_error = SRT_SUCCESS;
    std::thread worker([&worker_error] {
        int value = 0;
        int size = static_cast<int>(sizeof(value));
        REQUIRE_EQ(srt_getsockflag(
                       987'654'321, SRTO_FC, &value, &size),
            SRT_ERROR);
        worker_error = srt_getlasterror(nullptr);
    });
    worker.join();

    REQUIRE_EQ(worker_error, SRT_EINVSOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_SUCCESS);
}

TEST(srt_compat_robotweax_version_identifies_local_implementation)
{
    static_assert(SRTO_ROBOTWEAX_VERSION == 0x01000001);
    const SRTSOCKET socket = srt_create_socket();
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE(group != SRT_INVALID_SOCK);
    for (const SRTSOCKET handle : {socket, group}) {
        std::int32_t value = -1;
        int size = sizeof(value);
        REQUIRE_EQ(
            srt_getsockflag(handle, SRTO_ROBOTWEAX_VERSION, &value, &size), 0);
        REQUIRE_EQ(value, ROBOTWEAX_SRT_VERSION_VALUE);
        REQUIRE_EQ(size, static_cast<int>(sizeof(value)));
        REQUIRE_EQ(srt_setsockflag(
                       handle, SRTO_ROBOTWEAX_VERSION, &value, sizeof(value)),
            SRT_ERROR);
        size = 1;
        value = -1;
        REQUIRE_EQ(
            srt_getsockflag(handle, SRTO_ROBOTWEAX_VERSION, &value, &size),
            SRT_ERROR);
        REQUIRE_EQ(value, -1);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        size = sizeof(value);
        REQUIRE_EQ(
            srt_getsockflag(handle, SRTO_ROBOTWEAX_VERSION, nullptr, &size),
            SRT_ERROR);
        REQUIRE_EQ(
            srt_getsockflag(handle, SRTO_ROBOTWEAX_VERSION, &value, nullptr),
            SRT_ERROR);
    }
    std::int32_t value = 0;
    int size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_VERSION, &value, &size), 0);
    REQUIRE_EQ(value, SRT_VERSION_VALUE);
    REQUIRE_EQ(srt_getversion(), static_cast<std::uint32_t>(SRT_VERSION_VALUE));
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_close(group), 0);
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_ROBOTWEAX_VERSION, &value, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
}

TEST(srt_compat_robotweax_crypto_backend_identifies_loaded_library)
{
    static_assert(SRTO_ROBOTWEAX_CRYPTO_BACKEND == 0x01000002);
    const SRTSOCKET socket = srt_create_socket();
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(socket != SRT_INVALID_SOCK);
    REQUIRE(group != SRT_INVALID_SOCK);
    for (const SRTSOCKET handle : {socket, group}) {
        std::int32_t value = -1;
        int size = sizeof(value);
        REQUIRE_EQ(srt_getsockflag(
                       handle, SRTO_ROBOTWEAX_CRYPTO_BACKEND, &value, &size),
            0);
        REQUIRE_EQ(value, ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND);
        REQUIRE_EQ(size, static_cast<int>(sizeof(value)));
        REQUIRE_EQ(srt_setsockflag(handle, SRTO_ROBOTWEAX_CRYPTO_BACKEND,
                       &value, sizeof(value)),
            SRT_ERROR);
        size = 1;
        value = -1;
        REQUIRE_EQ(srt_getsockflag(
                       handle, SRTO_ROBOTWEAX_CRYPTO_BACKEND, &value, &size),
            SRT_ERROR);
        REQUIRE_EQ(value, -1);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        size = sizeof(value);
        REQUIRE_EQ(srt_getsockflag(
                       handle, SRTO_ROBOTWEAX_CRYPTO_BACKEND, nullptr, &size),
            SRT_ERROR);
        REQUIRE_EQ(srt_getsockflag(
                       handle, SRTO_ROBOTWEAX_CRYPTO_BACKEND, &value, nullptr),
            SRT_ERROR);
    }
    std::int32_t value = 0;
    int size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_VERSION, &value, &size), 0);
    REQUIRE_EQ(value, SRT_VERSION_VALUE);
    REQUIRE_EQ(srt_getversion(), static_cast<std::uint32_t>(SRT_VERSION_VALUE));
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_close(group), 0);
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_ROBOTWEAX_CRYPTO_BACKEND, &value, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
}

TEST(srt_compat_message_control_and_helpers_match_public_layout)
{
    SRT_MSGCTRL control{};
    control.flags = 99;
    srt_msgctrl_init(&control);
    REQUIRE_EQ(control.flags, 0);
    REQUIRE_EQ(control.msgttl, SRT_MSGTTL_INF);
    REQUIRE_EQ(control.inorder, 0);
    REQUIRE_EQ(control.boundary, 0);
    REQUIRE_EQ(control.srctime, 0);
    REQUIRE_EQ(control.pktseq, SRT_SEQNO_NONE);
    REQUIRE_EQ(control.msgno, SRT_MSGNO_NONE);
    REQUIRE(control.grpdata == nullptr);
    REQUIRE_EQ(control.grpdata_size, 0U);

    REQUIRE_EQ(srt_getversion(), static_cast<std::uint32_t>(SRT_VERSION_VALUE));
    REQUIRE(srt_time_now() > 0);
    REQUIRE_EQ(srt_clock_type(), SRT_SYNC_CLOCK_STDCXX_STEADY);
}

TEST(srt_compat_sendmsg_accepts_finite_and_other_negative_ttl_values)
{
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    constexpr char payload[] = "ttl";

    SRT_MSGCTRL control = srt_msgctrl_default;
    control.msgttl = 25;
    REQUIRE_EQ(srt_sendmsg2(socket, payload,
                   static_cast<int>(sizeof(payload)), &control),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOCONN);

    REQUIRE_EQ(srt_sendmsg(socket, payload,
                   static_cast<int>(sizeof(payload)), -2, 0),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOCONN);
    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_receive_drains_buffered_data_after_peer_shutdown)
{
    const auto attach_runtime = [](SRTSOCKET socket, bool stream_mode) {
        const auto channel =
            std::make_shared<robotweax::srt::compat::DatagramChannel>();
        channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, robotweax::srt::IpEndpoint,
                void*) noexcept {
                return robotweax::srt::UdpIoResult {
                    .bytes_transferred = bytes.size()};
            },
            nullptr);
        robotweax::srt::SocketOptions options;
        if (stream_mode) {
            REQUIRE_EQ(
                options.set(robotweax::srt::SocketOption::transmission_type,
                    static_cast<std::int64_t>(SRTT_FILE)),
                robotweax::srt::Error::none);
        }
        constexpr std::uint32_t initial_sequence = 40'000;
        auto runtime =
            std::make_shared<robotweax::srt::compat::ConnectionRuntime>(
                robotweax::srt::compat::ConnectionRuntime::Configuration {
                    .channel = channel,
                    .peer = robotweax::srt::IpEndpoint::loopback(9'000),
                    .peer_socket_id = 77,
                    .initial_sequence =
                        robotweax::srt::SequenceNumber {initial_sequence},
                    .peer_initial_sequence =
                        robotweax::srt::SequenceNumber {initial_sequence},
                    .has_distinct_peer_initial_sequence = true,
                    .options = options,
                    .origin =
                        robotweax::srt::compat::ConnectionRuntime::Clock::now(),
                });
        const auto record =
            robotweax::srt::compat::SocketRegistry::instance().find(socket);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            record->state = SRTS_CONNECTED;
            record->channel = channel;
            record->runtime = runtime;
            record->public_options.message_api = !stream_mode;
            record->public_options.tsbpd_mode = !stream_mode;
            record->public_options.transmission_type =
                stream_mode ? SRTT_FILE : SRTT_LIVE;
        }
        return runtime;
    };

    const auto deliver_then_shutdown = [](const auto& runtime,
                                           std::span<const std::byte> payload) {
        robotweax::srt::PacketView data;
        data.kind = robotweax::srt::PacketKind::data;
        data.data.sequence = robotweax::srt::SequenceNumber {40'000};
        data.data.message_number = 1;
        data.data.boundary = robotweax::srt::MessageBoundary::solo;
        data.data.in_order = true;
        data.payload = payload;
        runtime->process_packet(
            data, robotweax::srt::IpEndpoint::loopback(9'000));

        robotweax::srt::PacketView shutdown;
        shutdown.kind = robotweax::srt::PacketKind::control;
        shutdown.control.type = robotweax::srt::ControlType::shutdown;
        shutdown.control.destination_socket_id = 77;
        const std::array<std::byte, 4> shutdown_padding {};
        shutdown.payload = shutdown_padding;
        runtime->process_packet(
            shutdown, robotweax::srt::IpEndpoint::loopback(9'000));
    };

    const SRTSOCKET message_socket = srt_create_socket();
    REQUIRE(message_socket != SRT_INVALID_SOCK);
    const auto message_runtime = attach_runtime(message_socket, false);
    constexpr std::array<std::byte, 7> message_payload {std::byte {'m'},
        std::byte {'e'}, std::byte {'s'}, std::byte {'s'}, std::byte {'a'},
        std::byte {'g'}, std::byte {'e'}};
    deliver_then_shutdown(message_runtime, message_payload);
    REQUIRE_EQ(srt_getsockstate(message_socket), SRTS_BROKEN);

    std::array<char, 3> short_message {};
    REQUIRE_EQ(srt_recvmsg(message_socket, short_message.data(),
                   static_cast<int>(short_message.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);

    std::array<char, SRT_LIVE_DEF_PLSIZE> message {};
    REQUIRE_EQ(srt_recvmsg(message_socket, message.data(),
                   static_cast<int>(message.size())),
        static_cast<int>(message_payload.size()));
    REQUIRE(std::equal(message_payload.begin(), message_payload.end(),
        reinterpret_cast<const std::byte*>(message.data())));
    REQUIRE_EQ(srt_recvmsg(message_socket, message.data(),
                   static_cast<int>(message.size())),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNLOST);
    REQUIRE_EQ(srt_close(message_socket), 0);

    const SRTSOCKET stream_socket = srt_create_socket();
    REQUIRE(stream_socket != SRT_INVALID_SOCK);
    const auto stream_runtime = attach_runtime(stream_socket, true);
    constexpr std::array<std::byte, 7> stream_payload {std::byte {'s'},
        std::byte {'t'}, std::byte {'r'}, std::byte {'e'}, std::byte {'a'},
        std::byte {'m'}, std::byte {'!'}};
    deliver_then_shutdown(stream_runtime, stream_payload);
    REQUIRE_EQ(srt_getsockstate(stream_socket), SRTS_BROKEN);

    std::array<char, 3> first_stream_read {};
    REQUIRE_EQ(srt_recv(stream_socket, first_stream_read.data(),
                   static_cast<int>(first_stream_read.size())),
        static_cast<int>(first_stream_read.size()));
    std::array<char, 8> second_stream_read {};
    REQUIRE_EQ(srt_recv(stream_socket, second_stream_read.data(),
                   static_cast<int>(second_stream_read.size())),
        4);
    REQUIRE(std::equal(stream_payload.begin(), stream_payload.begin() + 3,
        reinterpret_cast<const std::byte*>(first_stream_read.data())));
    REQUIRE(std::equal(stream_payload.begin() + 3, stream_payload.end(),
        reinterpret_cast<const std::byte*>(second_stream_read.data())));
    REQUIRE_EQ(srt_recv(stream_socket, second_stream_read.data(),
                   static_cast<int>(second_stream_read.size())),
        0);
    REQUIRE_EQ(srt_close(stream_socket), 0);
}

#ifdef ENABLE_MAXREXMITBW
TEST(maxrexmitbw_public_option_validates_width_range_and_default)
{
    static_assert(SRTO_MAXREXMITBW == 63);
    static_assert(SRTO_E_SIZE == 64);
    REQUIRE_EQ(srt_startup(), 0);
    const auto socket = srt_create_socket();
    std::int64_t value = 123;
    int size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_MAXREXMITBW, &value, &size), 0);
    REQUIRE_EQ(value, -1);
    for (const std::int64_t candidate :
        {INT64_C(-1), INT64_C(0), INT64_C(17), INT64_MAX}) {
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_MAXREXMITBW, &candidate, sizeof(candidate)),
            0);
        size = sizeof(value);
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_MAXREXMITBW, &value, &size), 0);
        REQUIRE_EQ(value, candidate);
    }
    value = -2;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_MAXREXMITBW, &value, sizeof(value)),
        SRT_ERROR);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_MAXREXMITBW, &value, 4), SRT_ERROR);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}
#endif

TEST(srt_compat_refresh_rejects_uninitializable_interval_without_mutation)
{
    const auto socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const std::int32_t valid = 3;
    const std::int32_t invalid = 2;
    const int accepted =
        srt_setsockflag(socket, SRTO_KMREFRESHRATE, &valid, sizeof(valid));
    const int rejected =
        srt_setsockflag(socket, SRTO_KMREFRESHRATE, &invalid, sizeof(invalid));
    const int error = srt_getlasterror(nullptr);
    std::int32_t stored = 0;
    int size = sizeof(stored);
    const int read =
        srt_getsockflag(socket, SRTO_KMREFRESHRATE, &stored, &size);
    (void)srt_close(socket);
    (void)srt_cleanup();
    REQUIRE_EQ(accepted, 0);
    REQUIRE_EQ(rejected, SRT_ERROR);
    REQUIRE_EQ(error, SRT_EINVPARAM);
    REQUIRE_EQ(read, 0);
    REQUIRE_EQ(stored, valid);
}

TEST(srt_compat_receive_control_is_output_only)
{
    ScopedSrtRuntime lifecycle;
    REQUIRE_EQ(lifecycle.startup_result, 0);
    const auto socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    auto channel = std::make_shared<robotweax::srt::compat::DatagramChannel>();
    constexpr std::uint32_t initial = 40'000;
    const auto peer = robotweax::srt::IpEndpoint::loopback(9'000);
    auto runtime = std::make_shared<robotweax::srt::compat::ConnectionRuntime>(
        robotweax::srt::compat::ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = peer,
            .peer_socket_id = 77,
            .initial_sequence = robotweax::srt::SequenceNumber {initial},
            .peer_initial_sequence = robotweax::srt::SequenceNumber {initial},
            .has_distinct_peer_initial_sequence = true,
            .origin = robotweax::srt::compat::ConnectionRuntime::Clock::now(),
        });
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTED;
        record->channel = channel;
        record->runtime = runtime;
        record->public_options.tsbpd_mode = false;
        record->public_options.receive_synchronous = false;
    }
    constexpr std::array<std::byte, 2> payload {
        std::byte {'o'}, std::byte {'k'}};
    robotweax::srt::PacketView packet;
    packet.kind = robotweax::srt::PacketKind::data;
    packet.data.sequence = robotweax::srt::SequenceNumber {initial};
    packet.data.message_number = 7;
    packet.data.boundary = robotweax::srt::MessageBoundary::solo;
    packet.payload = payload;
    runtime->process_packet(packet, peer);
    SRT_MSGCTRL control;
    std::memset(&control, 0xa5, sizeof(control));
    std::array<char, SRT_LIVE_DEF_PLSIZE> output {};
    REQUIRE_EQ(srt_sendmsg2(socket, output.data(), 1, &control), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
    REQUIRE_EQ(srt_recvmsg2(socket, output.data(), output.size(), &control), 2);
    REQUIRE_EQ(output[0], 'o');
    REQUIRE_EQ(output[1], 'k');
    REQUIRE_EQ(control.pktseq, static_cast<std::int32_t>(initial));
    REQUIRE_EQ(control.msgno, 7);
    REQUIRE_EQ(control.srctime, 0);
    const auto previous_sequence = control.pktseq;
    const auto previous_message = control.msgno;
    const auto previous_time = control.srctime;
    REQUIRE_EQ(srt_recvmsg2(socket, output.data(), output.size(), &control),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    REQUIRE_EQ(control.msgno, previous_message);
    REQUIRE_EQ(control.pktseq, previous_sequence);
    REQUIRE_EQ(control.srctime, previous_time);
    packet.data.sequence = packet.data.sequence.advanced(1);
    packet.data.message_number = 8;
    runtime->process_packet(packet, peer);
    SRT_MSGCTRL zero {};
    REQUIRE_EQ(srt_recvmsg2(socket, output.data(), output.size(), &zero), 2);
    REQUIRE_EQ(zero.msgno, 8);
    REQUIRE(zero.grpdata == nullptr);
    REQUIRE_EQ(zero.grpdata_size, 0U);
    REQUIRE_EQ(srt_close(socket), 0);
}

TEST(srt_compat_concurrent_option_publication_matches_active_rate)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;
    const auto socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const auto record = SocketRegistry::instance().find(socket);
    auto channel = std::make_shared<DatagramChannel>();
    auto runtime =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = IpEndpoint::loopback(9002),
            .peer_socket_id = 700,
            .initial_sequence = SequenceNumber {5000},
            .flow_window_packets = 256,
            .options = record->native_options,
            .origin = ConnectionRuntime::Clock::now(),
        });
    {
        std::lock_guard lock(record->mutex);
        record->runtime = runtime;
        record->channel = channel;
        record->state = SRTS_CONNECTED;
    }
    // The internal setter is also used for group member updates. It must
    // publish before returning, without a second caller-owned snapshot.
    const std::int64_t initial = 1'000'000;
    const int internal =
        set_socket_option(*record, SRTO_MAXBW, &initial, sizeof(initial));
    const double initial_rate =
        runtime->statistics(false, true)
            .instantaneous.maximum_bandwidth_megabits_per_second;
    constexpr int rounds = 2000;
    std::barrier barrier(3);
    std::atomic_int failures = 0;
    const auto setter = [&](std::int64_t base) {
        for (int i = 0; i < rounds; ++i) {
            barrier.arrive_and_wait();
            const std::int64_t rate = base + i;
            if (srt_setsockflag(socket, SRTO_MAXBW, &rate, sizeof(rate)) != 0)
                ++failures;
            barrier.arrive_and_wait();
        }
    };
    std::thread first(setter, 1'000'000), second(setter, 2'000'000);
    for (int i = 0; i < rounds; ++i) {
        barrier.arrive_and_wait();
        barrier.arrive_and_wait();
        std::int64_t stored = 0;
        int size = sizeof(stored);
        if (srt_getsockflag(socket, SRTO_MAXBW, &stored, &size) != 0)
            ++failures;
        const double active =
            runtime->statistics(false, true)
                .instantaneous.maximum_bandwidth_megabits_per_second;
        if (active != static_cast<double>(stored) * 8.0 / 1'000'000.0)
            ++failures;
    }
    first.join();
    second.join();
    (void)srt_close(socket);
    (void)srt_cleanup();
    REQUIRE_EQ(internal, 0);
    REQUIRE_EQ(initial_rate, 8.0);
    REQUIRE_EQ(failures.load(), 0);
}

TEST(srt_compat_mss_overflow_is_rejected_without_state_mutation)
{
    for (const auto option : {SRTO_SNDBUF, SRTO_RCVBUF}) {
        const auto socket = srt_create_socket();
        REQUIRE(socket != SRT_INVALID_SOCK);
        const std::int32_t small = 76, large = 1500, bytes = 100'000'000;
        const std::int32_t flow = 3'000'000;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_FC, &flow, sizeof(flow)), 0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_MSS, &small, sizeof(small)), 0);
        REQUIRE_EQ(srt_setsockflag(socket, option, &bytes, sizeof(bytes)), 0);
        std::int32_t before = 0;
        int size = sizeof(before);
        REQUIRE_EQ(srt_getsockflag(socket, option, &before, &size), 0);
        const int result =
            srt_setsockflag(socket, SRTO_MSS, &large, sizeof(large));
        const int error = srt_getlasterror(nullptr);
        std::int32_t after = 0, mss = 0;
        REQUIRE_EQ(srt_getsockflag(socket, option, &after, &size), 0);
        REQUIRE_EQ(srt_getsockflag(socket, SRTO_MSS, &mss, &size), 0);
        REQUIRE_EQ(srt_close(socket), 0);
        REQUIRE_EQ(result, SRT_ERROR);
        REQUIRE_EQ(error, SRT_EINVPARAM);
        REQUIRE_EQ(after, before);
        REQUIRE_EQ(mss, small);
    }
}

TEST(srt_compat_session_authentication_is_explicit_and_preconnection_only)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    const auto socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    bool enabled = true;
    int size = sizeof(enabled);
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled, &size),
        0);
    REQUIRE(!enabled);
    enabled = true;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled,
                   sizeof(enabled)),
        0);
    const bool optional = false;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ENFORCEDENCRYPTION, &optional,
                   sizeof(optional)),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_RENDEZVOUS, &enabled, sizeof(enabled)),
        SRT_ERROR);
    REQUIRE_EQ(srt_close(socket), 0);
}

namespace {
void exercise_session_authentication_connections(bool acp1)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    for (bool asynchronous : {false, true}) {
        for (int mode : {1, 2}) {
#ifndef ENABLE_AEAD_API_PREVIEW
            if (mode == 2)
                continue;
#endif
            const auto listener = srt_create_socket();
            const auto caller = srt_create_socket();
            REQUIRE(listener != SRT_INVALID_SOCK && caller != SRT_INVALID_SOCK);
            for (const auto socket : {listener, caller}) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
                if (acp1) {
                    const bool required = true;
                    REQUIRE_EQ(
                        srt_setsockflag(socket, SRTO_ROBOTWEAX_ACP1_REQUIRED,
                            &required, sizeof(required)),
                        0);
                    bool active = true;
                    int active_size = sizeof(active);
                    REQUIRE_EQ(
                        srt_getsockflag(socket, SRTO_ROBOTWEAX_ACP1_ACTIVE,
                            &active, &active_size),
                        0);
                    REQUIRE(!active);
                }
#else
                (void)acp1;
#endif
                const bool enabled = true;
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH,
                               &enabled, sizeof(enabled)),
                    0);
                constexpr std::string_view secret = "public-session-auth-test";
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE,
                               secret.data(), static_cast<int>(secret.size())),
                    0);
#ifdef ENABLE_AEAD_API_PREVIEW
                if (acp1 && mode != 2) {
                    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CRYPTOMODE, &mode,
                                   sizeof(mode)),
                        SRT_ERROR);
                    continue;
                }
                REQUIRE_EQ(srt_setsockflag(
                               socket, SRTO_CRYPTOMODE, &mode, sizeof(mode)),
                    0);
#endif
                const int preannounce = 1, refresh = 8, timeout = 3000,
                          latency = 0;
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_KMPREANNOUNCE,
                               &preannounce, sizeof(preannounce)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_KMREFRESHRATE, &refresh,
                               sizeof(refresh)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_SNDTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
                REQUIRE_EQ(srt_setsockflag(
                               socket, SRTO_LATENCY, &latency, sizeof(latency)),
                    0);
            }
            if (acp1 && mode != 2) {
                REQUIRE_EQ(srt_close(caller), 0);
                REQUIRE_EQ(srt_close(listener), 0);
                continue;
            }
            sockaddr_in address {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                           sizeof(address)),
                0);
            int size = sizeof(address);
            REQUIRE_EQ(srt_getsockname(listener,
                           reinterpret_cast<sockaddr*>(&address), &size),
                0);
            REQUIRE_EQ(srt_listen(listener, 4), 0);
            if (asynchronous) {
                const bool synchronous = false;
                REQUIRE_EQ(srt_setsockflag(caller, SRTO_SNDSYN, &synchronous,
                               sizeof(synchronous)),
                    0);
            }
            const auto connected = srt_connect(
                caller, reinterpret_cast<sockaddr*>(&address), size);
            REQUIRE_EQ(connected, 0);
            const auto poll = srt_epoll_create();
            REQUIRE(poll >= 0);
            if (asynchronous) {
                const int output = SRT_EPOLL_OUT;
                REQUIRE_EQ(srt_epoll_add_usock(poll, caller, &output), 0);
                SRT_EPOLL_EVENT connected_event {};
                REQUIRE_EQ(srt_epoll_uwait(poll, &connected_event, 1, 3000), 1);
                REQUIRE_EQ(connected_event.events, SRT_EPOLL_OUT);
                REQUIRE_EQ(srt_epoll_remove_usock(poll, caller), 0);
                const bool synchronous = true;
                REQUIRE_EQ(srt_setsockflag(caller, SRTO_SNDSYN, &synchronous,
                               sizeof(synchronous)),
                    0);
            }
            const int events = SRT_EPOLL_IN;
            REQUIRE_EQ(srt_epoll_add_usock(poll, listener, &events), 0);
            SRT_EPOLL_EVENT ready {};
            REQUIRE_EQ(srt_epoll_uwait(poll, &ready, 1, 3000), 1);
            REQUIRE_EQ(srt_epoll_release(poll), 0);
            const auto accepted = srt_accept(listener, nullptr, nullptr);
            REQUIRE(accepted != SRT_INVALID_SOCK);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
            for (const auto socket : {caller, accepted}) {
                bool active = false;
                int active_size = sizeof(active);
                REQUIRE_EQ(srt_getsockflag(socket, SRTO_ROBOTWEAX_ACP1_ACTIVE,
                               &active, &active_size),
                    0);
                REQUIRE_EQ(active, acp1);
                if (acp1) {
                    REQUIRE_EQ(
                        srt_setsockflag(socket, SRTO_ROBOTWEAX_ACP1_REQUIRED,
                            &active, sizeof(active)),
                        SRT_ERROR);
                }
            }
#endif
            const bool disabled = false;
            REQUIRE_EQ(srt_setsockflag(caller, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &disabled, sizeof(disabled)),
                SRT_ERROR);
            for (int i = 0; i < 40; ++i) {
                for (const auto sender : {caller, accepted}) {
                    const auto receiver = sender == caller ? accepted : caller;
                    const char data = static_cast<char>(i + 1);
                    REQUIRE_EQ(srt_sendmsg(sender, &data, 1, -1, 0), 1);
                    std::array<char, 1500> received {};
                    REQUIRE_EQ(srt_recvmsg(receiver, received.data(),
                                   static_cast<int>(received.size())),
                        1);
                    REQUIRE_EQ(received[0], data);
                }
            }
            REQUIRE_EQ(srt_close(caller), 0);
            REQUIRE_EQ(srt_close(accepted), 0);
            REQUIRE_EQ(srt_close(listener), 0);
        }
    }
}

} // namespace
TEST(srt_compat_session_authentication_connects_and_rotates_in_both_directions)
{
    exercise_session_authentication_connections(false);
}
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
TEST(acp1_public_sockets_connect_and_rotate_ctr_gcm_sync_async)
{
    exercise_session_authentication_connections(true);
}
#endif

TEST(srt_compat_session_authentication_rejects_mode_mismatch_and_wrong_secret)
{
    ScopedSrtRuntime runtime;
    REQUIRE_EQ(runtime.startup_result, 0);
    for (int variant = 0; variant < 3; ++variant) {
        const auto listener = srt_create_socket();
        const auto caller = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK && caller != SRT_INVALID_SOCK);
        for (const auto socket : {listener, caller}) {
            const bool enabled = variant == 2
                || (variant == 0 ? socket == caller : socket == listener);
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &enabled, sizeof(enabled)),
                0);
            const std::string_view secret = variant == 2 && socket == listener
                ? "wrong-session-auth-test"
                : "public-session-auth-test";
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, secret.data(),
                           static_cast<int>(secret.size())),
                0);
            const int timeout = 500;
            REQUIRE_EQ(srt_setsockflag(
                           socket, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
                0);
        }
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
        REQUIRE_EQ(
            srt_connect(caller, reinterpret_cast<sockaddr*>(&address), size),
            SRT_ERROR);
        REQUIRE(srt_getsockstate(caller) != SRTS_CONNECTED);
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_close(caller), 0);
        REQUIRE_EQ(srt_close(listener), 0);
    }
}

using namespace robotweax::srt;
using namespace robotweax::srt::compat;
namespace {
struct DuplicateHandoff {
    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<DatagramChannel> listener_channel;
    std::condition_variable response_ready;
    std::size_t induction_responses = 0;
    // Diagnostics for the one hosted failure seen so far (macOS, "observed 2"):
    // every callback records the admitted handle and its time, so a repeat
    // tells whether the first admission failed before the duplicate was
    // admitted or whether two admissions both connected.
    std::array<SRTSOCKET, 4> callback_sockets {};
    std::array<std::chrono::steady_clock::time_point, 4> callback_at {};
    std::shared_ptr<HandshakeInbox> inbox;
    std::mutex mutex;
    HandshakeEnvelope conclusion;
    bool captured = false;
    std::atomic_size_t queued = 0;
    std::atomic_size_t callbacks = 0;
    ~DuplicateHandoff()
    {
        if (listener_channel)
            listener_channel->set_send_hook_for_testing(nullptr, nullptr);
        if (channel)
            channel->set_send_hook_for_testing(nullptr, nullptr);
    }
};
UdpIoResult capture_handoff_conclusion(
    std::span<const std::byte> bytes, IpEndpoint peer, void* context) noexcept
{
    auto& test = *static_cast<DuplicateHandoff*>(context);
    const auto decoded = decode_handshake_datagram(bytes);
    if (decoded
        && decoded.message.packet.request == HandshakeRequest::conclusion) {
        const auto local = test.channel->socket.local_endpoint();
        if (!local)
            return {.error = Error::io_error};
        std::lock_guard lock(test.mutex);
        test.conclusion = {.message = decoded.message,
            .control = decoded.control,
            .peer = local.endpoint};
        test.captured = true;
    }
    return test.channel->socket.send_to(bytes, peer);
}
UdpIoResult observe_handoff_response(
    std::span<const std::byte> bytes, IpEndpoint peer, void* context) noexcept
{
    auto& test = *static_cast<DuplicateHandoff*>(context);
    const auto result = test.listener_channel->socket.send_to(bytes, peer);
    const auto decoded = decode_handshake_datagram(bytes);
    if (decoded
        && decoded.message.packet.request == HandshakeRequest::induction) {
        std::lock_guard lock(test.mutex);
        ++test.induction_responses;
        test.response_ready.notify_all();
    }
    return result;
}
void require_single_handoff_callback(const DuplicateHandoff& test)
{
    const auto observed = test.callbacks.load();
    if (observed == 1U)
        return;
    std::string detail;
    for (std::size_t i = 0; i < std::min<std::size_t>(observed, 4U); ++i) {
        const auto socket = test.callback_sockets[i];
        const auto offset =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                test.callback_at[i] - test.callback_at[0])
                .count();
        detail += " [" + std::to_string(i) + "] socket "
            + std::to_string(socket) + " state "
            + std::to_string(static_cast<int>(srt_getsockstate(socket)))
            + " at +" + std::to_string(offset) + " ms";
    }
    throw std::runtime_error("expected one listener callback; observed "
        + std::to_string(observed) + detail);
}
int queue_handoff_duplicates(
    void* context, SRTSOCKET accepted, int, const sockaddr*, const char*)
{
    auto& test = *static_cast<DuplicateHandoff*>(context);
    std::lock_guard lock(test.mutex);
    if (!test.captured)
        return -1;
    const auto index = test.callbacks.load();
    if (index < test.callback_sockets.size()) {
        test.callback_sockets[index] = accepted;
        test.callback_at[index] = std::chrono::steady_clock::now();
    }
    if (++test.callbacks != 1U)
        return 0;
    // Queue the real, cookie-valid conclusion after admission, before the
    // setup route is installed. Only the first admission gets this burst.
    for (std::size_t i = 0; i < 4096; ++i) {
        if (!test.inbox->push(test.conclusion))
            break;
        ++test.queued;
    }
    return 0;
}
void exercise_duplicate_handoff(bool late_duplicate)
{
    DuplicateHandoff duplicates;
    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        SRTSOCKET listener = SRT_INVALID_SOCK, caller = SRT_INVALID_SOCK,
                  accepted = SRT_INVALID_SOCK;
        ~Cleanup()
        {
            for (auto socket : {caller, accepted, listener})
                if (socket != SRT_INVALID_SOCK)
                    (void)srt_close(socket);
            (void)srt_cleanup();
        }
    } cleanup;
    cleanup.listener = srt_create_socket();
    cleanup.caller = srt_create_socket();
    REQUIRE(cleanup.listener != SRT_INVALID_SOCK);
    REQUIRE(cleanup.caller != SRT_INVALID_SOCK);
    constexpr int timeout = 2000;
    constexpr bool disabled = false;
    for (auto socket : {cleanup.listener, cleanup.caller}) {
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_TSBPDMODE, &disabled, sizeof(disabled)),
            0);
    }
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(
        srt_bind(cleanup.listener, reinterpret_cast<const sockaddr*>(&address),
            sizeof(address)),
        0);
    REQUIRE_EQ(srt_listen_callback(
                   cleanup.listener, queue_handoff_duplicates, &duplicates),
        0);
    REQUIRE_EQ(srt_listen(cleanup.listener, 4096), 0);
    auto listener = SocketRegistry::instance().find(cleanup.listener);
    {
        std::lock_guard lock(listener->mutex);
        duplicates.inbox = listener->listener_inbox;
    }
    REQUIRE(duplicates.inbox != nullptr);
    int length = sizeof(address);
    REQUIRE_EQ(srt_getsockname(cleanup.listener,
                   reinterpret_cast<sockaddr*>(&address), &length),
        0);
    sockaddr_in caller_address {};
    caller_address.sin_family = AF_INET;
    caller_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(cleanup.caller,
                   reinterpret_cast<const sockaddr*>(&caller_address),
                   sizeof(caller_address)),
        0);
    auto caller = SocketRegistry::instance().find(cleanup.caller);
    {
        std::lock_guard lock(caller->mutex);
        duplicates.channel = caller->channel;
    }
    duplicates.channel->set_send_hook_for_testing(
        capture_handoff_conclusion, &duplicates);
    const auto connected = srt_connect(cleanup.caller,
        reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    REQUIRE_EQ(duplicates.queued.load(), 4096U);
    REQUIRE_EQ(connected, 0);
    require_single_handoff_callback(duplicates);
    cleanup.accepted = srt_accept(cleanup.listener, nullptr, nullptr);
    REQUIRE(cleanup.accepted != SRT_INVALID_SOCK);
    if (late_duplicate) {
        {
            std::lock_guard lock(listener->mutex);
            duplicates.listener_channel = listener->channel;
        }
        duplicates.listener_channel->set_send_hook_for_testing(
            observe_handoff_response, &duplicates);
        HandshakeEnvelope conclusion;
        {
            std::lock_guard lock(duplicates.mutex);
            conclusion = duplicates.conclusion;
        }
        // Model dispatch selecting the listener route before setup registration,
        // then publishing its envelope after the setup inbox extraction.
        // A following induction acts as a FIFO barrier: its response proves
        // the duplicate admission completed and the listener was rearmed.
        HandshakeEnvelope barrier;
        barrier.peer = conclusion.peer;
        barrier.message.packet = conclusion.message.packet;
        barrier.message.packet.version = handshake_version_4;
        barrier.message.packet.request = HandshakeRequest::induction;
        barrier.message.packet.syn_cookie = 0;
        barrier.message.packet.encryption_field = 0;
        barrier.message.packet.extension_field = 0;
        for (std::size_t iteration = 1; iteration <= 2; ++iteration) {
            REQUIRE(duplicates.inbox->push(conclusion));
            REQUIRE(duplicates.inbox->push(barrier));
            std::unique_lock lock(duplicates.mutex);
            const bool drained = duplicates.response_ready.wait_for(
                lock, std::chrono::seconds {2}, [&] {
                    return duplicates.induction_responses >= iteration;
                });
            require_single_handoff_callback(duplicates);
            REQUIRE(drained);
        }
        REQUIRE_EQ(srt_setsockflag(cleanup.listener, SRTO_RCVSYN, &disabled,
                       sizeof(disabled)),
            0);
        REQUIRE_EQ(
            srt_accept(cleanup.listener, nullptr, nullptr), SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    }
    constexpr std::array payload {'h', 'a', 'n', 'd', 'o', 'f', 'f'};
    REQUIRE_EQ(
        srt_sendmsg(cleanup.caller, payload.data(), payload.size(), -1, 1),
        static_cast<int>(payload.size()));
    std::array<char, SRT_LIVE_DEF_PLSIZE> received {};
    REQUIRE_EQ(srt_recvmsg(cleanup.accepted, received.data(), received.size()),
        static_cast<int>(payload.size()));
    REQUIRE(std::equal(payload.begin(), payload.end(), received.begin()));
}

}
TEST(srt_compat_listener_handoff_survives_full_duplicate_inbox)
{
    exercise_duplicate_handoff(false);
}
TEST(srt_compat_listener_handoff_replays_late_queued_duplicate)
{
    exercise_duplicate_handoff(true);
}

TEST(compat_rtt_metadata_rejects_invalid_buffers_and_handles_without_writes)
{
    REQUIRE_EQ(srt_startup(), 0);
    const auto socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    ROBOTWEAX_SRT_RTTDATA_V1 data {};
    data.struct_size = sizeof(data);
    data.abi_version = ROBOTWEAX_SRT_RTTDATA_VERSION;
    data.flags = 0xdeadU;
    const auto before = data;
    REQUIRE_EQ(
        robotweax_srt_rtt_data_v1(socket, &data, sizeof(data) - 1), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(std::memcmp(&data, &before, sizeof(data)), 0);
    data.abi_version = 2;
    REQUIRE_EQ(
        robotweax_srt_rtt_data_v1(socket, &data, sizeof(data)), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    data = before;
    REQUIRE_EQ(
        robotweax_srt_rtt_data_v1(socket, nullptr, sizeof(data)), SRT_ERROR);
    REQUIRE_EQ(
        robotweax_srt_rtt_data_v1(socket, &data, sizeof(data)), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOCONN);
    REQUIRE_EQ(std::memcmp(&data, &before, sizeof(data)), 0);
    const auto group = srt_create_group(SRT_GTYPE_BACKUP);
    REQUIRE_EQ(
        robotweax_srt_rtt_data_v1(group, &data, sizeof(data)), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_close(group), 0);
    // Deterministic runtime fixture: tests the public getter and lifecycle
    // without network or wall-clock timing assumptions.
    std::uint64_t now = 1'000;
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    const auto peer = robotweax::srt::IpEndpoint::loopback(9'022);
    auto runtime = std::make_shared<robotweax::srt::compat::ConnectionRuntime>(
        robotweax::srt::compat::ConnectionRuntime::Configuration {
            .channel =
                std::make_shared<robotweax::srt::compat::DatagramChannel>(),
            .peer = peer,
            .peer_socket_id = 77,
            .initial_sequence = robotweax::srt::SequenceNumber {900},
            .origin = robotweax::srt::compat::ConnectionRuntime::Clock::now(),
            .now_function =
                [](void* context) noexcept {
                    return *static_cast<std::uint64_t*>(context);
                },
            .now_context = &now});
    {
        std::lock_guard lock(record->mutex);
        record->runtime = runtime;
        record->state = SRTS_CONNECTED;
    }
    struct Larger {
        ROBOTWEAX_SRT_RTTDATA_V1 data;
        std::uint64_t tail;
    } larger {before, 0x12345678U};
    larger.data.struct_size = sizeof(larger);
    REQUIRE_EQ(
        robotweax_srt_rtt_data_v1(socket, &larger.data, sizeof(larger)), 0);
    REQUIRE_EQ(larger.tail, 0x12345678U);
    REQUIRE_EQ(larger.data.flags, 0U);
    REQUIRE_EQ(larger.data.peer_estimate_age_microseconds,
        ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE);
    std::array<std::byte, 64> storage {};
    const auto encoded = robotweax::srt::encode_acknowledgement_payload(
        {.kind = robotweax::srt::AcknowledgementKind::full,
            .acknowledgement_number = 1,
            .next_sequence = robotweax::srt::SequenceNumber {900},
            .round_trip_time_microseconds = 40'000,
            .round_trip_time_variance_microseconds = 5'000},
        storage);
    REQUIRE(encoded);
    runtime->process_packet(
        {.kind = robotweax::srt::PacketKind::control,
            .control = {.type = robotweax::srt::ControlType::acknowledgement,
                .type_specific = 1},
            .payload = std::span {storage}.first(encoded.bytes_written)},
        peer);
    data = before;
    REQUIRE_EQ(robotweax_srt_rtt_data_v1(socket, &data, sizeof(data)), 0);
    REQUIRE_EQ(data.flags,
        ROBOTWEAX_SRT_RTT_OBSERVED | ROBOTWEAX_SRT_RTT_PEER_ESTIMATE);
    REQUIRE_EQ(data.peer_estimate_age_microseconds, 0U);
    runtime->mark_broken(0);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_BROKEN;
    }
    now = 3'000;
    REQUIRE_EQ(robotweax_srt_rtt_data_v1(socket, &data, sizeof(data)), 0);
    REQUIRE_EQ(data.peer_estimate_age_microseconds, 2'000U);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(
        robotweax_srt_rtt_data_v1(socket, &data, sizeof(data)), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(srt_cleanup(), 0);
}

namespace {

// Connect a socket with its configured options to a runtime whose
// datagrams are accepted locally.
void attach_livecc_send_test_runtime(SRTSOCKET socket)
{
    const auto channel =
        std::make_shared<robotweax::srt::compat::DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, robotweax::srt::IpEndpoint,
            void*) noexcept {
            return robotweax::srt::UdpIoResult {
                .bytes_transferred = bytes.size()};
        },
        nullptr);
    const bool blocking = false;
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_SNDSYN, &blocking, sizeof(blocking)), 0);
    const linger disable_linger {0, 0};
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_LINGER, &disable_linger,
                   sizeof(disable_linger)),
        0);
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    REQUIRE(record != nullptr);
    std::lock_guard lock(record->mutex);
    auto runtime = std::make_shared<robotweax::srt::compat::ConnectionRuntime>(
        robotweax::srt::compat::ConnectionRuntime::Configuration {
            .channel = channel,
            .peer = robotweax::srt::IpEndpoint::loopback(9'000),
            .peer_socket_id = 77,
            .initial_sequence = robotweax::srt::SequenceNumber {1'000},
            .peer_initial_sequence = robotweax::srt::SequenceNumber {1'000},
            .has_distinct_peer_initial_sequence = true,
            .options = record->native_options,
            .origin = robotweax::srt::compat::ConnectionRuntime::Clock::now(),
        });
    record->state = SRTS_CONNECTED;
    record->channel = channel;
    record->runtime = std::move(runtime);
}

} // namespace

TEST(srt_compat_livecc_rejects_oversize_send_with_tsbpd_off)
{
    REQUIRE_EQ(srt_startup(), 0);
    std::array<char, SRT_LIVE_DEF_PLSIZE + 1> message {};

    // Haivision's LiveCC bounds a message to one packet in either TSBPD mode.
    for (const bool tsbpd : {true, false}) {
        const SRTSOCKET live = srt_create_socket();
        REQUIRE(live != SRT_INVALID_SOCK);
        REQUIRE_EQ(
            srt_setsockflag(live, SRTO_TSBPDMODE, &tsbpd, sizeof(tsbpd)), 0);
        attach_livecc_send_test_runtime(live);
        REQUIRE_EQ(srt_sendmsg(live, message.data(),
                       static_cast<int>(message.size()), -1, 0),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        REQUIRE_EQ(
            srt_sendmsg(live, message.data(), SRT_LIVE_DEF_PLSIZE, -1, 0),
            SRT_LIVE_DEF_PLSIZE);
        REQUIRE_EQ(srt_close(live), 0);
    }

    // FileCC message mode still splits a larger message into packets.
    const SRTSOCKET file = srt_create_socket();
    REQUIRE(file != SRT_INVALID_SOCK);
    const int file_type = SRTT_FILE;
    const bool message_api = true;
    REQUIRE_EQ(
        srt_setsockflag(file, SRTO_TRANSTYPE, &file_type, sizeof(file_type)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   file, SRTO_MESSAGEAPI, &message_api, sizeof(message_api)),
        0);
    attach_livecc_send_test_runtime(file);
    REQUIRE_EQ(srt_sendmsg(file, message.data(),
                   static_cast<int>(message.size()), -1, 0),
        static_cast<int>(message.size()));
    REQUIRE_EQ(srt_close(file), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_livecc_zero_payload_size_follows_the_mss)
{
    REQUIRE_EQ(srt_startup(), 0);
    const bool tsbpd = false;
    const int automatic = 0;
    for (const int mss : {1'500, 1'400}) {
        const SRTSOCKET socket = srt_create_socket();
        REQUIRE(socket != SRT_INVALID_SOCK);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_TSBPDMODE, &tsbpd, sizeof(tsbpd)), 0);
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_PAYLOADSIZE, &automatic, sizeof(automatic)),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_MSS, &mss, sizeof(mss)), 0);
        int payload = -1;
        int option_size = sizeof(payload);
        REQUIRE_EQ(
            srt_getsockflag(socket, SRTO_PAYLOADSIZE, &payload, &option_size),
            0);
        REQUIRE_EQ(payload, 0);

        attach_livecc_send_test_runtime(socket);
        const int limit =
            mss - static_cast<int>(robotweax::srt::ipv4_srt_packet_overhead);
        REQUIRE_EQ(
            srt_getsockflag(socket, SRTO_PAYLOADSIZE, &payload, &option_size),
            0);
        REQUIRE_EQ(payload, limit);
        std::array<char, SRT_LIVE_MAX_PLSIZE + 1> message {};
        REQUIRE_EQ(
            srt_sendmsg(socket, message.data(), limit + 1, -1, 0), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
        REQUIRE_EQ(srt_sendmsg(socket, message.data(), limit, -1, 0), limit);
        REQUIRE_EQ(srt_close(socket), 0);
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_compat_explicit_livecc_caps_file_profile_messages)
{
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    const int file = SRTT_FILE;
    const bool message_api = true;
    const int limit = 1'200;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_TRANSTYPE, &file, sizeof(file)), 0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CONGESTION, "live", 4), 0);
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_MESSAGEAPI, &message_api, sizeof(message_api)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_PAYLOADSIZE, &limit, sizeof(limit)), 0);

    attach_livecc_send_test_runtime(socket);
    std::array<char, limit + 1> message {};
    REQUIRE_EQ(
        srt_sendmsg(socket, message.data(), limit + 1, -1, 0), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALMSGAPI);
    REQUIRE_EQ(srt_sendmsg(socket, message.data(), limit, -1, 0), limit);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}
