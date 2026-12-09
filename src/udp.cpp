#if defined(__APPLE__) && !defined(__APPLE_USE_RFC_3542)
#define __APPLE_USE_RFC_3542 1
#endif

#include "robotweax/srt/udp.hpp"
#include "udp_buffer_policy.hpp"
#include "udp_receive_batch.hpp"
#include "local_endpoint_probe.hpp"

#include "compat/platform_networking.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstring>
#include <new>
#include <utility>

#if defined(_WIN32)
#  if !defined(NOMINMAX)
#    define NOMINMAX
#  endif
#  if !defined(WIN32_LEAN_AND_MEAN)
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#include <mstcpip.h>
#if !defined(SIO_UDP_CONNRESET)
// Documented Winsock control code; some SDK header sets do not expose it.
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#else
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif
#  include <arpa/inet.h>
#  include <fcntl.h>
#  if defined(__linux__)
#    include <net/if.h>
#  endif
#  include <netinet/in.h>
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
#endif

namespace robotweax::srt {
namespace {

#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
// UDP_SEGMENT (Linux 4.18). Its defining header, <linux/udp.h>, conflicts
// with <netinet/udp.h> on some C libraries, so the value is stated here.
constexpr int udp_segment_option = 103;
// How long a destination uses fallback after a segmentation refusal.
constexpr std::int64_t segmentation_pause_ns = 60'000'000'000;

[[nodiscard]] std::int64_t steady_now_ns() noexcept
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch())
        .count();
}
#endif

#if defined(__linux__)
static_assert(maximum_network_device_name_size == IFNAMSIZ,
    "The compatible SO_BINDTODEVICE ABI requires IFNAMSIZ bytes");
#endif

#if defined(_WIN32)
using NativeSocket = SOCKET;
using SocketLength = int;
constexpr NativeSocket invalid_socket = INVALID_SOCKET;
constexpr int invalid_socket_type_error = WSAEPROTOTYPE;
constexpr int invalid_address_family_error = WSAEAFNOSUPPORT;
constexpr int connected_socket_error = WSAEISCONN;
constexpr int invalid_socket_argument_error = WSAEINVAL;

[[nodiscard]] int last_socket_error() noexcept { return WSAGetLastError(); }
[[nodiscard]] bool is_would_block(int error) noexcept { return error == WSAEWOULDBLOCK; }
void close_socket(NativeSocket socket) noexcept { (void)closesocket(socket); }

[[nodiscard]] bool make_nonblocking(NativeSocket socket) noexcept
{
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
}

// Winsock reports an ICMP Port Unreachable drawn by an earlier sendto() as
// WSAECONNRESET on the next recvfrom() of an unconnected UDP socket. One
// vanished peer must not surface as a failure of the shared socket.
void suppress_connection_reset_reports(NativeSocket socket) noexcept
{
    BOOL enabled = FALSE;
    DWORD returned = 0;
    (void)WSAIoctl(socket, SIO_UDP_CONNRESET, &enabled, sizeof(enabled),
        nullptr, 0, &returned, nullptr, nullptr);
}

[[nodiscard]] bool is_transient_receive_system_error(int error) noexcept
{
    // Route and provider resource failures can clear while the same
    // unconnected socket continues serving other peers.
    return error == WSAEINTR || error == WSAENOBUFS || error == WSAECONNRESET
        || error == WSAENETRESET || error == WSAECONNREFUSED
        || error == WSAETIMEDOUT || error == WSAEHOSTUNREACH
        || error == WSAENETUNREACH || error == WSAENETDOWN;
}

[[nodiscard]] bool is_transient_send_system_error(int error) noexcept
{
    return error == WSAEWOULDBLOCK || error == WSAEINTR || error == WSAENOBUFS
        || error == WSAEHOSTUNREACH || error == WSAENETUNREACH
        || error == WSAENETDOWN || error == WSAECONNRESET
        || error == WSAENETRESET || error == WSAECONNREFUSED
        || error == WSAEADDRNOTAVAIL;
}

[[nodiscard]] bool is_not_connected_error(int error) noexcept
{
    return error == WSAENOTCONN;
}
#else
using NativeSocket = int;
using SocketLength = socklen_t;
constexpr NativeSocket invalid_socket = -1;
constexpr int invalid_socket_type_error = EPROTOTYPE;
constexpr int invalid_address_family_error = EAFNOSUPPORT;
constexpr int connected_socket_error = EISCONN;
constexpr int invalid_socket_argument_error = EINVAL;

[[nodiscard]] int last_socket_error() noexcept { return errno; }
[[nodiscard]] bool is_would_block(int error) noexcept
{
    return error == EAGAIN || error == EWOULDBLOCK;
}
void close_socket(NativeSocket socket) noexcept { (void)::close(socket); }
[[nodiscard]] bool make_nonblocking(NativeSocket socket) noexcept
{
    const int flags = fcntl(socket, F_GETFL, 0);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
}

void suppress_connection_reset_reports(NativeSocket) noexcept { }

[[nodiscard]] bool is_transient_receive_system_error(int error) noexcept
{
    // ICMP errors are queued against the socket only for connected UDP
    // sockets, but a caller may hand in one through acquire_native().
    return error == EINTR || error == ECONNREFUSED || error == EHOSTUNREACH
        || error == ENETUNREACH;
}

[[nodiscard]] bool is_transient_send_system_error(int error) noexcept
{
    return is_would_block(error) || error == EINTR || error == ENOBUFS
        || error == EHOSTUNREACH || error == ENETUNREACH || error == ENETDOWN
        || error == ECONNREFUSED || error == EPERM || error == ENOMEM
        || error == EADDRNOTAVAIL
#if defined(EHOSTDOWN)
        || error == EHOSTDOWN
#endif
        ;
}

[[nodiscard]] bool is_not_connected_error(int error) noexcept
{
    return error == ENOTCONN;
}
#endif

[[nodiscard]] NativeSocket to_native(std::uintptr_t value) noexcept
{
    return static_cast<NativeSocket>(value);
}

struct SocketAddress {
    sockaddr_storage value{};
    SocketLength size = 0;
};

[[nodiscard]] SocketAddress to_sockaddr(IpEndpoint endpoint) noexcept
{
    SocketAddress result;
    if (endpoint.is_ipv6()) {
        sockaddr_in6 address{};
#if defined(__APPLE__)
        address.sin6_len = static_cast<std::uint8_t>(sizeof(address));
#endif
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(endpoint.port);
        address.sin6_scope_id = endpoint.scope_id;
        std::copy(endpoint.address.begin(), endpoint.address.end(),
            address.sin6_addr.s6_addr);
        std::memcpy(&result.value, &address, sizeof(address));
        result.size = static_cast<SocketLength>(sizeof(address));
        return result;
    }

    sockaddr_in address{};
#if defined(__APPLE__)
    address.sin_len = static_cast<std::uint8_t>(sizeof(address));
#endif
    address.sin_family = AF_INET;
    address.sin_port = htons(endpoint.port);
    const std::uint32_t host_address =
        (static_cast<std::uint32_t>(endpoint.address[0]) << 24U)
        | (static_cast<std::uint32_t>(endpoint.address[1]) << 16U)
        | (static_cast<std::uint32_t>(endpoint.address[2]) << 8U)
        | static_cast<std::uint32_t>(endpoint.address[3]);
    address.sin_addr.s_addr = htonl(host_address);
    std::memcpy(&result.value, &address, sizeof(address));
    result.size = static_cast<SocketLength>(sizeof(address));
    return result;
}

[[nodiscard]] IpEndpoint from_sockaddr(
    const sockaddr_storage& storage) noexcept
{
    if (storage.ss_family == AF_INET6) {
        const auto& address =
            reinterpret_cast<const sockaddr_in6&>(storage);
        IpEndpoint endpoint = IpEndpoint::ipv6_any(
            ntohs(address.sin6_port), address.sin6_scope_id);
        std::copy(std::begin(address.sin6_addr.s6_addr),
            std::end(address.sin6_addr.s6_addr),
            endpoint.address.begin());
        return endpoint;
    }

    const auto& address =
        reinterpret_cast<const sockaddr_in&>(storage);
    const std::uint32_t host_address = ntohl(address.sin_addr.s_addr);
    return {
        .address = {
            static_cast<std::uint8_t>((host_address >> 24U) & 0xffU),
            static_cast<std::uint8_t>((host_address >> 16U) & 0xffU),
            static_cast<std::uint8_t>((host_address >> 8U) & 0xffU),
            static_cast<std::uint8_t>(host_address & 0xffU),
        },
        .port = ntohs(address.sin_port),
    };
}

} // namespace

#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
struct UdpSocket::SegmentationCooldowns {
    struct Entry {
        IpEndpoint destination {};
        std::int64_t retry_at_ns = std::numeric_limits<std::int64_t>::min();
        std::size_t minimum_segment = 0;
    };
    // Keep memory independent of how many destinations use the channel.
    std::array<Entry, 8> entries {};

    [[nodiscard]] bool paused(IpEndpoint destination, std::size_t segment,
        std::int64_t now_ns) const noexcept
    {
        return std::any_of(
            entries.begin(), entries.end(), [&](const Entry& entry) {
                return entry.retry_at_ns > now_ns
                    && entry.destination == destination
                    && segment >= entry.minimum_segment;
            });
    }

    void pause(IpEndpoint destination, std::size_t minimum_segment,
        std::int64_t now_ns) noexcept
    {
        auto entry = std::find_if(
            entries.begin(), entries.end(), [&](const Entry& candidate) {
                return candidate.destination == destination;
            });
        if (entry == entries.end()) {
            entry = std::min_element(entries.begin(), entries.end(),
                [](const Entry& left, const Entry& right) {
                    return left.retry_at_ns < right.retry_at_ns;
                });
        }
        *entry = {destination, now_ns + segmentation_pause_ns, minimum_segment};
    }
};
#endif

UdpSocket::UdpSocket(UnopenedTag) noexcept { }

UdpSocket::UdpSocket() noexcept
    : UdpSocket(IpAddressFamily::ipv4)
{
}

UdpSocket::UdpSocket(IpAddressFamily family) noexcept
    : family_(family)
{
    const int startup_error = compat::initialize_platform_networking();
    if (startup_error != 0) {
        open_system_error_ = startup_error;
        return;
    }
    const int native_family =
        family == IpAddressFamily::ipv4 ? AF_INET : AF_INET6;
    const NativeSocket socket =
        ::socket(native_family, SOCK_DGRAM, IPPROTO_UDP);
    if (socket == invalid_socket) {
        open_system_error_ = last_socket_error();
        return;
    }
    if (!make_nonblocking(socket)) {
        open_system_error_ = last_socket_error();
        close_socket(socket);
        return;
    }
    suppress_connection_reset_reports(socket);
    native_ = static_cast<std::uintptr_t>(socket);
}

UdpSocket UdpSocket::acquire_native(
    std::uintptr_t native_socket) noexcept
{
    UdpSocket acquired{UnopenedTag{}};
    const int startup_error = compat::initialize_platform_networking();
    if (startup_error != 0) {
        acquired.open_system_error_ = startup_error;
        return acquired;
    }

    const NativeSocket socket = to_native(native_socket);
    if (socket == invalid_socket) {
#if defined(_WIN32)
        acquired.open_system_error_ = WSAENOTSOCK;
#else
        acquired.open_system_error_ = EBADF;
#endif
        return acquired;
    }

    int type = 0;
    SocketLength type_size =
        static_cast<SocketLength>(sizeof(type));
#if defined(_WIN32)
    const int type_result = ::getsockopt(socket, SOL_SOCKET, SO_TYPE,
        reinterpret_cast<char*>(&type), &type_size);
#else
    const int type_result = ::getsockopt(
        socket, SOL_SOCKET, SO_TYPE, &type, &type_size);
#endif
    if (type_result != 0 || type != SOCK_DGRAM) {
        acquired.open_system_error_ =
            type_result == 0
            ? invalid_socket_type_error
            : last_socket_error();
        return acquired;
    }

    sockaddr_storage local{};
    SocketLength local_size =
        static_cast<SocketLength>(sizeof(local));
    if (::getsockname(socket,
            reinterpret_cast<sockaddr*>(&local),
            &local_size)
        != 0) {
        acquired.open_system_error_ =
            last_socket_error();
        return acquired;
    }
    const bool ipv4 = local.ss_family == AF_INET
        && local_size >= static_cast<SocketLength>(sizeof(sockaddr_in));
    const bool ipv6 = local.ss_family == AF_INET6
        && local_size >= static_cast<SocketLength>(sizeof(sockaddr_in6));
    const bool has_port = ipv4
        ? reinterpret_cast<const sockaddr_in*>(&local)->sin_port != 0
        : ipv6
        && reinterpret_cast<const sockaddr_in6*>(&local)->sin6_port != 0;
    if ((!ipv4 && !ipv6) || !has_port) {
        acquired.open_system_error_ =
            !ipv4 && !ipv6
            ? invalid_address_family_error
            : invalid_socket_argument_error;
        return acquired;
    }

    sockaddr_storage peer{};
    SocketLength peer_size =
        static_cast<SocketLength>(sizeof(peer));
    if (::getpeername(socket,
            reinterpret_cast<sockaddr*>(&peer),
            &peer_size)
        == 0) {
        acquired.open_system_error_ =
            connected_socket_error;
        return acquired;
    }
    const int peer_error = last_socket_error();
    if (!is_not_connected_error(peer_error)) {
        acquired.open_system_error_ = peer_error;
        return acquired;
    }

    if (!make_nonblocking(socket)) {
        acquired.open_system_error_ = last_socket_error();
        return acquired;
    }
    suppress_connection_reset_reports(socket);
    acquired.native_ = native_socket;
    acquired.family_ = ipv4
        ? IpAddressFamily::ipv4
        : IpAddressFamily::ipv6;
    return acquired;
}

UdpSocket::~UdpSocket() { close(); }

UdpSocket::UdpSocket(UdpSocket&& other) noexcept
    : native_(std::exchange(other.native_, invalid_native))
    , open_system_error_(std::exchange(other.open_system_error_, 0))
    , last_system_error_(std::exchange(other.last_system_error_, 0))
    , family_(std::exchange(other.family_, IpAddressFamily::ipv4))
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
    , segmentation_cooldowns_(std::move(other.segmentation_cooldowns_))
#endif
{
}

UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept
{
    if (this != &other) {
        close();
        native_ = std::exchange(other.native_, invalid_native);
        open_system_error_ = std::exchange(other.open_system_error_, 0);
        last_system_error_ = std::exchange(other.last_system_error_, 0);
        family_ = std::exchange(
            other.family_, IpAddressFamily::ipv4);
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
        segmentation_cooldowns_ = std::move(other.segmentation_cooldowns_);
#endif
    }
    return *this;
}

bool UdpSocket::valid() const noexcept { return native_ != invalid_native; }

std::uintptr_t UdpSocket::release_native() noexcept
{
    return std::exchange(native_, invalid_native);
}

void UdpSocket::close() noexcept
{
    if (valid()) {
        close_socket(to_native(native_));
        native_ = invalid_native;
    }
}

Error UdpSocket::set_send_buffer_size(std::int32_t bytes) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (bytes <= 0) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    const int error = detail::configure_udp_buffer(
        bytes, detail::UdpBufferKind::send,
#if defined(_WIN32)
        {false, WSAENOBUFS, WSAEINVAL},
#elif defined(__linux__)
        {true, ENOBUFS, EINVAL},
#else
        {false, ENOBUFS, EINVAL},
#endif
        [&](std::int32_t value) {
            return ::setsockopt(to_native(native_), SOL_SOCKET, SO_SNDBUF,
#if defined(_WIN32)
                       reinterpret_cast<const char*>(&value),
#else
                       &value,
#endif
                       sizeof(value))
                    == 0
                ? 0
                : last_socket_error();
        },
        [&](std::int32_t& value) {
            SocketLength size = sizeof(value);
            return ::getsockopt(to_native(native_), SOL_SOCKET, SO_SNDBUF,
#if defined(_WIN32)
                       reinterpret_cast<char*>(&value),
#else
                       &value,
#endif
                       &size)
                    == 0
                ? 0
                : last_socket_error();
        });
    last_system_error_ = error;
    return error == 0 ? Error::none : Error::io_error;
}

Error UdpSocket::set_receive_buffer_size(std::int32_t bytes) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (bytes <= 0) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    const int error = detail::configure_udp_buffer(
        bytes, detail::UdpBufferKind::receive,
#if defined(_WIN32)
        {false, WSAENOBUFS, WSAEINVAL},
#elif defined(__linux__)
        {true, ENOBUFS, EINVAL},
#else
        {false, ENOBUFS, EINVAL},
#endif
        [&](std::int32_t value) {
            return ::setsockopt(to_native(native_), SOL_SOCKET, SO_RCVBUF,
#if defined(_WIN32)
                       reinterpret_cast<const char*>(&value),
#else
                       &value,
#endif
                       sizeof(value))
                    == 0
                ? 0
                : last_socket_error();
        },
        [&](std::int32_t& value) {
            SocketLength size = sizeof(value);
            return ::getsockopt(to_native(native_), SOL_SOCKET, SO_RCVBUF,
#if defined(_WIN32)
                       reinterpret_cast<char*>(&value),
#else
                       &value,
#endif
                       &size)
                    == 0
                ? 0
                : last_socket_error();
        });
    last_system_error_ = error;
    return error == 0 ? Error::none : Error::io_error;
}

Error UdpSocket::set_ipv6_only(bool enabled) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (family_ != IpAddressFamily::ipv6) {
        last_system_error_ = invalid_address_family_error;
        return Error::invalid_state;
    }
    const int value = enabled ? 1 : 0;
#if defined(_WIN32)
    const int result = ::setsockopt(to_native(native_), IPPROTO_IPV6,
        IPV6_V6ONLY, reinterpret_cast<const char*>(&value),
        static_cast<int>(sizeof(value)));
#else
    const int result = ::setsockopt(to_native(native_), IPPROTO_IPV6,
        IPV6_V6ONLY, &value, static_cast<SocketLength>(sizeof(value)));
#endif
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

UdpIntegerOptionResult UdpSocket::ipv6_only() const noexcept
{
    if (!valid()) {
        return {
            .error = Error::io_error,
            .value = -1,
            .system_error = open_system_error_,
        };
    }
    if (family_ != IpAddressFamily::ipv6) {
        return {
            .error = Error::invalid_state,
            .value = -1,
            .system_error = invalid_address_family_error,
        };
    }
    int value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
#if defined(_WIN32)
    const int result = ::getsockopt(to_native(native_), IPPROTO_IPV6,
        IPV6_V6ONLY, reinterpret_cast<char*>(&value), &size);
#else
    const int result = ::getsockopt(to_native(native_), IPPROTO_IPV6,
        IPV6_V6ONLY, &value, &size);
#endif
    if (result != 0) {
        return {
            .error = Error::io_error,
            .value = -1,
            .system_error = last_socket_error(),
        };
    }
    return {.value = value != 0 ? 1 : 0};
}

Error UdpSocket::set_ip_time_to_live(std::int32_t value) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (value < 1 || value > 255) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    const int level = family_ == IpAddressFamily::ipv4
        ? IPPROTO_IP : IPPROTO_IPV6;
    const int option = family_ == IpAddressFamily::ipv4
        ? IP_TTL : IPV6_UNICAST_HOPS;
#if defined(_WIN32)
    const int result = ::setsockopt(to_native(native_), level, option,
        reinterpret_cast<const char*>(&value),
        static_cast<int>(sizeof(value)));
#else
    const int result = ::setsockopt(to_native(native_), level, option,
        &value, static_cast<SocketLength>(sizeof(value)));
#endif
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

UdpIntegerOptionResult UdpSocket::ip_time_to_live() const noexcept
{
    if (!valid()) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    int value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
    const int level = family_ == IpAddressFamily::ipv4
        ? IPPROTO_IP : IPPROTO_IPV6;
    const int option = family_ == IpAddressFamily::ipv4
        ? IP_TTL : IPV6_UNICAST_HOPS;
#if defined(_WIN32)
    const int result = ::getsockopt(to_native(native_), level, option,
        reinterpret_cast<char*>(&value), &size);
#else
    const int result = ::getsockopt(to_native(native_), level, option,
        &value, &size);
#endif
    if (result != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    return {.value = value};
}

Error UdpSocket::set_ip_type_of_service(std::int32_t value) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (value < 0 || value > 255) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
#if defined(_WIN32)
    if (family_ == IpAddressFamily::ipv6) {
        last_system_error_ = 0;
        return Error::unsupported;
    }
#endif
    const int level = family_ == IpAddressFamily::ipv4
        ? IPPROTO_IP : IPPROTO_IPV6;
    const int option = family_ == IpAddressFamily::ipv4
        ? IP_TOS : IPV6_TCLASS;
#if defined(_WIN32)
    const int result = ::setsockopt(to_native(native_), level, option,
        reinterpret_cast<const char*>(&value),
        static_cast<int>(sizeof(value)));
#else
    const int result = ::setsockopt(to_native(native_), level, option,
        &value, static_cast<SocketLength>(sizeof(value)));
#endif
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

UdpIntegerOptionResult UdpSocket::ip_type_of_service() const noexcept
{
    if (!valid()) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
#if defined(_WIN32)
    if (family_ == IpAddressFamily::ipv6) {
        return {.error = Error::unsupported};
    }
#endif
    int value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
    const int level = family_ == IpAddressFamily::ipv4
        ? IPPROTO_IP : IPPROTO_IPV6;
    const int option = family_ == IpAddressFamily::ipv4
        ? IP_TOS : IPV6_TCLASS;
#if defined(_WIN32)
    const int result = ::getsockopt(to_native(native_), level, option,
        reinterpret_cast<char*>(&value), &size);
#else
    const int result = ::getsockopt(to_native(native_), level, option,
        &value, &size);
#endif
    if (result != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    return {.value = value};
}

Error UdpSocket::set_dont_fragment(bool enabled) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (family_ == IpAddressFamily::ipv4) {
#if defined(__linux__) && defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)  \
    && defined(IP_PMTUDISC_WANT)
        const int value = enabled ? IP_PMTUDISC_DO : IP_PMTUDISC_WANT;
        const int result = ::setsockopt(to_native(native_), IPPROTO_IP,
            IP_MTU_DISCOVER, &value, static_cast<SocketLength>(sizeof(value)));
        last_system_error_ = result == 0 ? 0 : last_socket_error();
        return result == 0 ? Error::none : Error::io_error;
#elif defined(_WIN32) && defined(IP_DONTFRAGMENT)
        const DWORD value = enabled ? 1UL : 0UL;
        const int result = ::setsockopt(to_native(native_), IPPROTO_IP,
            IP_DONTFRAGMENT, reinterpret_cast<const char*>(&value),
            static_cast<int>(sizeof(value)));
        last_system_error_ = result == 0 ? 0 : last_socket_error();
        return result == 0 ? Error::none : Error::io_error;
#elif defined(IP_DONTFRAG)
        const int value = enabled ? 1 : 0;
        const int result = ::setsockopt(to_native(native_), IPPROTO_IP,
            IP_DONTFRAG, &value, static_cast<SocketLength>(sizeof(value)));
        last_system_error_ = result == 0 ? 0 : last_socket_error();
        return result == 0 ? Error::none : Error::io_error;
#else
        (void)enabled;
        last_system_error_ = 0;
        return Error::unsupported;
#endif
    }
#if defined(__linux__) && defined(IPV6_MTU_DISCOVER)                           \
    && defined(IPV6_PMTUDISC_DO) && defined(IPV6_PMTUDISC_WANT)                \
    && defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)                     \
    && defined(IP_PMTUDISC_WANT)
    const auto only = ipv6_only();
    if (!only) {
        last_system_error_ = only.system_error;
        return only.error;
    }
    if (only.value == 0) {
        // Linux sends IPv4-mapped datagrams using the socket's IPv4 policy.
        const int mapped = enabled ? IP_PMTUDISC_DO : IP_PMTUDISC_WANT;
        if (::setsockopt(to_native(native_), IPPROTO_IP, IP_MTU_DISCOVER,
                &mapped, static_cast<SocketLength>(sizeof(mapped)))
            != 0) {
            last_system_error_ = last_socket_error();
            return Error::io_error;
        }
    }
    const int value = enabled ? IPV6_PMTUDISC_DO : IPV6_PMTUDISC_WANT;
    const int result = ::setsockopt(to_native(native_), IPPROTO_IPV6,
        IPV6_MTU_DISCOVER, &value, static_cast<SocketLength>(sizeof(value)));
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
#elif defined(_WIN32) && defined(IPV6_DONTFRAG) && defined(IP_DONTFRAGMENT)
    const auto only = ipv6_only();
    if (!only) {
        last_system_error_ = only.system_error;
        return only.error;
    }
    const DWORD value = enabled ? 1UL : 0UL;
    if (only.value == 0) {
        // Winsock applies IPV6_DONTFRAG only to native IPv6 headers; dual-stack
        // IPv4-mapped sends require IP_DONTFRAGMENT unless the socket is
        // already bound to a specific non-wildcard native IPv6 address.
        const auto bound = local_endpoint();
        const bool pure_bound_ipv6 = bound && bound.endpoint.is_ipv6()
            && !bound.endpoint.is_wildcard()
            && !bound.endpoint.is_ipv4_mapped_ipv6();
        if (!pure_bound_ipv6
            && ::setsockopt(to_native(native_), IPPROTO_IP, IP_DONTFRAGMENT,
                   reinterpret_cast<const char*>(&value),
                   static_cast<int>(sizeof(value)))
                != 0) {
            last_system_error_ = last_socket_error();
            return Error::io_error;
        }
    }
    const int result = ::setsockopt(to_native(native_), IPPROTO_IPV6,
        IPV6_DONTFRAG, reinterpret_cast<const char*>(&value),
        static_cast<int>(sizeof(value)));
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
#elif defined(IPV6_DONTFRAG)
    const int value = enabled ? 1 : 0;
    const int result = ::setsockopt(to_native(native_), IPPROTO_IPV6,
        IPV6_DONTFRAG, &value, static_cast<SocketLength>(sizeof(value)));
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
#else
    (void)enabled;
    last_system_error_ = 0;
    return Error::unsupported;
#endif
}

UdpIntegerOptionResult UdpSocket::dont_fragment() const noexcept
{
    bool mixed = false;
    return dont_fragment_policy(mixed);
}

UdpIntegerOptionResult UdpSocket::dont_fragment_policy(
    bool& mixed) const noexcept
{
    mixed = false;
    if (!valid()) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    if (family_ == IpAddressFamily::ipv4) {
#if defined(__linux__) && defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)
        int value = 0;
        SocketLength size = static_cast<SocketLength>(sizeof(value));
        if (::getsockopt(
                to_native(native_), IPPROTO_IP, IP_MTU_DISCOVER, &value, &size)
            != 0) {
            return {
                .error = Error::io_error, .system_error = last_socket_error()};
        }
        const bool active = value == IP_PMTUDISC_DO
#if defined(IP_PMTUDISC_PROBE)
            || value == IP_PMTUDISC_PROBE
#endif
            ;
        return {.value = active ? 1 : 0};
#elif defined(_WIN32) && defined(IP_DONTFRAGMENT)
        DWORD value = 0;
        SocketLength size = static_cast<SocketLength>(sizeof(value));
        if (::getsockopt(to_native(native_), IPPROTO_IP, IP_DONTFRAGMENT,
                reinterpret_cast<char*>(&value), &size)
            != 0) {
            return {
                .error = Error::io_error, .system_error = last_socket_error()};
        }
        return {.value = value != 0UL ? 1 : 0};
#elif defined(IP_DONTFRAG)
        int value = 0;
        SocketLength size = static_cast<SocketLength>(sizeof(value));
        if (::getsockopt(
                to_native(native_), IPPROTO_IP, IP_DONTFRAG, &value, &size)
            != 0) {
            return {
                .error = Error::io_error, .system_error = last_socket_error()};
        }
        return {.value = value != 0 ? 1 : 0};
#else
        return {.error = Error::unsupported};
#endif
    }
#if defined(__linux__) && defined(IPV6_MTU_DISCOVER)                           \
    && defined(IPV6_PMTUDISC_DO) && defined(IP_MTU_DISCOVER)                   \
    && defined(IP_PMTUDISC_DO)
    int value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
    if (::getsockopt(
            to_native(native_), IPPROTO_IPV6, IPV6_MTU_DISCOVER, &value, &size)
        != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    const bool active = value == IPV6_PMTUDISC_DO
#if defined(IPV6_PMTUDISC_PROBE)
        || value == IPV6_PMTUDISC_PROBE
#endif
        ;
    const auto only = ipv6_only();
    if (!only) {
        return only;
    }
    if (only.value != 0) {
        return {.value = active ? 1 : 0};
    }
    size = static_cast<SocketLength>(sizeof(value));
    if (::getsockopt(
            to_native(native_), IPPROTO_IP, IP_MTU_DISCOVER, &value, &size)
        != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    const bool mapped = value == IP_PMTUDISC_DO
#if defined(IP_PMTUDISC_PROBE)
        || value == IP_PMTUDISC_PROBE
#endif
        ;
    mixed = active != mapped;
    return {.value = active && mapped ? 1 : 0};
#elif defined(_WIN32) && defined(IPV6_DONTFRAG) && defined(IP_DONTFRAGMENT)
    DWORD value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
    if (::getsockopt(to_native(native_), IPPROTO_IPV6, IPV6_DONTFRAG,
            reinterpret_cast<char*>(&value), &size)
        != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    const bool active = value != 0UL;
    const auto only = ipv6_only();
    if (!only) {
        return only;
    }
    if (only.value != 0) {
        return {.value = active ? 1 : 0};
    }
    const auto bound = local_endpoint();
    if (bound && bound.endpoint.is_ipv6() && !bound.endpoint.is_wildcard()
        && !bound.endpoint.is_ipv4_mapped_ipv6()) {
        return {.value = active ? 1 : 0};
    }
    size = static_cast<SocketLength>(sizeof(value));
    if (::getsockopt(to_native(native_), IPPROTO_IP, IP_DONTFRAGMENT,
            reinterpret_cast<char*>(&value), &size)
        != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    const bool mapped = value != 0UL;
    mixed = active != mapped;
    return {.value = active && mapped ? 1 : 0};
#elif defined(IPV6_DONTFRAG)
    int value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
    if (::getsockopt(
            to_native(native_), IPPROTO_IPV6, IPV6_DONTFRAG, &value, &size)
        != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
#if defined(__APPLE__) && TARGET_OS_OSX
    if (__builtin_available(macOS 15.0, *)) {
        return {.value = value != 0 ? 1 : 0};
    }
    if (value != 0) {
        const auto only = ipv6_only();
        if (!only) {
            return only;
        }
        if (only.value == 0) {
            const auto local = local_endpoint();
            // Older Darwin kernels apply IPV6_DONTFRAG to native IPv6 only.
            if (!local || local.endpoint.is_wildcard()
                || local.endpoint.is_ipv4_mapped_ipv6()) {
                mixed = true;
                return {.value = 0};
            }
        }
    }
#endif
    return {.value = value != 0 ? 1 : 0};
#else
    return {.error = Error::unsupported};
#endif
}

namespace {

// setsockopt/getsockopt with the platform's pointer type and length type.
[[nodiscard]] int set_option(NativeSocket socket, int level, int option,
    const void* value, std::size_t size) noexcept
{
#if defined(_WIN32)
    return ::setsockopt(socket, level, option, static_cast<const char*>(value),
        static_cast<int>(size));
#else
    return ::setsockopt(
        socket, level, option, value, static_cast<SocketLength>(size));
#endif
}

[[nodiscard]] int get_option(NativeSocket socket, int level, int option,
    void* value, SocketLength& size) noexcept
{
#if defined(_WIN32)
    return ::getsockopt(
        socket, level, option, static_cast<char*>(value), &size);
#else
    return ::getsockopt(socket, level, option, value, &size);
#endif
}

// Validates a (group, interface) pair for membership operations on a socket
// of `family`. An unspecified interface is always acceptable.
[[nodiscard]] bool multicast_arguments_valid(IpAddressFamily family,
    const IpEndpoint& group, const IpEndpoint& interface) noexcept
{
    if (group.family != family || !group.is_multicast()) {
        return false;
    }
    if (family == IpAddressFamily::ipv4) {
        // The interface is an IPv4 unicast address or unspecified.
        return interface.family == IpAddressFamily::ipv4
            && !interface.is_multicast();
    }
    // IPv6 selects the interface by scope_id; the address bytes are ignored
    // but must not carry an IPv4 selector by mistake.
    return interface.family == IpAddressFamily::ipv6
        || interface == IpEndpoint {};
}

} // namespace

Error UdpSocket::set_reuse_address(bool enabled) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    int value = enabled ? 1 : 0;
    int result = set_option(
        to_native(native_), SOL_SOCKET, SO_REUSEADDR, &value, sizeof(value));
#if defined(SO_REUSEPORT) && !defined(__linux__)
    // BSD-derived stacks (macOS included) need SO_REUSEPORT as well before
    // several sockets may bind one multicast port. Linux SO_REUSEPORT has
    // load-balancing semantics and is deliberately not set.
    if (result == 0) {
        result = set_option(to_native(native_), SOL_SOCKET, SO_REUSEPORT,
            &value, sizeof(value));
    }
#endif
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

Error UdpSocket::join_multicast(IpEndpoint group, IpEndpoint interface) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (!multicast_arguments_valid(family_, group, interface)) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    int result = 0;
    if (family_ == IpAddressFamily::ipv4) {
#if defined(IP_MULTICAST_ALL)
        // Linux delivers every group any local socket joined to a socket
        // bound to INADDR_ANY unless this is cleared. A receiver must see
        // only the groups it joined itself; best effort, older kernels
        // without the option already behave that way.
        const int only_joined = 0;
        (void)set_option(to_native(native_), IPPROTO_IP, IP_MULTICAST_ALL,
            &only_joined, sizeof(only_joined));
#endif
        ip_mreq request {};
        std::memcpy(&request.imr_multiaddr, group.address.data(), 4U);
        std::memcpy(&request.imr_interface, interface.address.data(), 4U);
        result = set_option(to_native(native_), IPPROTO_IP, IP_ADD_MEMBERSHIP,
            &request, sizeof(request));
    } else {
#if defined(IPV6_MULTICAST_ALL)
        const int only_joined = 0;
        (void)set_option(to_native(native_), IPPROTO_IPV6, IPV6_MULTICAST_ALL,
            &only_joined, sizeof(only_joined));
#endif
        ipv6_mreq request {};
        std::memcpy(&request.ipv6mr_multiaddr, group.address.data(), 16U);
        // The member is int in Android's headers and unsigned elsewhere.
        request.ipv6mr_interface =
            static_cast<decltype(request.ipv6mr_interface)>(interface.scope_id);
        result = set_option(to_native(native_), IPPROTO_IPV6, IPV6_JOIN_GROUP,
            &request, sizeof(request));
    }
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

Error UdpSocket::leave_multicast(
    IpEndpoint group, IpEndpoint interface) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (!multicast_arguments_valid(family_, group, interface)) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    int result = 0;
    if (family_ == IpAddressFamily::ipv4) {
        ip_mreq request {};
        std::memcpy(&request.imr_multiaddr, group.address.data(), 4U);
        std::memcpy(&request.imr_interface, interface.address.data(), 4U);
        result = set_option(to_native(native_), IPPROTO_IP, IP_DROP_MEMBERSHIP,
            &request, sizeof(request));
    } else {
        ipv6_mreq request {};
        std::memcpy(&request.ipv6mr_multiaddr, group.address.data(), 16U);
        // The member is int in Android's headers and unsigned elsewhere.
        request.ipv6mr_interface =
            static_cast<decltype(request.ipv6mr_interface)>(interface.scope_id);
        result = set_option(to_native(native_), IPPROTO_IPV6, IPV6_LEAVE_GROUP,
            &request, sizeof(request));
    }
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

Error UdpSocket::set_multicast_interface(IpEndpoint interface) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (interface.family != family_ || interface.is_multicast()) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    int result = 0;
    if (family_ == IpAddressFamily::ipv4) {
        in_addr address {};
        std::memcpy(&address, interface.address.data(), 4U);
        result = set_option(to_native(native_), IPPROTO_IP, IP_MULTICAST_IF,
            &address, sizeof(address));
    } else {
        unsigned int index = interface.scope_id;
        result = set_option(to_native(native_), IPPROTO_IPV6, IPV6_MULTICAST_IF,
            &index, sizeof(index));
    }
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

Error UdpSocket::set_multicast_time_to_live(std::int32_t value) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (value < 0 || value > 255) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    int result = 0;
    if (family_ == IpAddressFamily::ipv4) {
#if defined(_WIN32)
        // Winsock defines IP_MULTICAST_TTL as a DWORD; a one-byte value is
        // rejected with WSAEFAULT.
        const DWORD ttl = static_cast<DWORD>(value);
        result = set_option(to_native(native_), IPPROTO_IP, IP_MULTICAST_TTL,
            &ttl, sizeof(ttl));
#else
        // POSIX stacks take a byte; Linux also accepts an int, and some
        // stacks only accept the int, so fall back on EINVAL.
        const unsigned char ttl = static_cast<unsigned char>(value);
        result = set_option(to_native(native_), IPPROTO_IP, IP_MULTICAST_TTL,
            &ttl, sizeof(ttl));
        if (result != 0 && last_socket_error() == EINVAL) {
            const int wide = value;
            result = set_option(to_native(native_), IPPROTO_IP,
                IP_MULTICAST_TTL, &wide, sizeof(wide));
        }
#endif
    } else {
        const int hops = value;
        result = set_option(to_native(native_), IPPROTO_IPV6,
            IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
    }
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

UdpIntegerOptionResult UdpSocket::multicast_time_to_live() const noexcept
{
    if (!valid()) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    // Read into an int-sized buffer; stacks that store a byte fill the low
    // byte and report a shorter length.
    int value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
    const int level =
        family_ == IpAddressFamily::ipv4 ? IPPROTO_IP : IPPROTO_IPV6;
    const int option = family_ == IpAddressFamily::ipv4 ? IP_MULTICAST_TTL
                                                        : IPV6_MULTICAST_HOPS;
    if (get_option(to_native(native_), level, option, &value, size) != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    if (size == 1) {
        unsigned char byte = 0;
        std::memcpy(&byte, &value, 1U);
        value = byte;
    }
    return {.value = value};
}

Error UdpSocket::set_multicast_loopback(bool enabled) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    int result = 0;
    if (family_ == IpAddressFamily::ipv4) {
#if defined(_WIN32)
        // Winsock defines IP_MULTICAST_LOOP as a DWORD as well.
        const DWORD flag = enabled ? 1U : 0U;
        result = set_option(to_native(native_), IPPROTO_IP, IP_MULTICAST_LOOP,
            &flag, sizeof(flag));
#else
        const unsigned char flag = enabled ? 1U : 0U;
        result = set_option(to_native(native_), IPPROTO_IP, IP_MULTICAST_LOOP,
            &flag, sizeof(flag));
        if (result != 0 && last_socket_error() == EINVAL) {
            const int wide = enabled ? 1 : 0;
            result = set_option(to_native(native_), IPPROTO_IP,
                IP_MULTICAST_LOOP, &wide, sizeof(wide));
        }
#endif
    } else {
        const unsigned int flag = enabled ? 1U : 0U;
        result = set_option(to_native(native_), IPPROTO_IPV6,
            IPV6_MULTICAST_LOOP, &flag, sizeof(flag));
    }
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

UdpIntegerOptionResult UdpSocket::multicast_loopback() const noexcept
{
    if (!valid()) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    int value = 0;
    SocketLength size = static_cast<SocketLength>(sizeof(value));
    const int level =
        family_ == IpAddressFamily::ipv4 ? IPPROTO_IP : IPPROTO_IPV6;
    const int option = family_ == IpAddressFamily::ipv4 ? IP_MULTICAST_LOOP
                                                        : IPV6_MULTICAST_LOOP;
    if (get_option(to_native(native_), level, option, &value, size) != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    if (size == 1) {
        unsigned char byte = 0;
        std::memcpy(&byte, &value, 1U);
        value = byte;
    }
    return {.value = value != 0 ? 1 : 0};
}

Error UdpSocket::set_bind_to_device(std::string_view name) noexcept
{
#if defined(__linux__) && defined(SO_BINDTODEVICE)
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (name.size() >= maximum_network_device_name_size
        || name.find('\0') != std::string_view::npos) {
        last_system_error_ = 0;
        return Error::invalid_state;
    }
    std::array<char, maximum_network_device_name_size> terminated{};
    std::copy(name.begin(), name.end(), terminated.begin());
    const auto size = static_cast<SocketLength>(
        name.empty() ? 0U : name.size() + 1U);
    const int result = ::setsockopt(to_native(native_), SOL_SOCKET,
        SO_BINDTODEVICE, terminated.data(), size);
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
#else
    (void)name;
    last_system_error_ = 0;
    return Error::unsupported;
#endif
}

UdpDeviceOptionResult UdpSocket::bound_device() const noexcept
{
#if defined(__linux__) && defined(SO_BINDTODEVICE)
    if (!valid()) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    UdpDeviceOptionResult result;
    SocketLength size = static_cast<SocketLength>(result.name.size());
    if (::getsockopt(to_native(native_), SOL_SOCKET, SO_BINDTODEVICE,
            result.name.data(), &size) != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    const auto available = std::min<std::size_t>(
        static_cast<std::size_t>(size), result.name.size());
    const auto end = std::find(result.name.begin(),
        result.name.begin() + static_cast<std::ptrdiff_t>(available), '\0');
    result.size = static_cast<std::size_t>(end - result.name.begin());
    return result;
#else
    return {.error = Error::unsupported};
#endif
}

Error UdpSocket::bind(IpEndpoint endpoint) noexcept
{
    if (!valid()) {
        last_system_error_ = open_system_error_;
        return Error::io_error;
    }
    if (endpoint.family != family_) {
        last_system_error_ = invalid_address_family_error;
        return Error::invalid_state;
    }
    const SocketAddress address = to_sockaddr(endpoint);
    const int result = ::bind(to_native(native_),
        reinterpret_cast<const sockaddr*>(&address.value),
        address.size);
    last_system_error_ = result == 0 ? 0 : last_socket_error();
    return result == 0 ? Error::none : Error::io_error;
}

EndpointResult UdpSocket::local_endpoint() const noexcept
{
    if (!valid()) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    sockaddr_storage address{};
    SocketLength size = static_cast<SocketLength>(sizeof(address));
    if (::getsockname(to_native(native_),
            reinterpret_cast<sockaddr*>(&address), &size) != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    if (address.ss_family != AF_INET
        && address.ss_family != AF_INET6) {
        return {
            .error = Error::io_error,
            .system_error = invalid_address_family_error,
        };
    }
    return {.endpoint = from_sockaddr(address)};
}

EndpointResult detail::probe_local_endpoint(IpEndpoint peer,
    std::int32_t ipv6_only, std::int32_t type_of_service,
    std::string_view bound_device) noexcept
{
    UdpSocket probe {peer.family};
    if (!probe.valid()) {
        return {.error = Error::io_error,
            .system_error = probe.open_system_error()};
    }
    if (peer.is_ipv6() && ipv6_only >= 0
        && probe.set_ipv6_only(ipv6_only != 0) != Error::none) {
        return {.error = Error::io_error,
            .system_error = probe.last_system_error()};
    }
    const auto tos_result = probe.set_ip_type_of_service(type_of_service);
    if (tos_result != Error::none && tos_result != Error::unsupported) {
        return {.error = tos_result, .system_error = probe.last_system_error()};
    }
    if (!bound_device.empty()
        && probe.set_bind_to_device(bound_device) != Error::none) {
        return {.error = Error::io_error,
            .system_error = probe.last_system_error()};
    }
    const SocketAddress address = to_sockaddr(peer);
    if (::connect(to_native(probe.native_handle()),
            reinterpret_cast<const sockaddr*>(&address.value), address.size)
        != 0) {
        return {.error = Error::io_error, .system_error = last_socket_error()};
    }
    return probe.local_endpoint();
}

UdpWaitResult UdpSocket::wait_readable(int timeout_milliseconds) noexcept
{
    if (!valid() || timeout_milliseconds < -1) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
#if defined(_WIN32)
    WSAPOLLFD descriptor{};
    descriptor.fd = to_native(native_);
    descriptor.events = POLLRDNORM;
    const int result = WSAPoll(&descriptor, 1, timeout_milliseconds);
#else
    pollfd descriptor{};
    descriptor.fd = to_native(native_);
    descriptor.events = POLLIN;
    const int result = ::poll(&descriptor, 1, timeout_milliseconds);
#endif
    if (result < 0) {
        last_system_error_ = last_socket_error();
#if defined(_WIN32)
        if (last_system_error_ == WSAEINTR) {
            return {};
        }
#else
        if (last_system_error_ == EINTR) {
            return {};
        }
#endif
        return {.error = Error::io_error, .system_error = last_system_error_};
    }
    return {.ready = result > 0};
}

UdpIoResult UdpSocket::send_to(
    std::span<const std::byte> bytes,
    IpEndpoint destination) noexcept
{
    if (!valid() || bytes.size() > static_cast<std::size_t>(INT_MAX)) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    if (destination.family != family_) {
        return {
            .error = Error::invalid_state,
            .system_error = invalid_address_family_error,
        };
    }
    const SocketAddress address = to_sockaddr(destination);
#if defined(_WIN32)
    const int result = ::sendto(to_native(native_),
        reinterpret_cast<const char*>(bytes.data()), static_cast<int>(bytes.size()), 0,
        reinterpret_cast<const sockaddr*>(&address.value),
        static_cast<int>(address.size));
#else
    const auto result = ::sendto(to_native(native_), bytes.data(), bytes.size(), 0,
        reinterpret_cast<const sockaddr*>(&address.value), address.size);
#endif
    if (result < 0) {
        const int error = last_socket_error();
        return {.error = is_would_block(error) ? Error::would_block : Error::io_error,
            .system_error = error};
    }
    return {.bytes_transferred = static_cast<std::size_t>(result)};
}

UdpIoResult UdpSocket::receive_from(std::span<std::byte> destination) noexcept
{
    if (!valid() || destination.size() > static_cast<std::size_t>(INT_MAX)) {
        return {.error = Error::io_error, .system_error = open_system_error_};
    }
    // A transient report (queued ICMP error, interrupted call) consumes one
    // receive attempt without delivering a datagram. Retry a bounded number
    // of times so the caller only ever sees datagrams, would_block, or a
    // genuine socket fault.
    constexpr int maximum_transient_reports = 8;
    for (int attempt = 0;; ++attempt) {
        sockaddr_storage peer {};
        SocketLength peer_size = static_cast<SocketLength>(sizeof(peer));
#if defined(_WIN32)
        const int result = ::recvfrom(to_native(native_),
            reinterpret_cast<char*>(destination.data()),
            static_cast<int>(destination.size()), 0,
            reinterpret_cast<sockaddr*>(&peer), &peer_size);
        if (result < 0) {
            const int error = last_socket_error();
            if (error == WSAEMSGSIZE) {
                return {
                    .error = Error::buffer_too_small,
                    .bytes_transferred = destination.size(),
                    .peer = from_sockaddr(peer),
                    .system_error = error,
                };
            }
            if (is_transient_receive_system_error(error)) {
                if (attempt < maximum_transient_reports) {
                    continue;
                }
                return {.error = Error::would_block, .system_error = error};
            }
            return {.error = is_would_block(error) ? Error::would_block
                                                   : Error::io_error,
                .system_error = error};
        }
#else
        iovec buffer {
            .iov_base = destination.data(),
            .iov_len = destination.size(),
        };
        msghdr message {};
        message.msg_name = &peer;
        message.msg_namelen = peer_size;
        message.msg_iov = &buffer;
        message.msg_iovlen = 1;
        const auto result = ::recvmsg(to_native(native_), &message, 0);
        if (result < 0) {
            const int error = last_socket_error();
            if (is_transient_receive_system_error(error)) {
                if (attempt < maximum_transient_reports) {
                    continue;
                }
                return {.error = Error::would_block, .system_error = error};
            }
            return {.error = is_would_block(error) ? Error::would_block
                                                   : Error::io_error,
                .system_error = error};
        }
        if ((message.msg_flags & MSG_TRUNC) != 0) {
            return {
                .error = Error::buffer_too_small,
                .bytes_transferred = destination.size(),
                .peer = from_sockaddr(peer),
                .system_error = EMSGSIZE,
            };
        }
#endif
        return {
            .bytes_transferred = static_cast<std::size_t>(result),
            .peer = from_sockaddr(peer),
        };
    }
}

#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING)
namespace detail {

void prepare_receive_batch(std::span<std::byte> storage, std::size_t slot_size,
    std::size_t count, std::span<mmsghdr> messages, std::span<iovec> buffers,
    std::span<sockaddr_storage> peers) noexcept
{
    for (std::size_t index = 0; index < count; ++index) {
        buffers[index] = {
            .iov_base = storage.data() + index * slot_size,
            .iov_len = slot_size,
        };
        peers[index] = {};
        peers[index].ss_family = AF_UNSPEC;
        auto& header = messages[index].msg_hdr;
        header.msg_name = &peers[index];
        header.msg_namelen = static_cast<SocketLength>(sizeof(peers[index]));
        header.msg_iov = &buffers[index];
        header.msg_iovlen = 1;
    }
}

void complete_receive_batch(std::span<const mmsghdr> messages,
    std::span<const sockaddr_storage> peers, std::size_t slot_size,
    std::size_t consumed, std::span<UdpIoResult> results) noexcept
{
    for (std::size_t index = 0; index < consumed; ++index) {
        const bool truncated =
            (messages[index].msg_hdr.msg_flags & MSG_TRUNC) != 0;
        results[index] = truncated
            ? UdpIoResult {
                  .error = Error::buffer_too_small,
                  .bytes_transferred = slot_size,
                  .peer = from_sockaddr(peers[index]),
                  .system_error = EMSGSIZE,
              }
            : UdpIoResult {
                  // Never report more than the slot holds, whatever the
                  // kernel returned.
                  .bytes_transferred = std::min(slot_size,
                      static_cast<std::size_t>(messages[index].msg_len)),
                  .peer = from_sockaddr(peers[index]),
              };
    }
}

} // namespace detail

std::size_t UdpSocket::receive_batch(std::span<std::byte> storage,
    std::size_t slot_size, std::span<UdpIoResult> results,
    UdpIoResult& terminal) noexcept
{
    terminal = {};
    const std::size_t slots = slot_size == 0U ? 0U : storage.size() / slot_size;
    const std::size_t count =
        std::min({results.size(), slots, maximum_receive_batch});
    if (count == 0U) {
        terminal = {.error = Error::buffer_too_small};
        return 0U;
    }
    std::array<mmsghdr, maximum_receive_batch> messages {};
    std::array<iovec, maximum_receive_batch> buffers;
    std::array<sockaddr_storage, maximum_receive_batch> peers;
    detail::prepare_receive_batch(
        storage, slot_size, count, messages, buffers, peers);
    // The call reports an error only when it consumed nothing; an error that
    // follows a consumed datagram is reported by the next call.
    const int received = ::recvmmsg(to_native(native_), messages.data(),
        static_cast<unsigned int>(count), MSG_DONTWAIT, nullptr);
    if (received < 0) {
        const int error = last_socket_error();
        terminal = {.error = is_would_block(error) ? Error::would_block
                                                   : Error::io_error,
            .system_error = error};
        return 0U;
    }
    const auto consumed = static_cast<std::size_t>(received);
    detail::complete_receive_batch(
        messages, peers, slot_size, consumed, results);
    return consumed;
}

std::size_t UdpSocket::send_batch(
    std::span<const std::span<const std::byte>> datagrams,
    IpEndpoint destination, UdpIoResult& rejection) noexcept
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
{
    return send_batch_impl(datagrams, destination, rejection, nullptr);
}

std::size_t UdpSocket::send_batch_impl(
    std::span<const std::span<const std::byte>> datagrams,
    IpEndpoint destination, UdpIoResult& rejection,
    const SegmentationTestHooks* test_hooks) noexcept
#endif
{
    rejection = {};
    if (!valid()) {
        rejection = {
            .error = Error::io_error, .system_error = open_system_error_};
        return 0U;
    }
    if (destination.family != family_) {
        rejection = {
            .error = Error::invalid_state,
            .system_error = invalid_address_family_error,
        };
        return 0U;
    }
    SocketAddress address = to_sockaddr(destination);
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
    const auto now_ns = [&]() noexcept {
        return test_hooks ? test_hooks->now_ns(test_hooks->context)
                          : steady_now_ns();
    };
#endif
    std::size_t accepted = 0;
    while (accepted < datagrams.size()) {
        const std::size_t count =
            std::min(datagrams.size() - accepted, maximum_send_batch);
        std::size_t submitted = 0;
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
        const std::size_t segment = datagrams[accepted].size();
        if (count > 1U
            && (!segmentation_cooldowns_
                || !segmentation_cooldowns_->paused(
                    destination, segment, now_ns()))) {
            // One segmented datagram: at most 64 segments within one UDP
            // payload, all of the first length except possibly the last.
            constexpr std::size_t maximum_segmented_payload = 65'000;
            std::array<iovec, maximum_send_batch> segments;
            std::size_t run = 0;
            std::size_t total = 0;
            while (run < count && segment != 0U && segment <= UINT16_MAX) {
                const auto bytes = datagrams[accepted + run];
                if (bytes.empty() || bytes.size() > segment
                    || total + bytes.size() > maximum_segmented_payload) {
                    break;
                }
                segments[run] = {
                    .iov_base = const_cast<std::byte*>(bytes.data()),
                    .iov_len = bytes.size(),
                };
                total += bytes.size();
                ++run;
                if (bytes.size() < segment) {
                    break;
                }
            }
            if (run > 1U) {
                alignas(cmsghdr)
                    std::array<char, CMSG_SPACE(sizeof(std::uint16_t))>
                        control {};
                msghdr message {};
                message.msg_name = &address.value;
                message.msg_namelen = address.size;
                message.msg_iov = segments.data();
                message.msg_iovlen = run;
                message.msg_control = control.data();
                message.msg_controllen = control.size();
                auto* option = CMSG_FIRSTHDR(&message);
                option->cmsg_level = IPPROTO_UDP;
                option->cmsg_type = udp_segment_option;
                option->cmsg_len = CMSG_LEN(sizeof(std::uint16_t));
                const auto segment_size = static_cast<std::uint16_t>(segment);
                std::memcpy(
                    CMSG_DATA(option), &segment_size, sizeof(segment_size));
                const int injected_error = test_hooks
                    ? test_hooks->send_error(
                          destination, segment, test_hooks->context)
                    : 0;
                const auto sent = test_hooks
                    ? (injected_error == 0 ? static_cast<std::ptrdiff_t>(total)
                                           : -1)
                    : ::sendmsg(to_native(native_), &message, MSG_DONTWAIT);
                if (sent >= 0) {
                    if (static_cast<std::size_t>(sent) != total) {
                        rejection = {.bytes_transferred =
                                         static_cast<std::size_t>(sent)};
                        return accepted;
                    }
                    accepted += run;
                    continue;
                }
                // Refused as a whole. Backpressure may still admit a prefix
                // and any other error needs its class, so the run goes
                // through the unsegmented path below.
                const int error =
                    test_hooks ? injected_error : last_socket_error();
                if (is_segmentation_refusal(error)) {
                    if (!segmentation_cooldowns_) {
                        segmentation_cooldowns_.reset(
                            new (std::nothrow) SegmentationCooldowns {});
                    }
                    if (segmentation_cooldowns_) {
                        // Linux has reported both EMSGSIZE and EINVAL for
                        // segments above the route MTU. Smaller segments may fit.
                        const bool size_limited =
                            error == EMSGSIZE || error == EINVAL;
                        segmentation_cooldowns_->pause(
                            destination, size_limited ? segment : 0U, now_ns());
                    }
                }
            }
        }
#endif
        if (count > 1U) {
            std::array<mmsghdr, maximum_send_batch> messages;
            std::array<iovec, maximum_send_batch> buffers;
            for (std::size_t index = 0; index < count; ++index) {
                const auto bytes = datagrams[accepted + index];
                // The kernel only reads the payload and the address.
                buffers[index] = {
                    .iov_base = const_cast<std::byte*>(bytes.data()),
                    .iov_len = bytes.size(),
                };
                messages[index] = {};
                auto& header = messages[index].msg_hdr;
                header.msg_name = &address.value;
                header.msg_namelen = address.size;
                header.msg_iov = &buffers[index];
                header.msg_iovlen = 1;
            }
            const int sent = ::sendmmsg(to_native(native_), messages.data(),
                static_cast<unsigned int>(count), MSG_DONTWAIT);
            submitted = sent > 0 ? static_cast<std::size_t>(sent) : 0U;
            for (std::size_t index = 0; index < submitted; ++index) {
                const auto size = datagrams[accepted + index].size();
                if (messages[index].msg_len != size) {
                    rejection = {.bytes_transferred = messages[index].msg_len};
                    return accepted + index;
                }
            }
            accepted += submitted;
            if (submitted == count) {
                continue;
            }
        }
        // The batch call reports no error once it accepted a datagram, so
        // the first one it left behind is submitted alone for its result.
        const auto single = send_to(datagrams[accepted], destination);
        if (!single || single.bytes_transferred != datagrams[accepted].size()) {
            rejection = single;
            return accepted;
        }
        ++accepted;
    }
    return accepted;
}
#endif

bool UdpSocket::is_transient_receive_error(int system_error) noexcept
{
    return is_transient_receive_system_error(system_error);
}

bool UdpSocket::is_transient_send_error(int system_error) noexcept
{
    return is_transient_send_system_error(system_error);
}

bool UdpSocket::is_datagram_too_large_error(int system_error) noexcept
{
#if defined(_WIN32)
    return system_error == WSAEMSGSIZE;
#else
    return system_error == EMSGSIZE;
#endif
}

bool UdpSocket::is_segmentation_refusal(int system_error) noexcept
{
#if defined(_WIN32)
    (void)system_error;
    return false;
#else
    return system_error == EMSGSIZE || system_error == EINVAL
        || system_error == EIO || system_error == EOPNOTSUPP
        || system_error == ENOPROTOOPT;
#endif
}

} // namespace robotweax::srt
