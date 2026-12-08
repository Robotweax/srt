#pragma once

#include "robotweax/srt/error.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <string_view>

namespace robotweax::srt {

enum class IpAddressFamily : std::uint8_t {
    ipv4,
    ipv6,
};

struct IpEndpoint {
    std::array<std::uint8_t, 16> address{};
    std::uint16_t port = 0;
    std::uint32_t scope_id = 0;
    IpAddressFamily family = IpAddressFamily::ipv4;

    [[nodiscard]] static constexpr IpEndpoint any(
        std::uint16_t port = 0) noexcept
    {
        return {.address = {0, 0, 0, 0}, .port = port};
    }

    [[nodiscard]] static constexpr IpEndpoint loopback(
        std::uint16_t port = 0) noexcept
    {
        return {.address = {127, 0, 0, 1}, .port = port};
    }

    [[nodiscard]] static constexpr IpEndpoint ipv6_any(
        std::uint16_t port = 0, std::uint32_t scope_id = 0) noexcept
    {
        return {
            .address = {},
            .port = port,
            .scope_id = scope_id,
            .family = IpAddressFamily::ipv6,
        };
    }

    [[nodiscard]] static constexpr IpEndpoint ipv6_loopback(
        std::uint16_t port = 0, std::uint32_t scope_id = 0) noexcept
    {
        IpEndpoint endpoint = ipv6_any(port, scope_id);
        endpoint.address[15] = 1;
        return endpoint;
    }

    [[nodiscard]] constexpr bool is_ipv4() const noexcept
    {
        return family == IpAddressFamily::ipv4;
    }

    [[nodiscard]] constexpr bool is_ipv6() const noexcept
    {
        return family == IpAddressFamily::ipv6;
    }

    /** IPv4 224.0.0.0/4 or IPv6 ff00::/8 group address. */
    [[nodiscard]] constexpr bool is_multicast() const noexcept
    {
        return is_ipv4() ? (address[0] & 0xf0U) == 0xe0U : address[0] == 0xffU;
    }

    [[nodiscard]] constexpr bool is_ipv4_mapped_ipv6() const noexcept
    {
        if (!is_ipv6() || address[10] != 0xffU
            || address[11] != 0xffU) {
            return false;
        }
        for (std::size_t index = 0; index < 10U; ++index) {
            if (address[index] != 0U) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] constexpr IpAddressFamily wire_family() const noexcept
    {
        return is_ipv4_mapped_ipv6()
            ? IpAddressFamily::ipv4
            : family;
    }

    [[nodiscard]] constexpr std::size_t address_size() const noexcept
    {
        return is_ipv4() ? 4U : 16U;
    }

    [[nodiscard]] constexpr bool is_wildcard() const noexcept
    {
        for (std::size_t index = 0; index < address_size(); ++index) {
            if (address[index] != 0U) {
                return false;
            }
        }
        return true;
    }

    [[nodiscard]] friend constexpr bool operator==(
        const IpEndpoint&, const IpEndpoint&) noexcept = default;
};

// Retained as a source-compatible name for existing IPv4-only users.
using Ipv4Endpoint = IpEndpoint;

struct UdpIoResult {
    Error error = Error::none;
    std::size_t bytes_transferred = 0;
    IpEndpoint peer{};
    int system_error = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

struct EndpointResult {
    Error error = Error::none;
    IpEndpoint endpoint{};
    int system_error = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

struct UdpWaitResult {
    Error error = Error::none;
    bool ready = false;
    int system_error = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

struct UdpIntegerOptionResult {
    Error error = Error::none;
    std::int32_t value = 0;
    int system_error = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

inline constexpr std::size_t maximum_network_device_name_size = 16U;

struct UdpDeviceOptionResult {
    Error error = Error::none;
    std::array<char, maximum_network_device_name_size> name{};
    std::size_t size = 0;
    int system_error = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }

    [[nodiscard]] constexpr std::string_view view() const noexcept
    {
        return {name.data(), size};
    }
};

/**
 * Move-only RAII owner of one nonblocking native UDP socket. Destruction closes
 * a valid socket. Instances are not internally synchronized; serialize access
 * to one instance. All result endpoints/strings are returned by value.
 */
class UdpSocket {
public:
    UdpSocket() noexcept;
    explicit UdpSocket(IpAddressFamily family) noexcept;
    ~UdpSocket();

    /**
     * Validates and adopts an already-bound, unconnected UDP socket, changing
     * it to nonblocking mode. Ownership transfers only when the returned object
     * is valid; otherwise the caller still owns the native socket.
     */
    [[nodiscard]] static UdpSocket acquire_native(
        std::uintptr_t native_socket) noexcept;

    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;
    UdpSocket(UdpSocket&& other) noexcept;
    UdpSocket& operator=(UdpSocket&& other) noexcept;

    [[nodiscard]] bool valid() const noexcept;
    [[nodiscard]] IpAddressFamily family() const noexcept { return family_; }
    // Borrowed handle for readiness observation; ownership remains here.
    [[nodiscard]] std::uintptr_t native_handle() const noexcept
    {
        return native_;
    }
    /** Relinquishes ownership without closing; the returned handle is caller-owned. */
    [[nodiscard]] std::uintptr_t release_native() noexcept;
    [[nodiscard]] int open_system_error() const noexcept { return open_system_error_; }
    [[nodiscard]] int last_system_error() const noexcept { return last_system_error_; }
    [[nodiscard]] Error set_send_buffer_size(std::int32_t bytes) noexcept;
    [[nodiscard]] Error set_receive_buffer_size(std::int32_t bytes) noexcept;
    [[nodiscard]] Error set_ipv6_only(bool enabled) noexcept;
    [[nodiscard]] UdpIntegerOptionResult ipv6_only() const noexcept;
    [[nodiscard]] Error set_ip_time_to_live(std::int32_t value) noexcept;
    [[nodiscard]] UdpIntegerOptionResult ip_time_to_live() const noexcept;
    [[nodiscard]] Error set_ip_type_of_service(std::int32_t value) noexcept;
    [[nodiscard]] UdpIntegerOptionResult ip_type_of_service() const noexcept;
    [[nodiscard]] Error set_dont_fragment(bool enabled) noexcept;
    [[nodiscard]] UdpIntegerOptionResult dont_fragment() const noexcept;
    /** Also reports whether a dual-stack socket enforces DF on just one family. */
    [[nodiscard]] UdpIntegerOptionResult dont_fragment_policy(
        bool& mixed) const noexcept;
    [[nodiscard]] static constexpr bool bind_to_device_supported() noexcept
    {
#if defined(__linux__)
        return true;
#else
        return false;
#endif
    }
    [[nodiscard]] Error set_bind_to_device(std::string_view name) noexcept;
    [[nodiscard]] UdpDeviceOptionResult bound_device() const noexcept;
    [[nodiscard]] Error bind(IpEndpoint endpoint) noexcept;
    [[nodiscard]] EndpointResult local_endpoint() const noexcept;

    // Multicast group membership and transmit options. The group address
    // must be a multicast address of the socket's own family; `interface`
    // selects the local interface by IPv4 address or, for IPv6, by its
    // scope_id, and an unspecified interface lets the operating system
    // choose. Failures report Error::invalid_state for argument errors and
    // Error::io_error with last_system_error() for native failures; nothing
    // is applied silently.
    //
    // Receivers that share one host and one group port should set
    // set_reuse_address(true) before bind(). Memberships end when the socket
    // closes; leave_multicast() ends one earlier.
    [[nodiscard]] Error set_reuse_address(bool enabled) noexcept;
    [[nodiscard]] Error join_multicast(
        IpEndpoint group, IpEndpoint interface = {}) noexcept;
    [[nodiscard]] Error leave_multicast(
        IpEndpoint group, IpEndpoint interface = {}) noexcept;
    /** Outgoing multicast interface: IPv4 address or IPv6 scope_id. */
    [[nodiscard]] Error set_multicast_interface(IpEndpoint interface) noexcept;
    /** Hop limit for outgoing multicast datagrams, 0..255. */
    [[nodiscard]] Error set_multicast_time_to_live(std::int32_t value) noexcept;
    [[nodiscard]] UdpIntegerOptionResult
    multicast_time_to_live() const noexcept;
    /**
     * Whether datagrams this socket sends to a group are delivered to local
     * receivers of that group. POSIX applies this to the sending socket;
     * Windows applies it to receiving sockets. Both are exposed as the same
     * option and the difference is documented rather than hidden.
     */
    [[nodiscard]] Error set_multicast_loopback(bool enabled) noexcept;
    [[nodiscard]] UdpIntegerOptionResult multicast_loopback() const noexcept;
    /** Waits for readability; negative timeouts wait indefinitely. */
    [[nodiscard]] UdpWaitResult wait_readable(int timeout_milliseconds) noexcept;
    [[nodiscard]] UdpIoResult send_to(
        std::span<const std::byte> bytes,
        IpEndpoint destination) noexcept;
    // Consumes exactly one datagram. If it exceeds destination, the truncated
    // prefix is never returned as valid data: error is buffer_too_small and
    // bytes_transferred is destination.size().
    [[nodiscard]] UdpIoResult receive_from(std::span<std::byte> destination) noexcept;
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING)
    /** Most datagrams one receive_batch() call consumes. */
    static constexpr std::size_t maximum_receive_batch = 64;
    /**
     * Experimental (Linux): consumes up to results.size() datagrams with one
     * system call, never blocking. Datagram i is written to
     * storage[i * slot_size, (i + 1) * slot_size) and described by
     * results[i] exactly as receive_from() would describe it, including
     * buffer_too_small for a datagram larger than its slot. Returns the
     * number of results written. When it returns zero, terminal holds the
     * reason no datagram was consumed, such as would_block.
     */
    [[nodiscard]] std::size_t receive_batch(std::span<std::byte> storage,
        std::size_t slot_size, std::span<UdpIoResult> results,
        UdpIoResult& terminal) noexcept;
    /** Most datagrams one send_batch() system call submits. */
    static constexpr std::size_t maximum_send_batch = 64;
    /**
     * Experimental (Linux): submits the datagrams in order to one
     * destination, never blocking, and returns the length of the accepted
     * prefix. When that is shorter than datagrams.size(), rejection is what
     * send_to() reports for the first datagram that was not accepted: the
     * datagram is submitted once more on its own to obtain its error class,
     * and the batch continues if that submission succeeds. A short
     * submission ends the prefix and is reported with Error::none and the
     * transferred size.
     *
     * With ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION, a run of
     * equal-length datagrams (the last may be shorter) is first offered to
     * the kernel as one segmented datagram, which it takes or refuses as a
     * whole. A refused run is submitted again without segmentation. A
     * cooldown applies to the destination and can be limited by segment size.
     */
    [[nodiscard]] std::size_t send_batch(
        std::span<const std::span<const std::byte>> datagrams,
        IpEndpoint destination, UdpIoResult& rejection) noexcept;
#endif
    /**
     * True when a receive failure reports a per-datagram network condition
     * (an ICMP error for an earlier send, an interrupted call) rather than
     * a fault of the socket itself. Such reports must not end a session.
     */
    [[nodiscard]] static bool is_transient_receive_error(
        int system_error) noexcept;
    /** True when a failed send can be retried without replacing the socket. */
    [[nodiscard]] static bool is_transient_send_error(
        int system_error) noexcept;
    /** True when the stack refused a datagram because it exceeds path/link MTU. */
    [[nodiscard]] static bool is_datagram_too_large_error(
        int system_error) noexcept;
    /**
     * True when a UDP_SEGMENT error warrants backing off for its destination.
     */
    [[nodiscard]] static bool is_segmentation_refusal(
        int system_error) noexcept;

private:
    struct UnopenedTag {
    };

    static constexpr std::uintptr_t invalid_native =
        (std::numeric_limits<std::uintptr_t>::max)();

    explicit UdpSocket(UnopenedTag) noexcept;
    void close() noexcept;

    std::uintptr_t native_ = invalid_native;
    int open_system_error_ = 0;
    int last_system_error_ = 0;
    IpAddressFamily family_ = IpAddressFamily::ipv4;
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
    struct SegmentationCooldowns;
    struct SegmentationTestHooks {
        std::int64_t (*now_ns)(void*) noexcept;
        int (*send_error)(IpEndpoint, std::size_t, void*) noexcept;
        void* context;
    };
    friend struct UdpSegmentationTestAccess;
    [[nodiscard]] std::size_t send_batch_impl(
        std::span<const std::span<const std::byte>> datagrams,
        IpEndpoint destination, UdpIoResult& rejection,
        const SegmentationTestHooks* test_hooks) noexcept;
    std::unique_ptr<SegmentationCooldowns> segmentation_cooldowns_;
#endif
};

} // namespace robotweax::srt
