#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/socket_io.hpp"
#include "compat/process_owned.hpp"

#include "compat/error_state.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>
#include <string_view>
#include <vector>

#if defined(_WIN32)
#  include <winsock2.h>
#else
#  include <arpa/inet.h>
#  include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace robotweax::srt::compat {
namespace {

[[nodiscard]] int fail(SRT_ERRNO error, int system_error = 0) noexcept
{
    set_last_error(error, system_error);
    return SRT_ERROR;
}

[[nodiscard]] int apply_native_network_options(
    const PublicSocketOptions& options,
    UdpSocket& socket) noexcept
{
    if (socket.set_ip_time_to_live(options.ip_time_to_live)
        != Error::none) {
        return fail(SRT_ESOCKFAIL, socket.last_system_error());
    }
    const Error tos_result =
        socket.set_ip_type_of_service(options.ip_type_of_service);
    if (tos_result == Error::unsupported) {
        if (options.ip_type_of_service_explicit) {
            return fail(SRT_EINVOP);
        }
    } else if (tos_result != Error::none) {
        return fail(SRT_ESOCKFAIL, socket.last_system_error());
    }
    if (options.ip_dont_fragment) {
        const Error df_result = socket.set_dont_fragment(true);
        if (df_result == Error::unsupported) {
            return fail(SRT_EINVOP);
        }
        if (df_result != Error::none) {
            return fail(SRT_ESOCKFAIL, socket.last_system_error());
        }
    }
    // Multicast dispatch transmits from this same socket, so its multicast
    // hop limit, outgoing interface and loopback are configured here. The
    // options are harmless on sockets that never send to a group address.
    if (options.multicast_group_set && !options.multicast_independent) {
        if (options.multicast_group.family != socket.family()) {
            return fail(SRT_EINVPARAM);
        }
        if (socket.set_multicast_time_to_live(options.multicast_time_to_live)
                != Error::none
            || socket.set_multicast_loopback(true) != Error::none) {
            return fail(SRT_ESOCKFAIL, socket.last_system_error());
        }
    }
    if (options.multicast_interface_set && !options.multicast_independent
        && options.multicast_interface.family == socket.family()
        && socket.set_multicast_interface(options.multicast_interface)
            != Error::none) {
        return fail(SRT_ESOCKFAIL, socket.last_system_error());
    }
    return 0;
}

[[nodiscard]] IpEndpoint to_endpoint(const sockaddr_in& address) noexcept
{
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

[[nodiscard]] IpEndpoint to_endpoint(const sockaddr_in6& address) noexcept
{
    IpEndpoint endpoint = IpEndpoint::ipv6_any(
        ntohs(address.sin6_port), address.sin6_scope_id);
    std::copy(std::begin(address.sin6_addr.s6_addr),
        std::end(address.sin6_addr.s6_addr),
        endpoint.address.begin());
    return endpoint;
}

[[nodiscard]] sockaddr_in to_ipv4_sockaddr(
    IpEndpoint endpoint) noexcept
{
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
    return address;
}

[[nodiscard]] sockaddr_in6 to_ipv6_sockaddr(
    IpEndpoint endpoint) noexcept
{
    sockaddr_in6 address{};
#if defined(__APPLE__)
    address.sin6_len = static_cast<std::uint8_t>(sizeof(address));
#endif
    address.sin6_family = AF_INET6;
    address.sin6_port = htons(endpoint.port);
    address.sin6_scope_id = endpoint.scope_id;
    std::copy(endpoint.address.begin(), endpoint.address.end(),
        address.sin6_addr.s6_addr);
    return address;
}

[[nodiscard]] bool conflicts_with(
    IpEndpoint requested,
    std::int32_t requested_ipv6_only,
    IpEndpoint existing,
    std::int32_t existing_ipv6_only) noexcept
{
    if (requested.port != existing.port) {
        return false;
    }
    if (requested.family == existing.family) {
        if (requested.is_wildcard()
            || existing.is_wildcard()) {
            return true;
        }
        return requested.address == existing.address
            && (requested.is_ipv4()
                || requested.scope_id == existing.scope_id);
    }
    const auto covers_ipv4 = [](IpEndpoint endpoint,
                                 std::int32_t ipv6_only) {
        return endpoint.is_ipv6()
            && endpoint.is_wildcard()
            && ipv6_only != 1;
    };
    return covers_ipv4(requested, requested_ipv6_only)
        || covers_ipv4(existing, existing_ipv6_only);
}

[[nodiscard]] bool identical_binding(
    IpEndpoint requested,
    std::int32_t requested_ipv6_only,
    IpEndpoint existing,
    std::int32_t existing_ipv6_only) noexcept
{
    return requested == existing
        && (!requested.is_ipv6()
            || requested_ipv6_only == existing_ipv6_only);
}

struct BindingDontFragment {
    bool active = false;
    bool mixed = false;
};

struct BindingEntry {
    IpEndpoint endpoint{};
    std::int32_t ipv6_only = -1;
    std::int32_t udp_send_buffer_bytes = 0;
    std::int32_t udp_receive_buffer_bytes = 0;
    std::int32_t ip_time_to_live = 64;
    std::int32_t ip_type_of_service = 0xB8;
    BindingDontFragment dont_fragment;
    std::array<char, maximum_network_device_name_size> bound_device{};
    std::uint8_t bound_device_size = 0;
    bool reusable = false;
    bool acquired_reuseport = false;
    std::uint64_t acquired_socket_cookie = 0;
    bool listener_only = false;
    bool caller_reserved = false;
    std::weak_ptr<DatagramChannel> channel;
};

class BindingRegistry {
public:
    void retire_at_exit() noexcept
    {
        std::lock_guard lock(mutex_);
        entries_.clear();
    }

    [[nodiscard]] int bind_new(
        SocketRecord& socket,
        IpEndpoint requested,
        bool explicit_binding,
        std::shared_ptr<DatagramChannel>& channel,
        IpEndpoint& local) noexcept
    {
        std::lock_guard lock(mutex_);
        remove_expired();

        std::shared_ptr<DatagramChannel> candidate;
        try {
            candidate = std::make_shared<DatagramChannel>(
                requested.family);
        } catch (const std::bad_alloc&) {
            return fail(SRT_ENOBUF);
        } catch (...) {
            return fail(SRT_ESYSOBJ);
        }

        std::int32_t effective_ipv6_only = -1;
        if (configure_socket(socket, requested, explicit_binding,
                *candidate, effective_ipv6_only)
            == SRT_ERROR) {
            return SRT_ERROR;
        }

        if (requested.port != 0U) {
            for (const BindingEntry& entry : entries_) {
                if (!conflicts_with(requested,
                        effective_ipv6_only,
                        entry.endpoint,
                        entry.ipv6_only)) {
                    continue;
                }
                // Native reuseport members have independent receive routes.
                // A normal bind must not silently select one of that group.
                if (entry.acquired_reuseport) {
                    return fail(SRT_EBINDCONFLICT);
                }
                if (identical_binding(requested, effective_ipv6_only,
                        entry.endpoint, entry.ipv6_only)
                    && socket.public_options.reuse_address && entry.reusable
                    && socket.public_options.udp_send_buffer_bytes
                        == entry.udp_send_buffer_bytes
                    && socket.public_options.udp_receive_buffer_bytes
                        == entry.udp_receive_buffer_bytes
                    && socket.public_options.ip_time_to_live
                        == entry.ip_time_to_live
                    && socket.public_options.ip_type_of_service
                        == entry.ip_type_of_service
                    && !entry.dont_fragment.mixed
                    && socket.public_options.ip_dont_fragment
                        == entry.dont_fragment.active
                    && socket.public_options.bound_device_size
                        == entry.bound_device_size
                    && socket.public_options.bound_device
                        == entry.bound_device) {
                    channel = entry.channel.lock();
                    if (channel != nullptr) {
                        local = entry.endpoint;
                        socket.effective_ipv6_only =
                            entry.ipv6_only;
                        return 0;
                    }
                    continue;
                }
                return fail(SRT_EBINDCONFLICT);
            }
        }

        if (candidate->socket.bind(requested)
            != Error::none) {
            return fail(
                SRT_ESOCKFAIL,
                candidate->socket.last_system_error());
        }
        const EndpointResult endpoint =
            candidate->socket.local_endpoint();
        if (!endpoint) {
            return fail(
                SRT_ESOCKFAIL,
                endpoint.system_error);
        }
        local = endpoint.endpoint;
        channel = std::move(candidate);
        socket.effective_ipv6_only =
            effective_ipv6_only;
        if (remember(socket, local, effective_ipv6_only, channel,
                {.active = socket.public_options.ip_dont_fragment})
            == SRT_ERROR) {
            channel.reset();
            return SRT_ERROR;
        }
        return 0;
    }

    [[nodiscard]] int register_acquired(SocketRecord& socket, IpEndpoint local,
        std::int32_t effective_ipv6_only,
        const std::shared_ptr<DatagramChannel>& channel,
        BindingDontFragment dont_fragment) noexcept
    {
        std::lock_guard lock(mutex_);
        remove_expired();
        bool acquired_reuseport = false;
        std::uint64_t acquired_socket_cookie = 0;
#if defined(__linux__)
        int enabled = 0;
        socklen_t size = sizeof(enabled);
        if (::getsockopt(static_cast<int>(channel->socket.native_handle()),
                SOL_SOCKET, SO_REUSEPORT, &enabled, &size)
            != 0) {
            return fail(SRT_ESOCKFAIL, errno);
        }
        acquired_reuseport = enabled != 0;
        if (acquired_reuseport) {
            // Descriptor numbers differ after dup(); the kernel cookie identifies
            // the actual socket so it cannot acquire two receive owners.
            size = sizeof(acquired_socket_cookie);
            if (::getsockopt(static_cast<int>(channel->socket.native_handle()),
                    SOL_SOCKET, SO_COOKIE, &acquired_socket_cookie, &size)
                != 0) {
                return fail(SRT_ESOCKFAIL, errno);
            }
        }
#endif
        for (const BindingEntry& entry : entries_) {
            if (conflicts_with(local, effective_ipv6_only,
                    entry.endpoint, entry.ipv6_only)) {
                // The kernel has already admitted the bound native socket.
                // Permit only explicit Linux reuseport members on exactly the
                // same endpoint/device, retaining distinct DatagramChannels.
                if (acquired_reuseport && entry.acquired_reuseport
                    && !entry.caller_reserved
                    && acquired_socket_cookie != entry.acquired_socket_cookie
                    && identical_binding(local, effective_ipv6_only,
                        entry.endpoint, entry.ipv6_only)
                    && socket.public_options.bound_device_size
                        == entry.bound_device_size
                    && socket.public_options.bound_device
                        == entry.bound_device) {
                    continue;
                }
                return fail(SRT_EBINDCONFLICT);
            }
        }
        if (remember(socket, local, effective_ipv6_only, channel, dont_fragment,
                acquired_reuseport, acquired_socket_cookie)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        // Publish the restriction only after successful adoption. Keep it on
        // every surviving member even if another member is later closed.
        if (acquired_reuseport) {
            std::size_t members = 0;
            for (const BindingEntry& entry : entries_) {
                if (identical_binding(local, effective_ipv6_only,
                        entry.endpoint, entry.ipv6_only)) {
                    ++members;
                }
            }
            if (members > 1U) {
                for (BindingEntry& entry : entries_) {
                    if (identical_binding(local, effective_ipv6_only,
                            entry.endpoint, entry.ipv6_only)) {
                        entry.listener_only = true;
                    }
                }
            }
        }
        return 0;
    }

    [[nodiscard]] int reserve_caller(
        const std::shared_ptr<DatagramChannel>& channel) noexcept
    {
        std::lock_guard lock(mutex_);
        for (BindingEntry& entry : entries_) {
            if (entry.channel.lock() != channel) {
                continue;
            }
            if (entry.listener_only) {
                return fail(SRT_EINVOP);
            }
            // Serialize caller setup with a later group adoption. A single
            // adopted reuseport socket retains its existing caller support.
            if (entry.acquired_reuseport) {
                entry.caller_reserved = true;
            }
            return 0;
        }
        return fail(SRT_EINVOP);
    }

private:
    static int configure_socket(
        SocketRecord& socket,
        IpEndpoint requested,
        bool explicit_binding,
        DatagramChannel& channel,
        std::int32_t& effective_ipv6_only) noexcept
    {
        if (explicit_binding
            && requested.is_ipv6()
            && requested.is_wildcard()
            && socket.public_options.ipv6_only == -1) {
            return fail(SRT_EINVPARAM);
        }
        if (!channel.socket.valid()) {
            return fail(
                SRT_ECONNSETUP,
                channel.socket.open_system_error());
        }
        if (channel.socket.set_send_buffer_size(
                socket.public_options
                    .udp_send_buffer_bytes)
                != Error::none
            || channel.socket.set_receive_buffer_size(
                   socket.public_options
                       .udp_receive_buffer_bytes)
                != Error::none) {
            return fail(
                SRT_ESOCKFAIL,
                channel.socket.last_system_error());
        }
        if (requested.is_ipv6()) {
            if (socket.public_options.ipv6_only != -1
                && channel.socket.set_ipv6_only(
                       socket.public_options.ipv6_only != 0)
                    != Error::none) {
                return fail(SRT_ESOCKFAIL, channel.socket.last_system_error());
            }
            const UdpIntegerOptionResult actual = channel.socket.ipv6_only();
            if (!actual) {
                return fail(SRT_ESOCKFAIL, actual.system_error);
            }
            effective_ipv6_only = actual.value;
        }
        if (apply_native_network_options(
                socket.public_options, channel.socket)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        if (socket.public_options.bound_device_size != 0U) {
            const std::string_view device{
                socket.public_options.bound_device.data(),
                socket.public_options.bound_device_size};
            const Error result = channel.socket.set_bind_to_device(device);
            if (result == Error::unsupported) {
                return fail(SRT_EINVOP);
            }
            if (result != Error::none) {
                return fail(
                    SRT_ESOCKFAIL,
                    channel.socket.last_system_error());
            }
        }

        return 0;
    }

    [[nodiscard]] int remember(const SocketRecord& socket, IpEndpoint endpoint,
        std::int32_t effective_ipv6_only,
        const std::shared_ptr<DatagramChannel>& channel,
        BindingDontFragment dont_fragment, bool acquired_reuseport = false,
        std::uint64_t acquired_socket_cookie = 0) noexcept
    {
        try {
            entries_.push_back({
                .endpoint = endpoint,
                .ipv6_only = effective_ipv6_only,
                .udp_send_buffer_bytes =
                    socket.public_options.udp_send_buffer_bytes,
                .udp_receive_buffer_bytes =
                    socket.public_options.udp_receive_buffer_bytes,
                .ip_time_to_live = socket.public_options.ip_time_to_live,
                .ip_type_of_service = socket.public_options.ip_type_of_service,
                .dont_fragment = dont_fragment,
                .bound_device = socket.public_options.bound_device,
                .bound_device_size = socket.public_options.bound_device_size,
                .reusable = socket.public_options.reuse_address,
                .acquired_reuseport = acquired_reuseport,
                .acquired_socket_cookie = acquired_socket_cookie,
                .channel = channel,
            });
            return 0;
        } catch (const std::bad_alloc&) {
            return fail(SRT_ENOBUF);
        } catch (...) {
            return fail(SRT_ESYSOBJ);
        }
    }

    void remove_expired() noexcept
    {
        entries_.erase(
            std::remove_if(
                entries_.begin(), entries_.end(),
                [](const BindingEntry& entry) {
                    return entry.channel.expired();
                }),
            entries_.end());
    }

    ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::binding>
        mutex_;
    std::vector<BindingEntry> entries_;
};

[[nodiscard]] BindingRegistry& binding_registry()
{
    return ProcessOwned<BindingRegistry>::get();
}

[[nodiscard]] int bind_endpoint(
    SocketRecord& socket,
    IpEndpoint endpoint,
    bool explicit_binding) noexcept
{
    std::shared_ptr<DatagramChannel> channel;
    IpEndpoint local;
    if (binding_registry().bind_new(
            socket, endpoint, explicit_binding, channel, local)
        == SRT_ERROR) {
        return SRT_ERROR;
    }

    socket.channel = std::move(channel);
    socket.local_endpoint = local;
    socket.has_local_endpoint = true;
    socket.open_time_microseconds = srt_time_now();
    socket.state = SRTS_OPENED;
    return 0;
}

[[nodiscard]] int adopt_endpoint(
    SocketRecord& socket,
    UDPSOCKET native_socket) noexcept
{
    UdpSocket acquired = UdpSocket::acquire_native(
        static_cast<std::uintptr_t>(native_socket));
    if (!acquired.valid()) {
        return fail(
            SRT_EINVPARAM,
            acquired.open_system_error());
    }

    std::shared_ptr<DatagramChannel> channel;
    try {
        channel = std::make_shared<DatagramChannel>(
            std::move(acquired));
    } catch (const std::bad_alloc&) {
        (void)acquired.release_native();
        return fail(SRT_ENOBUF);
    } catch (...) {
        (void)acquired.release_native();
        return fail(SRT_ESYSOBJ);
    }
    if (channel->socket.set_send_buffer_size(
            socket.public_options.udp_send_buffer_bytes)
            != Error::none
        || channel->socket.set_receive_buffer_size(
               socket.public_options.udp_receive_buffer_bytes)
            != Error::none) {
        (void)channel->socket.release_native();
        return fail(SRT_ESOCKFAIL, channel->socket.last_system_error());
    }
    if (apply_native_network_options(socket.public_options, channel->socket)
        == SRT_ERROR) {
        (void)channel->socket.release_native();
        return SRT_ERROR;
    }
    if (socket.public_options.bound_device_size != 0U) {
        const std::string_view device {
            socket.public_options.bound_device.data(),
            socket.public_options.bound_device_size};
        const Error result = channel->socket.set_bind_to_device(device);
        if (result != Error::none) {
            (void)channel->socket.release_native();
            return fail(result == Error::unsupported
                    ? SRT_EINVOP : SRT_ESOCKFAIL,
                channel->socket.last_system_error());
        }
    } else if (UdpSocket::bind_to_device_supported()) {
        const UdpDeviceOptionResult actual =
            channel->socket.bound_device();
        if (!actual) {
            (void)channel->socket.release_native();
            return fail(SRT_ESOCKFAIL, actual.system_error);
        }
        socket.public_options.bound_device.fill('\0');
        std::copy(actual.name.begin(),
            actual.name.begin()
                + static_cast<std::ptrdiff_t>(actual.size),
            socket.public_options.bound_device.begin());
        socket.public_options.bound_device_size =
            static_cast<std::uint8_t>(actual.size);
    }
    const EndpointResult local = channel->socket.local_endpoint();
    if (!local) {
        (void)channel->socket.release_native();
        return fail(SRT_ESOCKFAIL, local.system_error);
    }
    std::int32_t effective_ipv6_only = -1;
    if (local.endpoint.is_ipv6()) {
        const UdpIntegerOptionResult actual =
            channel->socket.ipv6_only();
        if (!actual) {
            (void)channel->socket.release_native();
            return fail(SRT_ESOCKFAIL, actual.system_error);
        }
        effective_ipv6_only = actual.value;
    }
    BindingDontFragment dont_fragment;
    const auto actual_df =
        channel->socket.dont_fragment_policy(dont_fragment.mixed);
    if (actual_df) {
        dont_fragment.active = actual_df.value != 0;
    } else if (actual_df.error != Error::unsupported) {
        (void)channel->socket.release_native();
        return fail(SRT_ESOCKFAIL, actual_df.system_error);
    }
    if (binding_registry().register_acquired(
            socket, local.endpoint, effective_ipv6_only, channel, dont_fragment)
        == SRT_ERROR) {
        (void)channel->socket.release_native();
        return SRT_ERROR;
    }

    socket.public_options.ip_dont_fragment = dont_fragment.active;
    socket.effective_ipv6_only = effective_ipv6_only;
    socket.channel = std::move(channel);
    socket.local_endpoint = local.endpoint;
    socket.has_local_endpoint = true;
    socket.open_time_microseconds = srt_time_now();
    socket.state = SRTS_OPENED;
    return 0;
}

} // namespace

int decode_ip_endpoint(
    const sockaddr* name, int name_size, IpEndpoint& endpoint,
    bool allow_zero_port) noexcept
{
    if (name == nullptr
        || name_size < static_cast<int>(sizeof(sockaddr))) {
        return fail(SRT_EINVPARAM);
    }

    if (name->sa_family == AF_INET) {
        if (name_size < static_cast<int>(sizeof(sockaddr_in))) {
            return fail(SRT_EINVPARAM);
        }
        sockaddr_in address{};
        std::memcpy(&address, name, sizeof(address));
        endpoint = to_endpoint(address);
    } else if (name->sa_family == AF_INET6) {
        if (name_size < static_cast<int>(sizeof(sockaddr_in6))) {
            return fail(SRT_EINVPARAM);
        }
        sockaddr_in6 address{};
        std::memcpy(&address, name, sizeof(address));
        endpoint = to_endpoint(address);
    } else {
        return fail(SRT_EINVPARAM);
    }
    if (!allow_zero_port && endpoint.port == 0U) {
        return fail(SRT_EINVPARAM);
    }
    return 0;
}

int write_ip_endpoint(
    IpEndpoint endpoint, sockaddr* name, int* name_size) noexcept
{
    if (name == nullptr || name_size == nullptr) {
        return fail(SRT_EINVPARAM);
    }
    if (endpoint.is_ipv4()) {
        if (*name_size < static_cast<int>(sizeof(sockaddr_in))) {
            return fail(SRT_EINVPARAM);
        }
        const sockaddr_in address = to_ipv4_sockaddr(endpoint);
        std::memcpy(name, &address, sizeof(address));
        *name_size = static_cast<int>(sizeof(address));
    } else {
        if (*name_size < static_cast<int>(sizeof(sockaddr_in6))) {
            return fail(SRT_EINVPARAM);
        }
        const sockaddr_in6 address = to_ipv6_sockaddr(endpoint);
        std::memcpy(name, &address, sizeof(address));
        *name_size = static_cast<int>(sizeof(address));
    }
    return 0;
}

int bind_socket(
    SocketRecord* socket, const sockaddr* name, int name_size) noexcept
{
    IpEndpoint endpoint;
    if (decode_ip_endpoint(
            name, name_size, endpoint, true) == SRT_ERROR) {
        return SRT_ERROR;
    }
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    std::lock_guard lock(socket->mutex);
    if (socket->state == SRTS_CLOSED) {
        return fail(SRT_EINVSOCK);
    }
    if (socket->state != SRTS_INIT) {
        return fail(SRT_EINVOP);
    }

    return bind_endpoint(*socket, endpoint, true);
}

int bind_acquired_socket(
    SocketRecord* socket,
    UDPSOCKET native_socket) noexcept
{
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    std::lock_guard lock(socket->mutex);
    if (socket->state == SRTS_CLOSED) {
        return fail(SRT_EINVSOCK);
    }
    if (socket->state != SRTS_INIT) {
        return fail(SRT_EINVOP);
    }
    return adopt_endpoint(*socket, native_socket);
}

int reserve_caller_channel(SocketRecord& socket) noexcept
{
    return binding_registry().reserve_caller(socket.channel);
}

int bind_any_socket(
    SocketRecord& socket, IpAddressFamily family) noexcept
{
    std::lock_guard lock(socket.mutex);
    if (socket.state == SRTS_CLOSED) {
        return fail(SRT_EINVSOCK);
    }
    if (socket.state != SRTS_INIT) {
        return socket.state == SRTS_OPENED
            ? 0
            : fail(SRT_EINVOP);
    }
    return bind_endpoint(socket,
        family == IpAddressFamily::ipv4
        ? IpEndpoint::any()
        : IpEndpoint::ipv6_any(),
        false);
}

int get_socket_name(
    SocketRecord& socket, sockaddr* name, int* name_size) noexcept
{
    if (name == nullptr || name_size == nullptr) {
        return fail(SRT_EINVPARAM);
    }

    std::lock_guard lock(socket.mutex);
    if (socket.state == SRTS_CLOSED) {
        return fail(SRT_EINVSOCK);
    }
    if (!socket.has_local_endpoint || socket.channel == nullptr) {
        return fail(SRT_ENOCONN);
    }
    const auto endpoint = socket.has_connected_local_endpoint
            && (socket.state == SRTS_CONNECTED || socket.state == SRTS_BROKEN
                || socket.state == SRTS_CLOSING)
        ? socket.connected_local_endpoint
        : socket.local_endpoint;
    return write_ip_endpoint(endpoint, name, name_size);
}

} // namespace robotweax::srt::compat
