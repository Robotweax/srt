#include "test.hpp"
#include "ipv6_probe.hpp"

#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/udp.hpp"
#include "udp_buffer_policy.hpp"
#include "udp_receive_batch.hpp"
#include "srt.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <charconv>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string_view>
#include <vector>
#include <cstddef>
#include <thread>
#include <utility>
#if !defined(_WIN32)
#include <unistd.h>
#endif

using namespace robotweax::srt;

namespace {

struct BufferNotices {
    BufferNotices()
    {
        detail::collect_udp_buffer_notices = true;
        detail::udp_buffer_notice_count = 0;
    }
    ~BufferNotices()
    {
        detail::collect_udp_buffer_notices = false;
        detail::udp_buffer_notice_count = 0;
    }
};

struct BufferModel {
    std::int32_t current = 8192;
    std::int32_t maximum = 1'048'576;
    bool clamp = false;
    detail::UdpBufferPolicy policy {false, ENOBUFS, EINVAL};
    std::vector<std::int32_t> requests;
    unsigned reads = 0;
    int set_error = 0;
    int read_error = 0;

    int set(std::int32_t value)
    {
        requests.push_back(value);
        if (set_error != 0)
            return set_error;
        if (value > maximum && !clamp)
            return policy.capacity_error;
        current = std::min(value, maximum);
        return 0;
    }
    int get(std::int32_t& value)
    {
        ++reads;
        value = policy.doubled_readback ? current * 2 : current;
        return read_error;
    }
    int configure(std::int32_t requested,
        detail::UdpBufferKind kind = detail::UdpBufferKind::receive)
    {
        return detail::configure_udp_buffer(
            requested, kind, policy,
            [&](std::int32_t value) {
                return set(value);
            },
            [&](std::int32_t& value) {
                return get(value);
            });
    }
};

} // namespace

TEST(udp_buffer_success_reads_back_clamping_and_linux_bookkeeping)
{
    for (bool doubled : {false, true}) {
        for (std::int32_t maximum : {32'768, 65'536, 131'072}) {
            BufferNotices notices;
            BufferModel model;
            model.clamp = true;
            model.maximum = maximum;
            model.policy.doubled_readback = doubled;
            REQUIRE_EQ(model.configure(65'536), 0);
            REQUIRE_EQ(model.requests.size(), 1U);
            REQUIRE_EQ(model.reads, 1U);
            REQUIRE_EQ(detail::udp_buffer_notice_count, 1U);
            const auto notice = detail::udp_buffer_notices[0];
            REQUIRE_EQ(notice.kind, detail::UdpBufferKind::receive);
            REQUIRE_EQ(notice.requested, 65'536);
            REQUIRE_EQ(notice.effective, std::min(maximum, 65'536));
            REQUIRE_EQ(
                notice.kernel_bytes, notice.effective * (doubled ? 2 : 1));
            REQUIRE_EQ(notice.attempts, 1U);
            REQUIRE(!notice.fallback);
        }
    }
}

TEST(udp_buffer_capacity_search_grows_to_supported_size_without_shrinking)
{
    // Native Windows WSAENOBUFS is not POSIX ENOBUFS. Exercise both identities.
    for (int capacity_error : {ENOBUFS, 10055}) {
        for (std::int32_t maximum : {64'000, 262'145, 1'048'576}) {
            BufferNotices notices;
            BufferModel model;
            model.policy.capacity_error = capacity_error;
            model.maximum = maximum;
            const auto original = model.current;
            REQUIRE_EQ(model.configure(12'288'000), 0);
            REQUIRE_EQ(model.current, maximum);
            REQUIRE(model.requests.size() <= 32U);
            REQUIRE(std::all_of(
                model.requests.begin(), model.requests.end(), [&](auto value) {
                    return value > original && value <= 12'288'000;
                }));
            const auto notice = detail::udp_buffer_notices[0];
            REQUIRE_EQ(notice.effective, maximum);
            REQUIRE_EQ(notice.attempts, model.requests.size());
            REQUIRE(notice.fallback);
        }
    }
}

TEST(udp_buffer_capacity_search_preserves_existing_buffer_and_is_bounded)
{
    BufferNotices notices;
    BufferModel model;
    model.current = model.maximum = 262'144;
    REQUIRE_EQ(model.configure((std::numeric_limits<std::int32_t>::max)()), 0);
    REQUIRE_EQ(model.current, 262'144);
    REQUIRE(model.requests.size() <= 32U);
    REQUIRE_EQ(detail::udp_buffer_notices[0].effective, 262'144);
    REQUIRE(detail::udp_buffer_notices[0].fallback);
}

TEST(udp_buffer_rejected_shrink_does_not_silently_exceed_user_request)
{
    BufferNotices notices;
    BufferModel model;
    model.set_error = ENOBUFS;
    REQUIRE_EQ(model.configure(4096), ENOBUFS);
    REQUIRE_EQ(model.requests.size(), 1U);
    REQUIRE_EQ(model.current, 8192);
    REQUIRE_EQ(detail::udp_buffer_notice_count, 0U);
}

TEST(udp_buffer_unrelated_errors_and_failed_readbacks_remain_errors)
{
    for (int error : {EBADF, EINVAL, EACCES}) {
        BufferNotices notices;
        BufferModel model;
        model.set_error = error;
        REQUIRE_EQ(model.configure(65'536), error);
        REQUIRE_EQ(model.requests.size(), 1U);
        REQUIRE_EQ(model.reads, 0U);
        REQUIRE_EQ(detail::udp_buffer_notice_count, 0U);
    }
    for (bool reject : {false, true}) {
        BufferNotices notices;
        BufferModel model;
        model.set_error = reject ? ENOBUFS : 0;
        model.read_error = EBADF;
        REQUIRE_EQ(model.configure(65'536), EBADF);
        REQUIRE_EQ(model.requests.size(), 1U);
        REQUIRE_EQ(detail::udp_buffer_notice_count, 0U);
    }
}

TEST(udp_buffer_search_does_not_hide_later_set_or_read_errors)
{
    for (bool read_failure : {false, true}) {
        BufferNotices notices;
        BufferModel model;
        REQUIRE_EQ(detail::configure_udp_buffer(
                       65'536, detail::UdpBufferKind::send, model.policy,
                       [&](std::int32_t value) {
                           if (model.requests.empty()) {
                               model.requests.push_back(value);
                               return ENOBUFS;
                           }
                           if (!read_failure)
                               return EACCES;
                           model.read_error = EBADF;
                           return model.set(value);
                       },
                       [&](std::int32_t& value) {
                           return model.get(value);
                       }),
            read_failure ? EBADF : EACCES);
        REQUIRE_EQ(detail::udp_buffer_notice_count, 0U);
    }
}

TEST(udp_buffer_invalid_kernel_sizes_are_not_success)
{
    for (std::int32_t raw : {-1, 0, 1}) {
        BufferNotices notices;
        REQUIRE_EQ(
            detail::configure_udp_buffer(
                65'536, detail::UdpBufferKind::send, {true, ENOBUFS, EINVAL},
                [](std::int32_t) {
                    return 0;
                },
                [&](std::int32_t& value) {
                    value = raw;
                    return 0;
                }),
            EINVAL);
        REQUIRE_EQ(detail::udp_buffer_notice_count, 0U);
    }
}

TEST(udp_buffer_search_retains_clamped_readback_within_attempt_bound)
{
    BufferNotices notices;
    BufferModel model;
    model.maximum = 65'536;
    REQUIRE_EQ(detail::configure_udp_buffer(
                   1'048'576, detail::UdpBufferKind::send, model.policy,
                   [&](std::int32_t value) {
                       if (!model.requests.empty())
                           model.clamp = true;
                       return model.set(value);
                   },
                   [&](std::int32_t& value) {
                       return model.get(value);
                   }),
        0);
    REQUIRE(model.requests.size() <= 32U);
    REQUIRE_EQ(detail::udp_buffer_notices[0].effective, 65'536);
}

TEST(udp_buffer_search_does_not_mistake_rounding_for_the_os_limit)
{
    BufferNotices notices;
    BufferModel model;
    REQUIRE_EQ(detail::configure_udp_buffer(
                   12'288'000, detail::UdpBufferKind::send, model.policy,
                   [&](std::int32_t value) {
                       const int error = model.set(value);
                       if (error == 0)
                           model.current = (model.current / 4096) * 4096;
                       return error;
                   },
                   [&](std::int32_t& value) {
                       return model.get(value);
                   }),
        0);
    REQUIRE(model.requests.size() <= 32U);
    REQUIRE_EQ(detail::udp_buffer_notices[0].effective, model.maximum);
}

TEST(udp_buffer_search_requires_valid_final_readback)
{
    for (bool lost_capacity : {false, true}) {
        BufferNotices notices;
        unsigned reads = 0;
        REQUIRE_EQ(
            detail::configure_udp_buffer(
                8193, detail::UdpBufferKind::send, {false, ENOBUFS, EINVAL},
                [](std::int32_t) {
                    return ENOBUFS;
                },
                [&](std::int32_t& value) {
                    value = ++reads == 1 ? 8192 : 4096;
                    return reads == 1 || lost_capacity ? 0 : EBADF;
                }),
            lost_capacity ? ENOBUFS : EBADF);
        REQUIRE_EQ(detail::udp_buffer_notice_count, 0U);
    }
}

TEST(udp_buffer_native_readbacks_match_send_and_receive_diagnostics)
{
    for (auto family : {IpAddressFamily::ipv4, IpAddressFamily::ipv6}) {
        if (family == IpAddressFamily::ipv6 && !ipv6_loopback_available()) {
            continue;
        }
        UdpSocket original {family};
        REQUIRE(original.valid());
        REQUIRE_EQ(original.bind(family == IpAddressFamily::ipv4
                           ? IpEndpoint::loopback(0)
                           : IpEndpoint::ipv6_loopback(0)),
            Error::none);
        const auto handle = original.release_native();
        UdpSocket socket = UdpSocket::acquire_native(handle);
        REQUIRE(socket.valid());
        BufferNotices notices;
        REQUIRE_EQ(socket.set_send_buffer_size(65'536), Error::none);
        REQUIRE_EQ(socket.set_receive_buffer_size(262'144), Error::none);
        REQUIRE_EQ(detail::udp_buffer_notice_count, 2U);
        for (unsigned i = 0; i < 2; ++i) {
            int raw = 0;
#if defined(_WIN32)
            int size = sizeof(raw);
            const int status = ::getsockopt(static_cast<SOCKET>(handle),
                SOL_SOCKET, i == 0 ? SO_SNDBUF : SO_RCVBUF,
                reinterpret_cast<char*>(&raw), &size);
#else
            socklen_t size = sizeof(raw);
            const int status = ::getsockopt(static_cast<int>(handle),
                SOL_SOCKET, i == 0 ? SO_SNDBUF : SO_RCVBUF, &raw, &size);
#endif
            REQUIRE_EQ(status, 0);
            const auto notice = detail::udp_buffer_notices[i];
            REQUIRE_EQ(notice.kernel_bytes, raw);
            REQUIRE_EQ(notice.kind,
                i == 0 ? detail::UdpBufferKind::send
                       : detail::UdpBufferKind::receive);
            REQUIRE_EQ(notice.requested, i == 0 ? 65'536 : 262'144);
#if defined(__linux__)
            REQUIRE_EQ(notice.effective, raw / 2);
#else
            REQUIRE_EQ(notice.effective, raw);
#endif
            REQUIRE(notice.effective > 0);
        }
    }
}

namespace {

UdpIoResult receive_until_ready(UdpSocket& socket, std::span<std::byte> destination)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{1};
    for (;;) {
        auto result = socket.receive_from(destination);
        if (result.error != Error::would_block) {
            return result;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            return result;
        }
        std::this_thread::yield();
    }
}

} // namespace

TEST(udp_readiness_wait_is_bounded_and_validated)
{
    UdpSocket socket;
    REQUIRE(socket.valid());
    const UdpWaitResult immediate = socket.wait_readable(0);
    REQUIRE(immediate);
    REQUIRE(!immediate.ready);
    REQUIRE_EQ(socket.wait_readable(-2).error, Error::io_error);
}

TEST(udp_socket_accepts_native_buffer_configuration)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    UdpSocket socket;
    UdpSocket ipv6_socket{IpAddressFamily::ipv6};
    REQUIRE(socket.valid());
    REQUIRE(ipv6_socket.valid());
    REQUIRE_EQ(socket.set_send_buffer_size(65'536), Error::none);
    REQUIRE_EQ(socket.set_receive_buffer_size(262'144), Error::none);
    REQUIRE_EQ(socket.set_send_buffer_size(0), Error::invalid_state);
    REQUIRE_EQ(socket.set_receive_buffer_size(0), Error::invalid_state);
    REQUIRE_EQ(socket.set_ipv6_only(true), Error::invalid_state);
    REQUIRE_EQ(ipv6_socket.set_ipv6_only(true), Error::none);
    const UdpIntegerOptionResult enabled =
        ipv6_socket.ipv6_only();
    REQUIRE(enabled);
    REQUIRE_EQ(enabled.value, 1);
    REQUIRE_EQ(ipv6_socket.set_ipv6_only(false), Error::none);
    const UdpIntegerOptionResult disabled =
        ipv6_socket.ipv6_only();
    REQUIRE(disabled);
    REQUIRE_EQ(disabled.value, 0);
}

TEST(udp_socket_maps_ipv4_and_ipv6_traffic_class_options)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    UdpSocket ipv4;
    UdpSocket ipv6{IpAddressFamily::ipv6};
    REQUIRE(ipv4.valid());
    REQUIRE(ipv6.valid());

    REQUIRE_EQ(ipv4.set_ip_time_to_live(42), Error::none);
    REQUIRE_EQ(ipv4.set_ip_type_of_service(0x88), Error::none);
    REQUIRE_EQ(ipv6.set_ip_time_to_live(43), Error::none);
#if defined(_WIN32)
    REQUIRE_EQ(ipv6.set_ip_type_of_service(0x90), Error::unsupported);
#else
    REQUIRE_EQ(ipv6.set_ip_type_of_service(0x90), Error::none);
#endif
    REQUIRE_EQ(ipv4.ip_time_to_live().value, 42);
    REQUIRE_EQ(ipv4.ip_type_of_service().value, 0x88);
    REQUIRE_EQ(ipv6.ip_time_to_live().value, 43);
#if defined(_WIN32)
    REQUIRE_EQ(ipv6.ip_type_of_service().error, Error::unsupported);
#else
    REQUIRE_EQ(ipv6.ip_type_of_service().value, 0x90);
#endif

    REQUIRE_EQ(ipv4.set_ip_time_to_live(0), Error::invalid_state);
    REQUIRE_EQ(ipv4.set_ip_time_to_live(256), Error::invalid_state);
    REQUIRE_EQ(ipv4.set_ip_type_of_service(-1), Error::invalid_state);
    REQUIRE_EQ(ipv4.set_ip_type_of_service(256), Error::invalid_state);
}

TEST(udp_bind_to_device_has_an_explicit_platform_boundary)
{
    UdpSocket socket;
    REQUIRE(socket.valid());
#if defined(__linux__)
    const UdpDeviceOptionResult initial = socket.bound_device();
    REQUIRE(initial);
    REQUIRE(initial.view().empty());
    REQUIRE_EQ(socket.set_bind_to_device({}), Error::none);
#else
    REQUIRE_EQ(socket.set_bind_to_device({}), Error::unsupported);
    REQUIRE_EQ(socket.bound_device().error, Error::unsupported);
#endif
#if defined(__linux__)
    constexpr Error long_name_result = Error::invalid_state;
#else
    constexpr Error long_name_result = Error::unsupported;
#endif
    REQUIRE_EQ(socket.set_bind_to_device(
                   "network-device-name-is-too-long"),
        long_name_result);
}

TEST(ip_endpoint_distinguishes_ipv4_ipv6_and_scope)
{
    const IpEndpoint ipv4 = IpEndpoint::loopback(4'000);
    const IpEndpoint ipv6 = IpEndpoint::ipv6_loopback(4'000);
    const IpEndpoint scoped =
        IpEndpoint::ipv6_loopback(4'000, 7);

    REQUIRE(ipv4.is_ipv4());
    REQUIRE(!ipv4.is_ipv6());
    REQUIRE_EQ(ipv4.address_size(), 4U);
    REQUIRE(ipv6.is_ipv6());
    REQUIRE_EQ(ipv6.address_size(), 16U);
    REQUIRE(!ipv4.is_wildcard());
    REQUIRE(!ipv6.is_wildcard());
    REQUIRE(IpEndpoint::any().is_wildcard());
    REQUIRE(IpEndpoint::ipv6_any().is_wildcard());
    REQUIRE(ipv4 != ipv6);
    REQUIRE(ipv6 != scoped);

    IpEndpoint mapped = IpEndpoint::ipv6_any(4'000);
    mapped.address[10] = 0xffU;
    mapped.address[11] = 0xffU;
    mapped.address[12] = 127U;
    mapped.address[15] = 1U;
    REQUIRE(mapped.is_ipv4_mapped_ipv6());
    REQUIRE_EQ(mapped.wire_family(), IpAddressFamily::ipv4);
    REQUIRE(!ipv6.is_ipv4_mapped_ipv6());
    REQUIRE_EQ(ipv6.wire_family(), IpAddressFamily::ipv6);
    REQUIRE_EQ(ipv4.wire_family(), IpAddressFamily::ipv4);
}

TEST(nonblocking_udp_reports_would_block)
{
    UdpSocket socket;
    REQUIRE(socket.valid());
    REQUIRE_EQ(socket.bind(Ipv4Endpoint::loopback()), Error::none);
    std::array<std::byte, 16> bytes{};
    REQUIRE_EQ(socket.receive_from(bytes).error, Error::would_block);
}

TEST(ipv6_udp_round_trips_peer_and_scope_aware_endpoints)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    UdpSocket sender{IpAddressFamily::ipv6};
    UdpSocket receiver{IpAddressFamily::ipv6};
    REQUIRE(sender.valid());
    REQUIRE(receiver.valid());
    REQUIRE_EQ(sender.bind(IpEndpoint::ipv6_loopback()), Error::none);
    REQUIRE_EQ(receiver.bind(IpEndpoint::ipv6_loopback()), Error::none);

    const EndpointResult sender_address = sender.local_endpoint();
    const EndpointResult receiver_address = receiver.local_endpoint();
    REQUIRE(sender_address);
    REQUIRE(receiver_address);
    REQUIRE(sender_address.endpoint.is_ipv6());
    REQUIRE(receiver_address.endpoint.is_ipv6());

    const std::array payload{
        std::byte{0x52}, std::byte{0x57}, std::byte{0x58}};
    const UdpIoResult sent =
        sender.send_to(payload, receiver_address.endpoint);
    REQUIRE(sent);
    REQUIRE_EQ(sent.bytes_transferred, payload.size());

    std::array<std::byte, 16> received_bytes{};
    const UdpIoResult received =
        receive_until_ready(receiver, received_bytes);
    REQUIRE(received);
    REQUIRE_EQ(received.bytes_transferred, payload.size());
    REQUIRE_EQ(received.peer, sender_address.endpoint);
    REQUIRE(std::equal(payload.begin(), payload.end(),
        received_bytes.begin()));

    REQUIRE_EQ(
        sender.send_to(payload, IpEndpoint::loopback(9'000)).error,
        Error::invalid_state);
}

TEST(hsv5_extension_round_trips_over_loopback_udp)
{
    UdpSocket sender;
    UdpSocket receiver;
    REQUIRE(sender.valid());
    REQUIRE(receiver.valid());
    REQUIRE_EQ(sender.bind(Ipv4Endpoint::loopback()), Error::none);
    REQUIRE_EQ(receiver.bind(Ipv4Endpoint::loopback()), Error::none);
    const auto sender_address = sender.local_endpoint();
    const auto receiver_address = receiver.local_endpoint();
    REQUIRE(sender_address);
    REQUIRE(receiver_address);

    std::array<std::byte, 16> extension{};
    HandshakeExtensionParameters parameters;
    parameters.flags |= static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_send)
        | static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive);
    const auto extension_encoded = encode_handshake_parameters(
        HandshakeExtensionType::handshake_request, parameters, extension);
    REQUIRE(extension_encoded);

    Handshake handshake;
    handshake.version = handshake_version_5;
    handshake.extension_field = 1;
    handshake.request = HandshakeRequest::conclusion;
    handshake.socket_id = 100;
    handshake.syn_cookie = 0x1020'3040U;

    std::array<std::byte, 64> handshake_payload{};
    const auto handshake_encoded = encode_handshake_payload(
        handshake, extension, handshake_payload);
    REQUIRE(handshake_encoded);

    MutablePacketView packet;
    packet.kind = PacketKind::control;
    packet.control.type = ControlType::handshake;
    packet.control.destination_socket_id = 200;
    packet.payload = std::span{handshake_payload}.first(handshake_encoded.bytes_written);
    std::array<std::byte, 80> datagram{};
    const auto packet_encoded = encode_packet(packet, datagram);
    REQUIRE(packet_encoded);

    const auto sent = sender.send_to(
        std::span{datagram}.first(packet_encoded.bytes_written), receiver_address.endpoint);
    REQUIRE(sent);
    REQUIRE_EQ(sent.bytes_transferred, packet_encoded.bytes_written);

    std::array<std::byte, 1500> received_bytes{};
    const auto received = receive_until_ready(receiver, received_bytes);
    REQUIRE(received);
    REQUIRE_EQ(received.peer, sender_address.endpoint);

    const auto decoded_packet = decode_packet(
        std::span{received_bytes}.first(received.bytes_transferred));
    REQUIRE(decoded_packet);
    REQUIRE_EQ(decoded_packet.packet.control.type, ControlType::handshake);
    REQUIRE_EQ(decoded_packet.packet.control.destination_socket_id, 200U);
    const auto decoded_handshake = decode_handshake_payload(decoded_packet.packet.payload);
    REQUIRE(decoded_handshake);
    REQUIRE_EQ(decoded_handshake.handshake.request, HandshakeRequest::conclusion);
    const auto decoded_extension = decode_extension(decoded_handshake.extensions);
    REQUIRE(decoded_extension);
    const auto decoded_parameters = decode_handshake_parameters(decoded_extension.extension);
    REQUIRE(decoded_parameters);
    REQUIRE_EQ(decoded_parameters.parameters.srt_version, parameters.srt_version);
}

namespace {

void require_oversized_datagram_is_discarded(IpAddressFamily family)
{
    UdpSocket sender {family};
    UdpSocket receiver {family};
    REQUIRE(sender.valid());
    REQUIRE(receiver.valid());
    const IpEndpoint bind_address = family == IpAddressFamily::ipv4
        ? IpEndpoint::loopback()
        : IpEndpoint::ipv6_loopback();
    REQUIRE_EQ(sender.bind(bind_address), Error::none);
    REQUIRE_EQ(receiver.bind(bind_address), Error::none);
    const auto sender_address = sender.local_endpoint();
    const auto receiver_address = receiver.local_endpoint();
    REQUIRE(sender_address);
    REQUIRE(receiver_address);

    std::array<std::byte, 1'500> receive_buffer {};
    std::array<std::byte, 1'500> boundary_payload {};
    boundary_payload.front() = std::byte {0x31};
    boundary_payload.back() = std::byte {0x32};
    REQUIRE(sender.send_to(boundary_payload, receiver_address.endpoint));
    const UdpIoResult boundary = receive_until_ready(receiver, receive_buffer);
    REQUIRE(boundary);
    REQUIRE_EQ(boundary.bytes_transferred, boundary_payload.size());
    REQUIRE_EQ(boundary.peer, sender_address.endpoint);
    REQUIRE_EQ(receive_buffer.front(), boundary_payload.front());
    REQUIRE_EQ(receive_buffer.back(), boundary_payload.back());

    std::array<std::byte, 1'501> oversized_payload {};
    const UdpIoResult sent_oversized =
        sender.send_to(oversized_payload, receiver_address.endpoint);
    REQUIRE(sent_oversized);
    REQUIRE_EQ(sent_oversized.bytes_transferred, oversized_payload.size());

    const UdpIoResult oversized = receive_until_ready(receiver, receive_buffer);
    REQUIRE_EQ(oversized.error, Error::buffer_too_small);
    REQUIRE_EQ(oversized.bytes_transferred, receive_buffer.size());
    REQUIRE_EQ(oversized.peer, sender_address.endpoint);
    REQUIRE(oversized.system_error != 0);

    const std::array valid_payload {
        std::byte {0x11}, std::byte {0x22}, std::byte {0x33}};
    REQUIRE(sender.send_to(valid_payload, receiver_address.endpoint));
    const UdpIoResult valid = receive_until_ready(receiver, receive_buffer);
    REQUIRE(valid);
    REQUIRE_EQ(valid.bytes_transferred, valid_payload.size());
    REQUIRE_EQ(valid.peer, sender_address.endpoint);
    REQUIRE(std::equal(
        valid_payload.begin(), valid_payload.end(), receive_buffer.begin()));
}

} // namespace

TEST(udp_reports_and_discards_oversized_ipv4_datagrams)
{
    require_oversized_datagram_is_discarded(IpAddressFamily::ipv4);
}

TEST(udp_reports_and_discards_oversized_ipv6_datagrams)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    require_oversized_datagram_is_discarded(IpAddressFamily::ipv6);
}

// --- Multicast primitives -------------------------------------------------

namespace {

constexpr IpEndpoint ipv4_test_group(std::uint16_t port) noexcept
{
    // 239.255.0.0/16 is administratively scoped; TTL 0 keeps it on-host.
    return {.address = {239, 255, 133, 10}, .port = port};
}

constexpr IpEndpoint ipv6_test_group(std::uint16_t port) noexcept
{
    IpEndpoint group = IpEndpoint::ipv6_any(port);
    group.address[0] = 0xff;
    group.address[1] = 0x01; // interface-local scope
    group.address[15] = 0x42;
    return group;
}

// Whether this host lets a socket join an IPv4 multicast group on the
// loopback interface. Containers without a multicast route refuse
// IP_ADD_MEMBERSHIP with ENODEV; that is an environment limit, not a defect.
[[nodiscard]] bool ipv4_multicast_available()
{
    UdpSocket probe;
    if (!probe.valid() || probe.bind(IpEndpoint::any()) != Error::none) {
        return false;
    }
    return probe.join_multicast(ipv4_test_group(0), IpEndpoint::loopback())
        == Error::none;
}

struct NativeMulticastProbe {
    int system_error = 0;
    bool send_attempted = false;
};

// Membership alone does not prove the interface has a usable send route.
// Check independently of UdpSocket so library failures cannot cause a skip.
[[nodiscard]] NativeMulticastProbe native_ipv6_multicast_send_error(
    IpEndpoint group, std::uint32_t index)
{
    const auto socket = ::socket(AF_INET6, SOCK_DGRAM, 0);
#if defined(_WIN32)
    const auto last_error = [] {
        return ::WSAGetLastError();
    };
    if (socket == INVALID_SOCKET)
#else
    const auto last_error = [] {
        return errno;
    };
    if (socket < 0)
#endif
        return {.system_error = last_error()};
    const int hops = 0;
    const int loop = 1;
    NativeMulticastProbe result;
    if (::setsockopt(socket, IPPROTO_IPV6, IPV6_MULTICAST_IF,
            reinterpret_cast<const char*>(&index), sizeof(index))
            != 0
        || ::setsockopt(socket, IPPROTO_IPV6, IPV6_MULTICAST_HOPS,
               reinterpret_cast<const char*>(&hops), sizeof(hops))
            != 0
        || ::setsockopt(socket, IPPROTO_IPV6, IPV6_MULTICAST_LOOP,
               reinterpret_cast<const char*>(&loop), sizeof(loop))
            != 0) {
        result.system_error = last_error();
    } else {
        sockaddr_in6 destination {};
#if defined(__APPLE__)
        destination.sin6_len = sizeof(destination);
#endif
        destination.sin6_family = AF_INET6;
        destination.sin6_port = htons(9);
        destination.sin6_scope_id = index;
        std::copy(group.address.begin(), group.address.end(),
            destination.sin6_addr.s6_addr);
        const char probe = 'p';
        result.send_attempted = true;
        if (::sendto(socket, &probe, 1, 0,
                reinterpret_cast<const sockaddr*>(&destination),
                sizeof(destination))
            != 1)
            result.system_error = last_error();
    }
#if defined(_WIN32)
    (void)::closesocket(socket);
#else
    (void)::close(socket);
#endif
    return result;
}

[[nodiscard]] bool ipv6_multicast_probe_can_skip(
    NativeMulticastProbe probe, bool required)
{
    if (required || !probe.send_attempted)
        return false;
#if defined(_WIN32)
    return probe.system_error == WSAENETUNREACH
        || probe.system_error == WSAEADDRNOTAVAIL;
#else
#if defined(__APPLE__)
    if (probe.system_error == EHOSTUNREACH)
        return true;
#endif
    return probe.system_error == ENETUNREACH
        || probe.system_error == EADDRNOTAVAIL || probe.system_error == ENODEV;
#endif
}

} // namespace

TEST(udp_ipv6_multicast_probe_skips_only_unavailable_optional_send_routes)
{
#if defined(_WIN32)
    const std::array<int, 2> unavailable {WSAENETUNREACH, WSAEADDRNOTAVAIL};
    const std::array<int, 6> unexpected {
        0, WSAEINVAL, WSAENOTSOCK, WSAEACCES, WSAENOBUFS, WSAEHOSTUNREACH};
#elif defined(__APPLE__)
    const std::array<int, 4> unavailable {
        ENETUNREACH, EADDRNOTAVAIL, ENODEV, EHOSTUNREACH};
    const std::array<int, 5> unexpected {0, EINVAL, EBADF, EACCES, ENOBUFS};
#else
    const std::array<int, 3> unavailable {ENETUNREACH, EADDRNOTAVAIL, ENODEV};
    const std::array<int, 6> unexpected {
        0, EINVAL, EBADF, EACCES, ENOBUFS, EHOSTUNREACH};
#endif
    for (const int error : unavailable) {
        REQUIRE(ipv6_multicast_probe_can_skip({error, true}, false));
        REQUIRE(!ipv6_multicast_probe_can_skip({error, false}, false));
        REQUIRE(!ipv6_multicast_probe_can_skip({error, true}, true));
    }
    for (const int error : unexpected)
        REQUIRE(!ipv6_multicast_probe_can_skip({error, true}, false));
}

TEST(ip_endpoint_classifies_multicast_addresses)
{
    REQUIRE(ipv4_test_group(1).is_multicast());
    REQUIRE((IpEndpoint {.address = {224, 0, 0, 1}}).is_multicast());
    REQUIRE((IpEndpoint {.address = {239, 255, 255, 255}}).is_multicast());
    REQUIRE(!(IpEndpoint {.address = {223, 255, 255, 255}}).is_multicast());
    REQUIRE(!(IpEndpoint {.address = {240, 0, 0, 1}}).is_multicast());
    REQUIRE(!IpEndpoint::loopback().is_multicast());
    REQUIRE(ipv6_test_group(1).is_multicast());
    REQUIRE(!IpEndpoint::ipv6_loopback().is_multicast());
    IpEndpoint almost = IpEndpoint::ipv6_any();
    almost.address[0] = 0xfe;
    almost.address[1] = 0x80;
    REQUIRE(!almost.is_multicast());
}

TEST(udp_multicast_options_validate_arguments_before_touching_the_socket)
{
    UdpSocket ipv4;
    REQUIRE(ipv4.valid());
    // Family mismatch and non-multicast groups are argument errors.
    REQUIRE_EQ(
        ipv4.join_multicast(ipv6_test_group(5'000)), Error::invalid_state);
    REQUIRE_EQ(
        ipv4.join_multicast(IpEndpoint::loopback(5'000)), Error::invalid_state);
    REQUIRE_EQ(ipv4.leave_multicast(IpEndpoint::loopback(5'000)),
        Error::invalid_state);
    REQUIRE_EQ(ipv4.last_system_error(), 0);
    // A multicast address is not an interface selector.
    REQUIRE_EQ(ipv4.join_multicast(ipv4_test_group(5'000), ipv4_test_group(0)),
        Error::invalid_state);
    REQUIRE_EQ(
        ipv4.set_multicast_interface(ipv4_test_group(0)), Error::invalid_state);
    REQUIRE_EQ(ipv4.set_multicast_interface(IpEndpoint::ipv6_loopback()),
        Error::invalid_state);
    // Hop limits are 0..255; unlike unicast TTL, 0 is meaningful (on-host).
    REQUIRE_EQ(ipv4.set_multicast_time_to_live(-1), Error::invalid_state);
    REQUIRE_EQ(ipv4.set_multicast_time_to_live(256), Error::invalid_state);

    // Invalid sockets report io_error with the open error, never success.
    UdpSocket moved_from = std::move(ipv4);
    REQUIRE(!ipv4.valid());
    REQUIRE_EQ(ipv4.set_reuse_address(true), Error::io_error);
    REQUIRE_EQ(ipv4.join_multicast(ipv4_test_group(1)), Error::io_error);
    REQUIRE_EQ(ipv4.set_multicast_time_to_live(1), Error::io_error);
    REQUIRE_EQ(ipv4.set_multicast_loopback(true), Error::io_error);
    REQUIRE_EQ(ipv4.multicast_time_to_live().error, Error::io_error);
    REQUIRE_EQ(ipv4.multicast_loopback().error, Error::io_error);
    REQUIRE(moved_from.valid());
}

TEST(udp_ipv4_multicast_ttl_and_loopback_round_trip)
{
    UdpSocket ipv4;
    REQUIRE(ipv4.valid());
    for (const std::int32_t ttl : {0, 1, 7, 255}) {
        REQUIRE_EQ(ipv4.set_multicast_time_to_live(ttl), Error::none);
        const UdpIntegerOptionResult read = ipv4.multicast_time_to_live();
        REQUIRE(read);
        REQUIRE_EQ(read.value, ttl);
    }
    REQUIRE_EQ(ipv4.set_multicast_loopback(false), Error::none);
    REQUIRE(ipv4.multicast_loopback());
    REQUIRE_EQ(ipv4.multicast_loopback().value, 0);
    REQUIRE_EQ(ipv4.set_multicast_loopback(true), Error::none);
    REQUIRE_EQ(ipv4.multicast_loopback().value, 1);
}

TEST(udp_ipv6_multicast_hops_and_loopback_round_trip)
{
    SKIP_WITHOUT_IPV6_LOOPBACK();
    UdpSocket ipv6(IpAddressFamily::ipv6);
    REQUIRE(ipv6.valid());
    for (const std::int32_t hops : {0, 1, 64, 255}) {
        REQUIRE_EQ(ipv6.set_multicast_time_to_live(hops), Error::none);
        const UdpIntegerOptionResult read = ipv6.multicast_time_to_live();
        REQUIRE(read);
        REQUIRE_EQ(read.value, hops);
    }
    REQUIRE_EQ(ipv6.set_multicast_loopback(false), Error::none);
    REQUIRE_EQ(ipv6.multicast_loopback().value, 0);
    REQUIRE_EQ(ipv6.set_multicast_loopback(true), Error::none);
    REQUIRE_EQ(ipv6.multicast_loopback().value, 1);
    // An IPv6 group on an IPv4 socket and vice versa stay argument errors.
    REQUIRE_EQ(ipv6.join_multicast(ipv4_test_group(1)), Error::invalid_state);
}

TEST(udp_multicast_join_leave_delivers_one_datagram_to_two_local_receivers)
{
    SKIP_UNLESS(ipv4_multicast_available(),
        "no IPv4 multicast membership on this host");

    // Two receivers share the group port through reuse-address, both join.
    UdpSocket first;
    UdpSocket second;
    REQUIRE(first.valid() && second.valid());
    REQUIRE_EQ(first.set_reuse_address(true), Error::none);
    REQUIRE_EQ(second.set_reuse_address(true), Error::none);
    REQUIRE_EQ(first.bind(IpEndpoint::any()), Error::none);
    const EndpointResult bound = first.local_endpoint();
    REQUIRE(bound);
    const IpEndpoint group = ipv4_test_group(bound.endpoint.port);
    REQUIRE_EQ(second.bind(IpEndpoint::any(group.port)), Error::none);
    const auto interface = IpEndpoint::loopback();
    REQUIRE_EQ(first.join_multicast(group, interface), Error::none);
    REQUIRE_EQ(second.join_multicast(group, interface), Error::none);

    // The sender keeps the datagram on this host and loops it back locally.
    UdpSocket sender;
    REQUIRE(sender.valid());
    REQUIRE_EQ(sender.set_multicast_interface(interface), Error::none);
    REQUIRE_EQ(sender.set_multicast_time_to_live(0), Error::none);
    REQUIRE_EQ(sender.set_multicast_loopback(true), Error::none);
    const std::array<std::byte, 5> payload {std::byte {'m'}, std::byte {'c'},
        std::byte {'a'}, std::byte {'s'}, std::byte {'t'}};
    const UdpIoResult sent = sender.send_to(payload, group);
    REQUIRE(sent);
    REQUIRE_EQ(sent.bytes_transferred, payload.size());

    for (UdpSocket* receiver : {&first, &second}) {
        const UdpWaitResult ready = receiver->wait_readable(2'000);
        REQUIRE(ready);
        REQUIRE(ready.ready);
        std::array<std::byte, 64> buffer {};
        const UdpIoResult received = receiver->receive_from(buffer);
        REQUIRE(received);
        REQUIRE_EQ(received.bytes_transferred, payload.size());
        REQUIRE(std::equal(payload.begin(), payload.end(), buffer.begin()));
    }

    // After leaving, a second datagram no longer reaches that receiver.
    REQUIRE_EQ(second.leave_multicast(group, interface), Error::none);
    REQUIRE(sender.send_to(payload, group));
    const UdpWaitResult still = first.wait_readable(2'000);
    REQUIRE(still && still.ready);
    const UdpWaitResult gone = second.wait_readable(200);
    REQUIRE(gone);
    REQUIRE(!gone.ready);
    // Leaving twice is a native failure, reported, not hidden.
    REQUIRE_EQ(second.leave_multicast(group, interface), Error::io_error);
    REQUIRE(second.last_system_error() != 0);
}

TEST(udp_ipv6_multicast_join_and_loopback_delivery)
{
    const char* selected =
        std::getenv("ROBOTWEAX_SRT_TEST_IPV6_MULTICAST_IFINDEX");
    if (selected)
        REQUIRE(ipv6_loopback_available());
    else
        SKIP_WITHOUT_IPV6_LOOPBACK();
    UdpSocket receiver(IpAddressFamily::ipv6);
    REQUIRE(receiver.valid());
    REQUIRE_EQ(receiver.set_reuse_address(true), Error::none);
    REQUIRE_EQ(receiver.bind(IpEndpoint::ipv6_any()), Error::none);
    const EndpointResult bound = receiver.local_endpoint();
    REQUIRE(bound);
    IpEndpoint group = ipv6_test_group(bound.endpoint.port);
    // Interface-local scope needs an explicit interface. Keep the historical
    // index 1 default; qualification namespaces can select a capable device.
    IpEndpoint interface = IpEndpoint::ipv6_any();
    interface.scope_id = 1;
    if (selected) {
        const std::string_view value {selected};
        const auto parsed = std::from_chars(
            value.data(), value.data() + value.size(), interface.scope_id);
        REQUIRE(parsed.ec == std::errc {});
        REQUIRE(parsed.ptr == value.data() + value.size());
        REQUIRE(interface.scope_id != 0);
    }
    group.scope_id = interface.scope_id;
    const auto probe =
        native_ipv6_multicast_send_error(group, interface.scope_id);
    const auto probe_message = "native IPv6 multicast send on ifindex "
        + std::to_string(interface.scope_id)
        + ", system_error=" + std::to_string(probe.system_error)
        + (probe.send_attempted ? " (sendto)" : " (socket/options)");
    if (ipv6_multicast_probe_can_skip(probe, selected != nullptr))
        throw robotweax::srt::test::Skipped(probe_message);
    robotweax::srt::test::require(
        probe.system_error == 0, probe_message.c_str(), __FILE__, __LINE__);
    const Error joined = receiver.join_multicast(group, interface);
    const auto join_message = "join_multicast system_error="
        + std::to_string(receiver.last_system_error());
    robotweax::srt::test::require(
        joined == Error::none, join_message.c_str(), __FILE__, __LINE__);

    UdpSocket sender(IpAddressFamily::ipv6);
    REQUIRE(sender.valid());
    REQUIRE_EQ(sender.set_multicast_interface(interface), Error::none);
    REQUIRE_EQ(sender.set_multicast_time_to_live(0), Error::none);
    REQUIRE_EQ(sender.set_multicast_loopback(true), Error::none);
    const std::array<std::byte, 3> payload {
        std::byte {'v'}, std::byte {'6'}, std::byte {'!'}};
    const UdpIoResult sent = sender.send_to(payload, group);
    const auto send_message =
        "send_to system_error=" + std::to_string(sent.system_error);
    robotweax::srt::test::require(
        sent.error == Error::none, send_message.c_str(), __FILE__, __LINE__);
    REQUIRE_EQ(sent.bytes_transferred, payload.size());
    const UdpWaitResult ready = receiver.wait_readable(2'000);
    REQUIRE(ready && ready.ready);
    std::array<std::byte, 64> buffer {};
    const UdpIoResult received = receiver.receive_from(buffer);
    REQUIRE(received);
    REQUIRE_EQ(received.bytes_transferred, payload.size());
    REQUIRE(std::equal(payload.begin(), payload.end(), buffer.begin()));
    REQUIRE_EQ(receiver.leave_multicast(group, interface), Error::none);
}

#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING)
TEST(udp_socket_receive_batch_keeps_per_datagram_results_in_order)
{
    UdpSocket sender;
    UdpSocket receiver;
    REQUIRE(sender.valid());
    REQUIRE(receiver.valid());
    REQUIRE_EQ(sender.bind(Ipv4Endpoint::loopback()), Error::none);
    REQUIRE_EQ(receiver.bind(Ipv4Endpoint::loopback()), Error::none);
    const auto sender_address = sender.local_endpoint();
    const auto receiver_address = receiver.local_endpoint();
    REQUIRE(sender_address);
    REQUIRE(receiver_address);

    constexpr std::size_t slot_size = 32;
    std::array<std::byte, 4U * slot_size> storage;
    storage.fill(std::byte {0xa5});
    std::array<UdpIoResult, 4> results {};
    UdpIoResult terminal;

    // An empty socket consumes nothing and says why.
    REQUIRE_EQ(
        receiver.receive_batch(storage, slot_size, results, terminal), 0U);
    REQUIRE_EQ(terminal.error, Error::would_block);

    // The second datagram exceeds its slot; its neighbors stay intact.
    const std::array<std::size_t, 3> sizes {8U, slot_size + 9U, slot_size};
    for (std::size_t index = 0; index < sizes.size(); ++index) {
        std::array<std::byte, slot_size + 9U> payload;
        payload.fill(static_cast<std::byte>(index + 1U));
        const auto sent = sender.send_to(
            std::span {payload}.first(sizes[index]), receiver_address.endpoint);
        REQUIRE(sent);
        REQUIRE_EQ(sent.bytes_transferred, sizes[index]);
    }
    REQUIRE(receiver.wait_readable(1000).ready);

    std::size_t consumed = 0;
    for (int attempt = 0; attempt < 100 && consumed < sizes.size(); ++attempt) {
        const auto count = receiver.receive_batch(
            std::span {storage}.subspan(consumed * slot_size), slot_size,
            std::span {results}.subspan(consumed), terminal);
        if (count == 0U) {
            REQUIRE_EQ(terminal.error, Error::would_block);
            REQUIRE(receiver.wait_readable(1000).ready);
        }
        consumed += count;
    }
    REQUIRE_EQ(consumed, sizes.size());
    for (std::size_t index = 0; index < sizes.size(); ++index) {
        REQUIRE_EQ(results[index].peer, sender_address.endpoint);
        const auto slot =
            std::span {storage}.subspan(index * slot_size, slot_size);
        if (sizes[index] > slot_size) {
            REQUIRE_EQ(results[index].error, Error::buffer_too_small);
            REQUIRE_EQ(results[index].bytes_transferred, slot_size);
            continue;
        }
        REQUIRE(results[index]);
        REQUIRE_EQ(results[index].bytes_transferred, sizes[index]);
        REQUIRE(std::all_of(slot.begin(),
            slot.begin() + static_cast<std::ptrdiff_t>(sizes[index]),
            [&](std::byte value) {
                return value == static_cast<std::byte>(index + 1U);
            }));
    }
    // Slots beyond the consumed datagrams are untouched.
    const auto unused = std::span {storage}.subspan(3U * slot_size);
    REQUIRE(std::all_of(unused.begin(), unused.end(), [](std::byte value) {
        return value == std::byte {0xa5};
    }));
    REQUIRE_EQ(
        receiver.receive_batch(storage, slot_size, results, terminal), 0U);
    REQUIRE_EQ(terminal.error, Error::would_block);

    // No usable slot is a caller error, not a drained socket.
    REQUIRE_EQ(receiver.receive_batch(storage, 0U, results, terminal), 0U);
    REQUIRE_EQ(terminal.error, Error::buffer_too_small);
}

TEST(udp_socket_receive_batch_clears_peers_and_clamps_reported_lengths)
{
    constexpr std::size_t slot_size = 32;
    constexpr std::size_t count = 3;
    std::array<std::byte, count * slot_size> storage {};
    std::array<mmsghdr, count> messages {};
    std::array<iovec, count> buffers {};
    std::array<sockaddr_storage, count> peers;
    // Whatever a previous call left in the address storage must not survive.
    std::memset(peers.data(), 0xff, sizeof(peers));

    detail::prepare_receive_batch(
        storage, slot_size, count, messages, buffers, peers);
    for (std::size_t index = 0; index < count; ++index) {
        const auto* bytes =
            reinterpret_cast<const unsigned char*>(&peers[index]);
        REQUIRE(std::all_of(
            bytes, bytes + sizeof(peers[index]), [](unsigned char value) {
                return value == 0U;
            }));
        REQUIRE_EQ(messages[index].msg_hdr.msg_name,
            static_cast<void*>(&peers[index]));
        REQUIRE_EQ(
            static_cast<std::size_t>(messages[index].msg_hdr.msg_namelen),
            sizeof(peers[index]));
        REQUIRE_EQ(messages[index].msg_hdr.msg_iov, &buffers[index]);
        REQUIRE_EQ(
            static_cast<std::size_t>(messages[index].msg_hdr.msg_iovlen), 1U);
        REQUIRE_EQ(buffers[index].iov_base,
            static_cast<void*>(storage.data() + index * slot_size));
        REQUIRE_EQ(buffers[index].iov_len, slot_size);
    }

    // recvmmsg does not report a length above the buffer without MSG_TRUNC.
    // A result that does anyway must not reach the caller as a length beyond
    // the slot, which the caller would use to read the neighbouring slot.
    messages[0].msg_len = 8U;
    messages[1].msg_len = static_cast<unsigned int>(slot_size + 100U);
    messages[2].msg_len = static_cast<unsigned int>(slot_size + 9U);
    messages[2].msg_hdr.msg_flags = MSG_TRUNC;
    std::array<UdpIoResult, count> results {};
    detail::complete_receive_batch(messages, peers, slot_size, count, results);
    REQUIRE(results[0]);
    REQUIRE_EQ(results[0].bytes_transferred, 8U);
    REQUIRE(results[1]);
    REQUIRE_EQ(results[1].bytes_transferred, slot_size);
    REQUIRE_EQ(results[2].error, Error::buffer_too_small);
    REQUIRE_EQ(results[2].bytes_transferred, slot_size);

    // Only the consumed prefix is written.
    std::array<UdpIoResult, count> partial {};
    partial[1].bytes_transferred = 77U;
    detail::complete_receive_batch(messages, peers, slot_size, 1U, partial);
    REQUIRE_EQ(partial[0].bytes_transferred, 8U);
    REQUIRE_EQ(partial[1].bytes_transferred, 77U);
}

TEST(udp_socket_send_batch_delivers_whole_datagrams_in_order)
{
    UdpSocket sender;
    UdpSocket receiver;
    REQUIRE(sender.valid());
    REQUIRE(receiver.valid());
    REQUIRE_EQ(sender.bind(Ipv4Endpoint::loopback()), Error::none);
    REQUIRE_EQ(receiver.bind(Ipv4Endpoint::loopback()), Error::none);
    const auto sender_address = sender.local_endpoint();
    const auto receiver_address = receiver.local_endpoint();
    REQUIRE(sender_address);
    REQUIRE(receiver_address);

    // Equal-length runs, a shorter datagram that ends one, a lone datagram
    // and a longer one: every boundary a segmented submission must respect.
    const std::array<std::size_t, 9> sizes {
        100U, 100U, 100U, 40U, 100U, 7U, 200U, 200U, 200U};
    std::array<std::array<std::byte, 200>, sizes.size()> payloads;
    std::array<std::span<const std::byte>, sizes.size()> datagrams;
    for (std::size_t index = 0; index < sizes.size(); ++index) {
        payloads[index].fill(static_cast<std::byte>(index + 1U));
        datagrams[index] = std::span {payloads[index]}.first(sizes[index]);
    }
    UdpIoResult rejection {.error = Error::io_error};
    // Twice: a socket that had to give up segmentation still delivers.
    for (int round = 0; round < 2; ++round) {
        REQUIRE_EQ(
            sender.send_batch(datagrams, receiver_address.endpoint, rejection),
            sizes.size());
        REQUIRE(rejection);
        for (std::size_t index = 0; index < sizes.size(); ++index) {
            REQUIRE(receiver.wait_readable(1000).ready);
            std::array<std::byte, 256> received;
            const auto result = receiver.receive_from(received);
            REQUIRE(result);
            REQUIRE_EQ(result.peer, sender_address.endpoint);
            REQUIRE_EQ(result.bytes_transferred, sizes[index]);
            REQUIRE(std::all_of(received.begin(),
                received.begin() + static_cast<std::ptrdiff_t>(sizes[index]),
                [&](std::byte value) {
                    return value == static_cast<std::byte>(index + 1U);
                }));
        }
    }

    // An empty batch is accepted whole; a rejection names the first
    // datagram that UDP did not take and leaves the rest unsent.
    REQUIRE_EQ(sender.send_batch({}, receiver_address.endpoint, rejection), 0U);
    REQUIRE(rejection);
    auto wrong_family = receiver_address.endpoint;
    wrong_family.family = IpAddressFamily::ipv6;
    REQUIRE_EQ(sender.send_batch(datagrams, wrong_family, rejection), 0U);
    REQUIRE_EQ(rejection.error, Error::invalid_state);
    std::array<std::byte, 8> none;
    REQUIRE_EQ(receiver.receive_from(none).error, Error::would_block);
}
#endif

TEST(udp_segmentation_is_refused_only_for_segmentation_errors)
{
#if defined(_WIN32)
    REQUIRE(!robotweax::srt::UdpSocket::is_segmentation_refusal(0));
#else
    using robotweax::srt::UdpSocket;
    for (const int error : {EMSGSIZE, EINVAL, EIO, EOPNOTSUPP, ENOPROTOOPT})
        REQUIRE(UdpSocket::is_segmentation_refusal(error));
    // Backpressure, interrupted calls and errors about one peer or route
    // leave segmentation on for the socket's other connections.
    for (const int error :
        {EAGAIN, EWOULDBLOCK, ENOBUFS, ENOMEM, EINTR, EHOSTUNREACH, ENETUNREACH,
            ENETDOWN, ECONNREFUSED, EPERM, EADDRNOTAVAIL})
        REQUIRE(!UdpSocket::is_segmentation_refusal(error));
#endif
}

#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION)
namespace robotweax::srt {
struct UdpSegmentationTestAccess {
    std::int64_t now_ns = 0;
    int error = 0;
    std::size_t attempts = 0;

    std::size_t send(UdpSocket& socket,
        std::span<const std::span<const std::byte>> datagrams,
        IpEndpoint destination, UdpIoResult& rejection)
    {
        const UdpSocket::SegmentationTestHooks hooks {
            .now_ns =
                [](void* context) noexcept {
                    return static_cast<UdpSegmentationTestAccess*>(context)
                        ->now_ns;
                },
            .send_error =
                [](IpEndpoint, std::size_t, void* context) noexcept {
                    auto& test =
                        *static_cast<UdpSegmentationTestAccess*>(context);
                    ++test.attempts;
                    return test.error;
                },
            .context = this,
        };
        return socket.send_batch_impl(
            datagrams, destination, rejection, &hooks);
    }
};
}

namespace {
struct SegmentationFixture {
    static constexpr std::int64_t cooldown_ns = 60'000'000'000;
    UdpSegmentationTestAccess kernel;
    UdpSocket sender;

    void submit(UdpSocket& receiver, std::size_t segment, bool try_segmentation,
        int error = 0)
    {
        std::array<std::byte, 1500> first;
        std::array<std::byte, 1500> second;
        first.fill(std::byte {1});
        second.fill(std::byte {2});
        const std::array<std::span<const std::byte>, 2> datagrams {
            std::span {first}.first(segment),
            std::span {second}.first(segment)};
        const auto address = receiver.local_endpoint();
        REQUIRE(address);
        kernel.error = error;
        const auto attempts = kernel.attempts;
        UdpIoResult rejection;
        REQUIRE_EQ(kernel.send(sender, datagrams, address.endpoint, rejection),
            datagrams.size());
        REQUIRE(rejection);
        REQUIRE_EQ(kernel.attempts - attempts, try_segmentation ? 1U : 0U);
        if (!try_segmentation || error != 0) {
            std::array<std::byte, 1500> received;
            for (const auto datagram : datagrams) {
                REQUIRE(receiver.wait_readable(1000).ready);
                const auto result = receiver.receive_from(received);
                REQUIRE(result);
                REQUIRE_EQ(result.bytes_transferred, segment);
                REQUIRE(std::equal(
                    datagram.begin(), datagram.end(), received.begin()));
            }
        }
    }
};
}

TEST(udp_segmentation_cooldown_is_per_destination_and_expires)
{
    UdpSocket limited;
    UdpSocket healthy;
    auto other_address = IpEndpoint::loopback();
    other_address.address[3] = 2;
    REQUIRE_EQ(limited.bind(IpEndpoint::loopback()), Error::none);
    REQUIRE_EQ(healthy.bind(other_address), Error::none);
    SegmentationFixture fixture;

    fixture.submit(limited, 1100, true, ENETUNREACH);
    fixture.submit(limited, 1100, true, EIO);
    fixture.submit(limited, 1100, false);
    fixture.submit(healthy, 1100, true);
    fixture.submit(healthy, 1100, true, EOPNOTSUPP);
    fixture.submit(limited, 1100, false);
    fixture.submit(healthy, 1100, false);

    fixture.kernel.now_ns = SegmentationFixture::cooldown_ns - 1;
    fixture.submit(limited, 1100, false);
    ++fixture.kernel.now_ns;
    fixture.submit(limited, 1100, true, EIO);
    fixture.submit(healthy, 1100, true);
    fixture.kernel.now_ns += SegmentationFixture::cooldown_ns;
    fixture.submit(limited, 1100, true);
}

TEST(udp_segmentation_mtu_cooldown_preserves_smaller_segments)
{
    for (const int error : {EMSGSIZE, EINVAL}) {
        UdpSocket receiver;
        REQUIRE_EQ(receiver.bind(IpEndpoint::loopback()), Error::none);
        SegmentationFixture fixture;

        fixture.submit(receiver, 1400, true, error);
        fixture.submit(receiver, 1400, false);
        fixture.submit(receiver, 1450, false);
        fixture.submit(receiver, 1100, true);

        fixture.kernel.now_ns = SegmentationFixture::cooldown_ns - 1;
        fixture.submit(receiver, 1400, false);
        ++fixture.kernel.now_ns;
        fixture.submit(receiver, 1400, true);
    }
}
#endif
