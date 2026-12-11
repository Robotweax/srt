#pragma once

#include "robotweax/srt/socket_options.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <array>
#include <cstdint>

namespace robotweax::srt::compat {

struct PublicSocketOptions {
    bool send_synchronous = true;
    bool receive_synchronous = true;
    std::int32_t send_timeout_milliseconds = -1;
    std::int32_t receive_timeout_milliseconds = -1;
    std::int32_t flow_window_packets = 25'600;
    std::int32_t send_buffer_bytes = 12'058'624;
    std::int32_t receive_buffer_bytes = 12'058'624;
    std::int32_t udp_send_buffer_bytes = 65'536;
    std::int32_t udp_receive_buffer_bytes = 12'288'000;
    std::int64_t maximum_bandwidth_bytes_per_second = -1;
#ifdef ENABLE_MAXREXMITBW
    std::int64_t maximum_retransmission_bandwidth_bytes_per_second = -1;
#endif
    std::int64_t input_bandwidth_bytes_per_second = 0;
    std::int64_t minimum_input_bandwidth_bytes_per_second = 0;
    std::int32_t overhead_bandwidth_percent = 25;
    bool tsbpd_mode = true;
    bool drift_tracer = true;
    bool too_late_packet_drop = true;
    std::int32_t sender_drop_delay_milliseconds = 0;
    bool periodic_nak = true;
    std::int32_t maximum_reorder_tolerance_packets = 0;
    std::int32_t receiver_latency_milliseconds = 120;
    std::int32_t peer_latency_milliseconds = 0;
    std::int32_t maximum_segment_size = 1'500;
    std::int32_t maximum_payload_size = SRT_LIVE_DEF_PLSIZE;
    std::int32_t retransmission_algorithm = 1;
    bool message_api = true;
    bool data_sender = false;
    SRT_TRANSTYPE transmission_type = SRTT_LIVE;
    std::int32_t connection_timeout_milliseconds = 3'000;
    std::int32_t minimum_peer_srt_version = 0x0001'0000;
    std::int32_t peer_idle_timeout_milliseconds = 5'000;
    bool linger_enabled = false;
    std::int32_t linger_seconds = 0;
    bool rendezvous = false;
    bool reuse_address = true;
    bool group_connect = false;
    std::int32_t ipv6_only = -1;
    std::int32_t ip_time_to_live = 64;
    std::int32_t ip_type_of_service = 0xB8;
    bool ip_type_of_service_explicit = false;
    bool ip_dont_fragment = false;
    std::array<char, maximum_network_device_name_size> bound_device {};
    std::uint8_t bound_device_size = 0;
    StreamId stream_id {};
    std::int32_t identity_advertisement = ROBOTWEAX_SRT_IDENTITY_OFF;
    bool shared_handshake_key = false;
    // `*_required` is the strict bilateral setting a connection negotiates.
    // `*_if_offered` is a Listener policy resolved per admission: it becomes
    // `required` when the peer offers the extension and is cleared otherwise,
    // so accepted sockets only ever carry the strict setting.
    bool standby_rtt_required = false;
    bool standby_rtt_if_offered = false;
    std::int32_t npd_policy = ROBOTWEAX_SRT_EXTENSION_OFF;
    bool path_identifier_required = false;
    bool path_identifier_if_offered = false;
    PathIdentifier path_identifier {};
    // Multicast dispatch (SRTO_ROBOTWEAX_MCAST_*). A set group enables
    // dispatch admission on a Listener; a Caller only uses the interface.
    bool multicast_independent = false;
    bool multicast_coordinated = false;
    bool multicast_source_set = false;
    IpEndpoint multicast_source {};
    bool multicast_group_set = false;
    IpEndpoint multicast_group {};
    bool multicast_interface_set = false;
    IpEndpoint multicast_interface {};
    std::int32_t multicast_time_to_live = 1;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    std::int32_t peer_auth_max_setup_per_ip = 2;
    std::int32_t group_commit_timeout_milliseconds = 30'000;
#endif
};

[[nodiscard]] constexpr bool standby_rtt_enabled(
    const PublicSocketOptions& options) noexcept
{
    return options.standby_rtt_required || options.standby_rtt_if_offered;
}

[[nodiscard]] constexpr bool path_identifier_enabled(
    const PublicSocketOptions& options) noexcept
{
    return options.path_identifier_required
        || options.path_identifier_if_offered;
}

[[nodiscard]] constexpr std::int32_t extension_policy(
    bool required, bool if_offered) noexcept
{
    return required  ? ROBOTWEAX_SRT_EXTENSION_REQUIRED
        : if_offered ? ROBOTWEAX_SRT_EXTENSION_IF_OFFERED
                     : ROBOTWEAX_SRT_EXTENSION_OFF;
}

} // namespace robotweax::srt::compat
