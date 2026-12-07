#include "test.hpp"

#include "robotweax/srt/socket_options.hpp"
#include "srt/srt.h"

#include <cstdint>
#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#include <string_view>
#include <vector>

using namespace robotweax::srt;

TEST(socket_options_experimental_controller_is_explicit_build_opt_in)
{
    SocketOptions options;
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    REQUIRE_EQ(options.set_congestion_controller("rwx-fixed-v1"),
        Error::invalid_state);
    CongestionController selected {};
    REQUIRE(!parse_congestion_controller("rwx-fixed-v1", selected));
#else
    CongestionController selected {};
    if (parse_congestion_controller("rwx-fixed-v1", selected)) {
        REQUIRE_EQ(
            options.set_congestion_controller("rwx-fixed-v1"), Error::none);
        REQUIRE(is_experimental_congestion_controller(
            options.congestion_controller()));
        // A transport preset is a bundle: select the provider after applying it.
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::live)),
            Error::none);
        REQUIRE_EQ(options.congestion_controller(), CongestionController::live);
        REQUIRE_EQ(
            options.set_congestion_controller("rwx-fixed-v1"), Error::none);
        REQUIRE_EQ(options.congestion_controller(), selected);
    }
#endif
}

TEST(socket_options_use_reference_srt_buffer_capacities)
{
    const SocketOptions options;
    REQUIRE_EQ(options.send_buffer_packets(), 8'192U);
    REQUIRE_EQ(options.receive_buffer_packets(), 8'192U);
}

TEST(socket_options_validate_every_public_value_category)
{
    SocketOptions options;
    REQUIRE_EQ(options.get(
            SocketOption::minimum_input_bandwidth_bytes_per_second).value,
        0);
    REQUIRE_EQ(options.get(
            SocketOption::maximum_bandwidth_bytes_per_second).value,
        -1);
    REQUIRE_EQ(options.get(SocketOption::drift_tracer).value, 1);
    REQUIRE_EQ(options.set(SocketOption::input_bandwidth_bytes_per_second,
                   200'000),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::minimum_input_bandwidth_bytes_per_second,
                   150'000),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_bandwidth_bytes_per_second,
                   240'000),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::overhead_bandwidth_percent, 20),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::receiver_latency_milliseconds, 300),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 1'316),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_reorder_tolerance_packets,
                   10),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::overhead_bandwidth_percent, 101),
        Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 2), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::drift_tracer, 2),
        Error::invalid_state);
    REQUIRE_EQ(options.set(
                   SocketOption::minimum_input_bandwidth_bytes_per_second,
                   -1),
        Error::invalid_state);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_bandwidth_bytes_per_second,
                   -2),
        Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 2'000),
        Error::invalid_state);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_reorder_tolerance_packets,
                   -1),
        Error::invalid_state);

    REQUIRE_EQ(options.get(SocketOption::input_bandwidth_bytes_per_second).value,
        200'000);
    const auto rate = options.live_rate_configuration();
    REQUIRE_EQ(rate.maximum_bandwidth_bytes_per_second, 240'000U);
    REQUIRE_EQ(rate.minimum_input_bandwidth_bytes_per_second, 150'000U);
    REQUIRE_EQ(rate.overhead_percent, 20U);
    REQUIRE_EQ(rate.maximum_payload_size, 1'316U);
    REQUIRE_EQ(options.get(
            SocketOption::maximum_reorder_tolerance_packets).value,
        10);
}

TEST(socket_options_apply_mss_and_ipv6_header_limits)
{
    SocketOptions options;
    REQUIRE_EQ(options.maximum_segment_size(), 1'500U);
    REQUIRE_EQ(options.maximum_payload_size_limit(), 1'456U);
    REQUIRE_EQ(options.maximum_payload_size_limit(
                   IpAddressFamily::ipv6),
        1'436U);
    const auto ipv4_gcm = options.payload_budget(CryptoMode::aes_gcm);
    REQUIRE(ipv4_gcm);
    REQUIRE_EQ(ipv4_gcm.maximum_datagram_payload_size, 1'456U);
    REQUIRE_EQ(ipv4_gcm.maximum_wire_payload_size, 1'456U);
    REQUIRE_EQ(ipv4_gcm.maximum_plaintext_payload_size, 1'440U);
    const auto ipv6_gcm =
        options.payload_budget(IpAddressFamily::ipv6, CryptoMode::aes_gcm);
    REQUIRE(ipv6_gcm);
    REQUIRE_EQ(ipv6_gcm.maximum_datagram_payload_size, 1'436U);
    REQUIRE_EQ(ipv6_gcm.maximum_plaintext_payload_size, 1'420U);
    REQUIRE_EQ(options.maximum_payload_size_limit(CryptoMode::automatic), 0U);

    REQUIRE_EQ(options.set(
                   SocketOption::maximum_segment_size, 1'280),
        Error::none);
    REQUIRE_EQ(options.maximum_segment_size(), 1'280U);
    REQUIRE_EQ(options.maximum_payload_size_limit(), 1'236U);
    REQUIRE_EQ(options.maximum_payload_size_limit(
                   IpAddressFamily::ipv6),
        1'216U);
    REQUIRE_EQ(options.maximum_payload_size(), 1'236U);

    REQUIRE_EQ(options.set(
                   SocketOption::maximum_segment_size, 1'500),
        Error::none);
    REQUIRE_EQ(options.maximum_payload_size(), 1'456U);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_segment_size, 1'280),
        Error::none);
    options.constrain_to_address_family(
        IpAddressFamily::ipv6);
    REQUIRE_EQ(options.maximum_payload_size(), 1'216U);
    REQUIRE_EQ(
        options.live_rate_configuration().packet_header_size,
        ipv6_srt_packet_overhead);
    REQUIRE_EQ(options.set_packet_filter(
                   "fec,cols:10,rows:5"),
        Error::none);
    REQUIRE_EQ(options.maximum_payload_size(), 1'212U);
    const auto ipv6_fec_gcm =
        options.payload_budget(IpAddressFamily::ipv6, CryptoMode::aes_gcm);
    REQUIRE(ipv6_fec_gcm);
    REQUIRE_EQ(ipv6_fec_gcm.maximum_datagram_payload_size, 1'216U);
    REQUIRE_EQ(ipv6_fec_gcm.packet_filter_overhead_size, 4U);
    REQUIRE_EQ(ipv6_fec_gcm.maximum_wire_payload_size, 1'212U);
    REQUIRE_EQ(ipv6_fec_gcm.maximum_plaintext_payload_size, 1'196U);
    REQUIRE_EQ(options.set_packet_filter({}), Error::none);
    REQUIRE_EQ(options.maximum_payload_size(), 1'216U);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_segment_size, 75),
        Error::invalid_state);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_segment_size, 1'501),
        Error::invalid_state);
}

TEST(socket_options_generate_directional_hsv5_capabilities)
{
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 0), Error::none);
    REQUIRE_EQ(options.set(SocketOption::periodic_nak, 0), Error::none);
    REQUIRE_EQ(options.set(SocketOption::receiver_latency_milliseconds, 450),
        Error::none);
    const auto handshake = options.handshake_parameters();
    // Live sockets with SRTO_TSBPDMODE=0 disable receive-side TSBPD while
    // keeping TSBPDSND so Live peers can apply their own playout delay.
    REQUIRE(
        (handshake.flags
            & static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_send))
        != 0U);
    REQUIRE_EQ(handshake.flags
            & static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive),
        0U);
    REQUIRE_EQ(handshake.flags
            & static_cast<std::uint32_t>(HandshakeExtensionFlag::periodic_nak),
        0U);
    REQUIRE_EQ(handshake.flags
            & static_cast<std::uint32_t>(HandshakeExtensionFlag::crypt),
        0U);
    REQUIRE((handshake.flags
        & static_cast<std::uint32_t>(
            HandshakeExtensionFlag::packet_filter)) != 0U);
    REQUIRE_EQ(handshake.receiver_tsbpd_delay_milliseconds, 450U);

    // A Live peer with TSBPD enabled still negotiates its own receive delay
    // when receiving from a Live socket with SRTO_TSBPDMODE=0.
    SocketOptions player;
    REQUIRE_EQ(player.set(SocketOption::receiver_latency_milliseconds, 200),
        Error::none);
    const auto player_handshake = player.handshake_parameters();
    const auto player_live =
        negotiate_live_options(player_handshake, handshake);
    REQUIRE(player_live.receive_tsbpd);
    REQUIRE_EQ(player_live.receive_delay_milliseconds, 200U);
    REQUIRE(!player_live.send_tsbpd);
    const auto server_live =
        negotiate_live_options(handshake, player_handshake);
    REQUIRE(!server_live.receive_tsbpd);
    REQUIRE_EQ(server_live.receive_delay_milliseconds, 0U);
    REQUIRE(server_live.send_tsbpd);
    REQUIRE_EQ(server_live.peer_receive_delay_milliseconds, 200U);

    // Two Live peers with SRTO_TSBPDMODE=0 disable TSBPD in both directions.
    const auto both_off = negotiate_live_options(handshake, handshake);
    REQUIRE(!both_off.send_tsbpd);
    REQUIRE(!both_off.receive_tsbpd);

    // File mode clears both TSBPDSND and TSBPDRCV.
    SocketOptions file_options;
    REQUIRE_EQ(file_options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    const auto file_handshake = file_options.handshake_parameters();
    REQUIRE_EQ(file_handshake.flags
            & static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_send),
        0U);
    REQUIRE_EQ(file_handshake.flags
            & static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive),
        0U);
}

TEST(socket_options_bound_refresh_rates_below_the_nonce_period)
{
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::key_refresh_rate_packets,
                   SequenceNumber::mask),
        Error::none);
    const auto before = options.crypto_configuration();
    REQUIRE_EQ(before.refresh_rate_packets, SequenceNumber::mask);
    for (const std::int64_t refresh :
        {0x8000'0000LL, 0xffff'ffffLL, 0x1'0000'0000LL}) {
        REQUIRE_EQ(options.set(SocketOption::key_refresh_rate_packets, refresh),
            Error::invalid_state);
        const auto after = options.crypto_configuration();
        REQUIRE_EQ(after.refresh_rate_packets, before.refresh_rate_packets);
        REQUIRE_EQ(
            after.preannouncement_packets, before.preannouncement_packets);
    }
    REQUIRE_EQ(
        options.set(SocketOption::key_refresh_rate_packets, 0), Error::none);
    REQUIRE_EQ(options.crypto_configuration().refresh_rate_packets,
        default_key_refresh_rate);
}

TEST(socket_options_validate_encryption_and_rotation_contract)
{
    SocketOptions options;
    REQUIRE_EQ(options.set_passphrase("short"),
        Error::invalid_state);
    REQUIRE_EQ(options.set_passphrase(
                   "correct horse battery"),
        Error::none);
    REQUIRE(options.encryption_enabled());
    REQUIRE_EQ(options.set(
                   SocketOption::encryption_key_length, 24),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::encryption_key_length, 20),
        Error::invalid_state);
    REQUIRE_EQ(options.set(
                   SocketOption::key_refresh_rate_packets, 10'000),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::key_preannouncement_packets, 1'000),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::key_preannouncement_packets, 5'000),
        Error::invalid_state);
    const auto crypto = options.crypto_configuration();
    REQUIRE_EQ(crypto.key_length, 24U);
    REQUIRE_EQ(crypto.refresh_rate_packets, 10'000U);
    REQUIRE_EQ(crypto.preannouncement_packets, 1'000U);
    REQUIRE((options.handshake_parameters().flags
        & static_cast<std::uint32_t>(
            HandshakeExtensionFlag::crypt)) != 0U);
    REQUIRE_EQ(options.set_passphrase({}), Error::none);
    REQUIRE(!options.encryption_enabled());
}

#ifdef ENABLE_AEAD_API_PREVIEW
TEST(socket_options_enable_gcm_only_through_the_preview_contract)
{
    SocketOptions options;
    REQUIRE_EQ(options.get(SocketOption::crypto_mode).value, 0);
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 3), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(options.get(SocketOption::crypto_mode).value, 2);
    REQUIRE_EQ(options.maximum_payload_size_limit(), 1'440U);
    REQUIRE_EQ(options.maximum_payload_size(), 1'440U);
    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 0), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::rendezvous, 1), Error::none);
    REQUIRE_EQ(options.set(SocketOption::rendezvous, 0), Error::none);
    REQUIRE_EQ(options.set(SocketOption::message_api, 0), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.transmission_type(), TransmissionType::file);
    REQUIRE_EQ(options.congestion_controller(), CongestionController::file);
    REQUIRE(!options.message_api());
    REQUIRE_EQ(options.get(SocketOption::tsbpd_mode).value, 0);
    REQUIRE_EQ(options.maximum_payload_size_limit(), 1'440U);
    REQUIRE_EQ(options.maximum_payload_size(), 1'440U);
    REQUIRE_EQ(options.set(SocketOption::message_api, 1), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::invalid_state);
    REQUIRE_EQ(options.set_congestion_controller("live"), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::live)),
        Error::none);
    REQUIRE(options.message_api());
    REQUIRE_EQ(options.get(SocketOption::tsbpd_mode).value, 1);
    REQUIRE_EQ(options.set_packet_filter("fec,cols:4,rows:1"), Error::none);
    REQUIRE_EQ(options.maximum_payload_size_limit(), 1'436U);

    const auto crypto = options.crypto_configuration();
    REQUIRE_EQ(crypto.mode, CryptoMode::aes_gcm);
    REQUIRE(crypto.enable_aes_gcm);

    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 0), Error::none);
    REQUIRE_EQ(options.maximum_payload_size_limit(), 1'452U);
    REQUIRE_EQ(options.maximum_payload_size(), 1'316U);
    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 0), Error::none);
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 1), Error::none);

    SocketOptions later_scope;
    REQUIRE_EQ(later_scope.set(SocketOption::rendezvous, 1), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::crypto_mode, 0), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::rendezvous, 0), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::message_api, 0), Error::none);
    REQUIRE_EQ(
        later_scope.set(SocketOption::crypto_mode, 2), Error::invalid_state);
    REQUIRE_EQ(later_scope.set(SocketOption::message_api, 1), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::crypto_mode, 0), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::live)),
        Error::none);
    REQUIRE_EQ(later_scope.set_packet_filter("fec,cols:4,rows:1"), Error::none);
    REQUIRE_EQ(later_scope.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(later_scope.maximum_payload_size_limit(), 1'436U);
    REQUIRE_EQ(later_scope.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::invalid_state);

    SocketOptions sensor_after_gcm;
    REQUIRE_EQ(sensor_after_gcm.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(sensor_after_gcm.set_packet_filter(
                   "fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::none);

    SocketOptions gcm_after_sensor;
    REQUIRE_EQ(gcm_after_sensor.set_packet_filter(
                   "fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::none);
    REQUIRE_EQ(gcm_after_sensor.set(SocketOption::crypto_mode, 2), Error::none);
}
TEST(socket_options_gcm_sensor_keeps_best_effort_bundle_and_carrier_budget)
{
    for (const bool gcm_first : {false, true}) {
        SocketOptions options;
        if (gcm_first) {
            REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
        }
        REQUIRE_EQ(
            options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
        REQUIRE(options.requires_authenticated_data());
        REQUIRE_EQ(options.get(SocketOption::tsbpd_mode).value, 0);
        REQUIRE_EQ(options.get(SocketOption::too_late_packet_drop).value, 0);
        REQUIRE_EQ(options.get(SocketOption::periodic_nak).value, 0);
        REQUIRE_EQ(options.get(SocketOption::retransmit_flag).value, 0);
        REQUIRE_EQ(options.maximum_payload_size(), 1'436U);
        REQUIRE_EQ(options.maximum_payload_size_limit(), 1'436U);
        REQUIRE_EQ(
            options.maximum_payload_size_limit(IpAddressFamily::ipv6), 1'416U);
        REQUIRE_EQ(options.set(SocketOption::enforced_encryption, 0),
            Error::invalid_state);
        REQUIRE_EQ(
            options.set(SocketOption::tsbpd_mode, 1), Error::invalid_state);
        REQUIRE_EQ(options.set(SocketOption::too_late_packet_drop, 1),
            Error::invalid_state);
        REQUIRE_EQ(
            options.set_congestion_controller("file"), Error::invalid_state);
    }
    SocketOptions optional;
    REQUIRE_EQ(optional.set(SocketOption::enforced_encryption, 0), Error::none);
    REQUIRE_EQ(optional.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(
        optional.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::invalid_state);
    REQUIRE(!optional.packet_filter_configuration().enabled);
}

TEST(socket_options_gcm_control_preserves_bundle_and_mandatory_encryption)
{
    for (const bool gcm_first : {false, true}) {
        SocketOptions options;
        if (gcm_first) {
            REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
        }
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::control)),
            Error::none);
        REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
        REQUIRE(options.requires_authenticated_data());
        REQUIRE(options.message_api());
        REQUIRE_EQ(
            options.congestion_controller(), CongestionController::control);
        REQUIRE_EQ(options.maximum_payload_size(), 1'440U);
        REQUIRE_EQ(
            options.maximum_payload_size_limit(IpAddressFamily::ipv6), 1'420U);
        REQUIRE_EQ(
            options.set(SocketOption::tsbpd_mode, 1), Error::invalid_state);
        REQUIRE_EQ(options.set(SocketOption::too_late_packet_drop, 1),
            Error::invalid_state);
        REQUIRE_EQ(
            options.set(SocketOption::message_api, 0), Error::invalid_state);
        REQUIRE_EQ(options.set(SocketOption::enforced_encryption, 0),
            Error::invalid_state);
        REQUIRE_EQ(options.set_packet_filter("fec,cols:4,rows:1"),
            Error::invalid_state);
        REQUIRE_EQ(
            options.set_congestion_controller("file"), Error::invalid_state);
        REQUIRE(options.requires_authenticated_data());
        REQUIRE_EQ(options.set(SocketOption::crypto_mode, 1), Error::none);
        REQUIRE(!options.requires_authenticated_data());
    }
    SocketOptions optional;
    REQUIRE_EQ(optional.set(SocketOption::enforced_encryption, 0), Error::none);
    REQUIRE_EQ(optional.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::control)),
        Error::none);
    REQUIRE_EQ(
        optional.set(SocketOption::crypto_mode, 2), Error::invalid_state);
    REQUIRE_EQ(optional.transmission_type(), TransmissionType::control);
    REQUIRE_EQ(optional.get(SocketOption::crypto_mode).value, 0);
    REQUIRE_EQ(optional.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::live)),
        Error::none);
    REQUIRE_EQ(optional.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(optional.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::control)),
        Error::invalid_state);
    REQUIRE_EQ(optional.transmission_type(), TransmissionType::live);
}

#endif

TEST(socket_options_expose_rendezvous_as_a_validated_boolean)
{
    SocketOptions options;
    REQUIRE(!options.rendezvous());
    REQUIRE_EQ(options.get(
            SocketOption::rendezvous).value,
        0);
    REQUIRE_EQ(options.set(
            SocketOption::rendezvous, 1),
        Error::none);
    REQUIRE(options.rendezvous());
    REQUIRE_EQ(options.get(
            SocketOption::rendezvous).value,
        1);
    REQUIRE_EQ(options.set(
            SocketOption::rendezvous, 2),
        Error::invalid_state);
}

TEST(file_transmission_type_applies_stream_and_filecc_defaults)
{
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(
                       TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.transmission_type(),
        TransmissionType::file);
    REQUIRE_EQ(options.congestion_controller(),
        CongestionController::file);
    REQUIRE(!options.message_api());
    REQUIRE_EQ(options.get(SocketOption::tsbpd_mode).value, 0);
    REQUIRE_EQ(options.get(
            SocketOption::too_late_packet_drop).value,
        0);
    REQUIRE_EQ(options.get(SocketOption::periodic_nak).value, 0);
    REQUIRE_EQ(options.get(SocketOption::retransmit_flag).value, 1);
    REQUIRE((options.handshake_parameters().flags
                & static_cast<std::uint32_t>(
                    HandshakeExtensionFlag::retransmit_flag))
        != 0U);
    REQUIRE_EQ(options.maximum_payload_size(),
        maximum_data_payload_size);
    REQUIRE((options.handshake_parameters().flags
        & static_cast<std::uint32_t>(
            HandshakeExtensionFlag::stream)) != 0U);

    REQUIRE_EQ(options.set(SocketOption::message_api, 1),
        Error::none);
    REQUIRE((options.handshake_parameters().flags
        & static_cast<std::uint32_t>(
            HandshakeExtensionFlag::stream)) == 0U);
}

TEST(congestion_controller_selection_is_independent_of_the_mode_bundle)
{
    SocketOptions options;
    REQUIRE_EQ(options.congestion_controller(),
        CongestionController::live);
    REQUIRE_EQ(options.set_congestion_controller("file"),
        Error::none);
    REQUIRE_EQ(options.congestion_controller(),
        CongestionController::file);
    REQUIRE_EQ(options.transmission_type(),
        TransmissionType::live);
    REQUIRE(options.message_api());
    REQUIRE_EQ(options.set_congestion_controller("cubic"),
        Error::invalid_state);
    REQUIRE_EQ(options.set(
            SocketOption::congestion_controller,
            static_cast<std::int64_t>(
                CongestionController::live)),
        Error::none);
    REQUIRE_EQ(options.get(
            SocketOption::congestion_controller).value,
        static_cast<std::int64_t>(
            CongestionController::live));
}

TEST(packet_filter_option_reserves_the_fec_header)
{
    SocketOptions options;
    REQUIRE_EQ(options.set(
            SocketOption::maximum_payload_size,
            maximum_data_payload_size),
        Error::none);
    REQUIRE_EQ(options.set_packet_filter(
            "fec,cols:10,rows:5"),
        Error::none);
    REQUIRE_EQ(options.maximum_payload_size_limit(),
        maximum_data_payload_size - fec_filter_header_size);
    REQUIRE_EQ(options.maximum_payload_size(),
        maximum_data_payload_size - fec_filter_header_size);
    REQUIRE_EQ(options.set(
            SocketOption::maximum_payload_size,
            maximum_data_payload_size),
        Error::invalid_state);
    REQUIRE_EQ(options.packet_filter(),
        std::string_view{"fec,cols:10,rows:5"});

    REQUIRE_EQ(options.set_packet_filter({}), Error::none);
    REQUIRE_EQ(options.maximum_payload_size_limit(),
        maximum_data_payload_size);
}

TEST(sensor_profile_applies_and_locks_its_transport_bundle)
{
    SocketOptions options;
    REQUIRE_EQ(
        options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::none);
    REQUIRE(options.packet_filter_configuration().sensor_profile());
    REQUIRE(options.message_api());
    REQUIRE_EQ(options.transmission_type(), TransmissionType::live);
    REQUIRE_EQ(options.congestion_controller(), CongestionController::live);
    REQUIRE_EQ(options.get(SocketOption::tsbpd_mode).value, 0);
    REQUIRE_EQ(options.get(SocketOption::too_late_packet_drop).value, 0);
    REQUIRE_EQ(options.get(SocketOption::periodic_nak).value, 0);
    REQUIRE_EQ(options.get(SocketOption::retransmit_flag).value, 0);

    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 1), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::too_late_packet_drop, 1),
        Error::invalid_state);
    REQUIRE_EQ(
        options.set(SocketOption::periodic_nak, 1), Error::invalid_state);
    REQUIRE_EQ(
        options.set(SocketOption::retransmit_flag, 1), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::message_api, 0), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::invalid_state);
    REQUIRE_EQ(options.set_congestion_controller("file"), Error::invalid_state);

    // Reapplying LIVE must preserve the profile bundle rather than restoring
    // the ordinary live defaults.
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::live)),
        Error::none);
    REQUIRE_EQ(options.get(SocketOption::tsbpd_mode).value, 0);
    REQUIRE_EQ(options.get(SocketOption::periodic_nak).value, 0);
}

TEST(control_profile_selects_file_cc_with_reliable_message_defaults)
{
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::control)),
        Error::none);
    REQUIRE(options.control_profile());
    REQUIRE_EQ(options.congestion_controller(), CongestionController::control);
    REQUIRE(options.message_api());
    REQUIRE_EQ(options.get(SocketOption::tsbpd_mode).value, 0);
    REQUIRE_EQ(options.get(SocketOption::too_late_packet_drop).value, 0);
    REQUIRE_EQ(options.get(SocketOption::periodic_nak).value, 0);
    REQUIRE_EQ(
        options.get(SocketOption::sender_drop_delay_milliseconds).value, -1);
    REQUIRE_EQ(congestion_controller_name(options.congestion_controller()),
        std::string_view {"control-v1"});
    REQUIRE_EQ(options.set(SocketOption::message_api, 0), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::too_late_packet_drop, 1),
        Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::sender_drop_delay_milliseconds, 0),
        Error::invalid_state);
    REQUIRE_EQ(options.set_packet_filter("fec,cols:4"), Error::invalid_state);
    REQUIRE_EQ(options.set_congestion_controller("file"), Error::invalid_state);

    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::none);
    REQUIRE(!options.control_profile());
    REQUIRE_EQ(options.congestion_controller(), CongestionController::file);
    REQUIRE(!options.message_api());
}

TEST(socket_options_refresh_minimum_preserves_valid_crypto_configuration)
{
    SocketOptions options;
    REQUIRE_EQ(options.set_passphrase("review rotation secret"), Error::none);
    for (const std::int64_t valid : {0, 3, 10'000}) {
        REQUIRE_EQ(options.set(SocketOption::key_refresh_rate_packets, valid),
            Error::none);
        const auto before = options.crypto_configuration();
        for (const std::int64_t invalid : {1, 2}) {
            REQUIRE_EQ(
                options.set(SocketOption::key_refresh_rate_packets, invalid),
                Error::invalid_state);
            const auto after = options.crypto_configuration();
            REQUIRE_EQ(after.refresh_rate_packets, before.refresh_rate_packets);
            REQUIRE_EQ(
                after.preannouncement_packets, before.preannouncement_packets);
        }
        CryptoSession crypto(options.crypto_configuration());
        REQUIRE_EQ(crypto.start_initiator(), Error::none);
    }
    REQUIRE_EQ(
        options.set(SocketOption::key_refresh_rate_packets, 3), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::key_preannouncement_packets, 1), Error::none);
    REQUIRE_EQ(options.set(SocketOption::key_preannouncement_packets, 0),
        Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::key_preannouncement_packets, 2),
        Error::invalid_state);
    REQUIRE_EQ(options.crypto_configuration().preannouncement_packets, 1U);
}

TEST(session_authentication_fec_budget_is_opt_in_and_order_independent)
{
    for (bool auth_first : {false, true}) {
        SocketOptions options;
        const auto ordinary = options.maximum_payload_size_limit();
        REQUIRE(!options.session_authentication());
        if (auth_first)
            REQUIRE_EQ(options.set(SocketOption::session_authentication, 1),
                Error::none);
        REQUIRE_EQ(options.set_packet_filter("fec,cols:2,rows:1"), Error::none);
        if (!auth_first)
            REQUIRE_EQ(options.set(SocketOption::session_authentication, 1),
                Error::none);
        REQUIRE_EQ(options.maximum_payload_size_limit(),
            ordinary - fec_filter_header_size - authenticated_fec_overhead);
        for (auto family : {IpAddressFamily::ipv4, IpAddressFamily::ipv6}) {
            const auto ctr =
                options.payload_budget(family, CryptoMode::aes_ctr);
            const auto gcm =
                options.payload_budget(family, CryptoMode::aes_gcm);
            REQUIRE(ctr);
            REQUIRE(gcm);
            REQUIRE_EQ(ctr.maximum_plaintext_payload_size,
                gcm.maximum_plaintext_payload_size
                    + srt_gcm_authentication_tag_size);
            REQUIRE_EQ(gcm.maximum_plaintext_payload_size
                    + srt_gcm_authentication_tag_size + fec_filter_header_size
                    + authenticated_fec_overhead,
                gcm.maximum_datagram_payload_size);
        }
        REQUIRE_EQ(
            options.set(SocketOption::session_authentication, 0), Error::none);
        REQUIRE_EQ(options.maximum_payload_size_limit(),
            ordinary - fec_filter_header_size);
    }
}

TEST(session_authentication_rejects_insufficient_fec_mss_without_mutation)
{
    SocketOptions options;
    REQUIRE_EQ(
        options.set(SocketOption::maximum_segment_size, 76), Error::none);
    REQUIRE_EQ(options.set_packet_filter("fec,cols:2,rows:1"), Error::none);
    REQUIRE_EQ(options.set(SocketOption::session_authentication, 1),
        Error::invalid_state);
    REQUIRE(!options.session_authentication());
    REQUIRE_EQ(options.set_packet_filter(""), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::session_authentication, 1), Error::none);
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:2,rows:1"), Error::invalid_state);
    REQUIRE(!options.packet_filter_configuration().enabled);
    REQUIRE_EQ(
        options.set(SocketOption::maximum_segment_size, 1500), Error::none);
    REQUIRE_EQ(options.set_packet_filter("fec,cols:2,rows:1"), Error::none);
    const auto before = options.maximum_payload_size_limit();
    REQUIRE_EQ(options.set(SocketOption::maximum_segment_size, 76),
        Error::invalid_state);
    REQUIRE_EQ(options.maximum_payload_size_limit(), before);
}

namespace {

constexpr std::string_view arqfirst_filter =
    "fec,cols:8,rows:8,layout:even,arq:always";

constexpr SocketOption observed_options[] = {
    SocketOption::input_bandwidth_bytes_per_second,
    SocketOption::minimum_input_bandwidth_bytes_per_second,
    SocketOption::maximum_bandwidth_bytes_per_second,
    SocketOption::overhead_bandwidth_percent,
    SocketOption::receiver_latency_milliseconds,
    SocketOption::peer_latency_milliseconds,
    SocketOption::sender_drop_delay_milliseconds,
    SocketOption::drift_tracer,
    SocketOption::tsbpd_mode,
    SocketOption::too_late_packet_drop,
    SocketOption::periodic_nak,
    SocketOption::retransmit_flag,
    SocketOption::maximum_reorder_tolerance_packets,
    SocketOption::send_buffer_packets,
    SocketOption::receive_buffer_packets,
    SocketOption::flow_window_packets,
    SocketOption::maximum_segment_size,
    SocketOption::maximum_payload_size,
    SocketOption::encryption_key_length,
    SocketOption::key_refresh_rate_packets,
    SocketOption::key_preannouncement_packets,
    SocketOption::enforced_encryption,
    SocketOption::rendezvous,
    SocketOption::message_api,
    SocketOption::transmission_type,
    SocketOption::congestion_controller,
    SocketOption::session_authentication,
    SocketOption::experimental_acp1,
};

std::vector<std::int64_t> snapshot_other_options(const SocketOptions& options)
{
    std::vector<std::int64_t> values;
    for (const auto option : observed_options) {
        values.push_back(options.get(option).value);
    }
    values.push_back(static_cast<std::int64_t>(options.packet_filter().size()));
    values.push_back(static_cast<std::int64_t>(options.maximum_payload_size()));
    return values;
}

SocketOptions arqfirst_capable_options()
{
    SocketOptions options;
    REQUIRE_EQ(options.set_packet_filter(arqfirst_filter), Error::none);
    REQUIRE(options.supports_arqfirst_fec());
    return options;
}

} // namespace

TEST(fec_policy_and_tail_probe_default_off_and_change_no_other_option)
{
    const SocketOptions defaults;
    REQUIRE_EQ(defaults.get(SocketOption::fec_policy).value,
        static_cast<std::int64_t>(FecPolicy::always));
    REQUIRE_EQ(defaults.fec_policy(), FecPolicy::always);
    REQUIRE_EQ(defaults.get(SocketOption::sender_tail_probe).value, 0);
    REQUIRE(!defaults.sender_tail_probe());
    REQUIRE(!defaults.supports_arqfirst_fec());

    auto options = arqfirst_capable_options();
    const auto before = snapshot_other_options(options);
    REQUIRE_EQ(options.set(SocketOption::fec_policy,
                   static_cast<std::int64_t>(FecPolicy::arqfirst)),
        Error::none);
    REQUIRE_EQ(options.fec_policy(), FecPolicy::arqfirst);
    REQUIRE_EQ(snapshot_other_options(options), before);
    REQUIRE_EQ(options.set(SocketOption::sender_tail_probe, 1), Error::none);
    REQUIRE(options.sender_tail_probe());
    REQUIRE_EQ(snapshot_other_options(options), before);
    REQUIRE_EQ(options.packet_filter(), arqfirst_filter);
    // The filter string, and therefore the handshake, is untouched.
    REQUIRE_EQ(options.handshake_parameters().flags,
        arqfirst_capable_options().handshake_parameters().flags);

    // Values outside the enumerations are rejected without mutation.
    REQUIRE_EQ(options.set(SocketOption::fec_policy, 2), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::fec_policy, -1), Error::invalid_state);
    REQUIRE_EQ(
        options.set(SocketOption::sender_tail_probe, 2), Error::invalid_state);
    REQUIRE_EQ(options.fec_policy(), FecPolicy::arqfirst);
    REQUIRE(options.sender_tail_probe());

    // Back to the defaults: the probe must go first.
    REQUIRE_EQ(options.set(SocketOption::fec_policy,
                   static_cast<std::int64_t>(FecPolicy::always)),
        Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::sender_tail_probe, 0), Error::none);
    REQUIRE_EQ(options.set(SocketOption::fec_policy,
                   static_cast<std::int64_t>(FecPolicy::always)),
        Error::none);
    REQUIRE_EQ(snapshot_other_options(options), before);
}

TEST(fec_policy_arqfirst_rejects_every_unsupported_combination)
{
    constexpr auto arqfirst = static_cast<std::int64_t>(FecPolicy::arqfirst);
    const auto rejects = [](SocketOptions options) {
        const auto before = snapshot_other_options(options);
        REQUIRE_EQ(options.set(SocketOption::fec_policy, arqfirst),
            Error::invalid_state);
        REQUIRE_EQ(options.fec_policy(), FecPolicy::always);
        // The probe alone is never accepted either.
        REQUIRE_EQ(options.set(SocketOption::sender_tail_probe, 1),
            Error::invalid_state);
        REQUIRE(!options.sender_tail_probe());
        REQUIRE_EQ(snapshot_other_options(options), before);
    };

    // No filter at all.
    rejects(SocketOptions {});
    {
        // Filter with the default arq:onreq, with arq:never, and row-only
        // or column-only geometries.
        for (const std::string_view filter : {
                 std::string_view {"fec,cols:8,rows:8,layout:even"},
                 std::string_view {"fec,cols:8,rows:8,layout:even,arq:onreq"},
                 std::string_view {"fec,cols:8,rows:8,layout:even,arq:never"},
                 std::string_view {"fec,cols:8,rows:1,arq:always"},
                 std::string_view {"fec,cols:8,rows:-2,arq:always"},
                 std::string_view {"fec,cols:8"},
             }) {
            SocketOptions options;
            REQUIRE_EQ(options.set_packet_filter(filter), Error::none);
            REQUIRE(!options.supports_arqfirst_fec());
            rejects(options);
        }
    }
    {
        // Sensor profile.
        SocketOptions options;
        REQUIRE_EQ(
            options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
            Error::none);
        rejects(options);
    }
    {
        // TSBPD off.
        auto options = arqfirst_capable_options();
        REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 0), Error::none);
        rejects(options);
    }
    {
        // Rendezvous.
        auto options = arqfirst_capable_options();
        REQUIRE_EQ(options.set(SocketOption::rendezvous, 1), Error::none);
        rejects(options);
    }
    {
        // File mode (the filter is dropped from the matrix bundle anyway).
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::file)),
            Error::none);
        rejects(options);
        auto with_filter = arqfirst_capable_options();
        REQUIRE_EQ(with_filter.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::file)),
            Error::none);
        rejects(with_filter);
    }
    {
        // Control profile.
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(TransmissionType::control)),
            Error::none);
        rejects(options);
    }
    {
        // A non-live congestion controller.
        auto options = arqfirst_capable_options();
        REQUIRE_EQ(options.set_congestion_controller("file"), Error::none);
        rejects(options);
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    {
        // Experimental rwx- filters.
        SocketOptions options;
        if (options.set_packet_filter("rwx-repeat-v1") == Error::none) {
            REQUIRE(options.packet_filter_configuration().experimental());
            rejects(options);
        }
    }
#endif
}

TEST(fec_policy_arqfirst_locks_the_accepted_bundle)
{
    auto options = arqfirst_capable_options();
    REQUIRE_EQ(options.set(SocketOption::fec_policy,
                   static_cast<std::int64_t>(FecPolicy::arqfirst)),
        Error::none);
    REQUIRE_EQ(options.set(SocketOption::sender_tail_probe, 1), Error::none);
    const auto before = snapshot_other_options(options);
    // Later changes that would leave the evidence-covered bundle fail and
    // mutate nothing; the connection setup re-check covers negotiation.
    REQUIRE_EQ(options.set(SocketOption::tsbpd_mode, 0), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::rendezvous, 1), Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::file)),
        Error::invalid_state);
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::control)),
        Error::invalid_state);
    REQUIRE_EQ(options.set_congestion_controller("file"), Error::invalid_state);
    REQUIRE_EQ(options.set_packet_filter("fec,cols:8,rows:1,arq:always"),
        Error::invalid_state);
    REQUIRE_EQ(options.set_packet_filter("fec,cols:8,rows:8,arq:onreq"),
        Error::invalid_state);
    REQUIRE_EQ(options.set_packet_filter({}), Error::invalid_state);
    REQUIRE_EQ(
        options.set_packet_filter("fec-sensor-v1,cols:4,rows:1,arq:never"),
        Error::invalid_state);
    REQUIRE_EQ(snapshot_other_options(options), before);
    REQUIRE_EQ(options.packet_filter(), arqfirst_filter);
    // Another matrix arq:always geometry stays acceptable.
    REQUIRE_EQ(
        options.set_packet_filter("fec,cols:4,rows:2,arq:always"), Error::none);
    REQUIRE_EQ(options.fec_policy(), FecPolicy::arqfirst);
    REQUIRE(options.sender_tail_probe());
    // Re-selecting live keeps the bundle and the options.
    REQUIRE_EQ(options.set(SocketOption::transmission_type,
                   static_cast<std::int64_t>(TransmissionType::live)),
        Error::none);
    REQUIRE_EQ(options.fec_policy(), FecPolicy::arqfirst);
    REQUIRE(options.supports_arqfirst_fec());
}

#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
TEST(socket_options_peer_authentication_is_unavailable_by_default)
{
    REQUIRE_EQ(srt_startup(), 0);
    const auto socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    for (auto option : {SRTO_ROBOTWEAX_PEERAUTH_POLICY,
             SRTO_ROBOTWEAX_PEERAUTH_KEY, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
             SRTO_ROBOTWEAX_PEERAUTH_OFFERED, SRTO_ROBOTWEAX_PEERAUTH_PEER}) {
        int value = 1, size = sizeof(value);
        REQUIRE_EQ(srt_setsockflag(socket, option, &value, size), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        REQUIRE_EQ(srt_getsockflag(socket, option, &value, &size), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    }
    // The answer does not depend on socket state: a listening socket must
    // not report SRT_ECONNSOCK for an option this build does not have.
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(socket, reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)),
        0);
    REQUIRE_EQ(srt_listen(socket, 1), 0);
    for (auto option : {SRTO_ROBOTWEAX_PEERAUTH_POLICY,
             SRTO_ROBOTWEAX_PEERAUTH_KEY, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED}) {
        int value = 1;
        REQUIRE_EQ(
            srt_setsockflag(socket, option, &value, sizeof(value)), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    }
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}
#endif
