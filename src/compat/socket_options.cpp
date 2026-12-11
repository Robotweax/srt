#include "compat/socket_registry.hpp"

#include "compat/error_state.hpp"
#include "compat/buffer_size.hpp"
#include "compat/readiness.hpp"
#include "compat/socket_io.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string_view>
#include <type_traits>

namespace robotweax::srt::compat {
namespace {

constexpr std::int32_t ipv4_udp_header_bytes = 28;
constexpr std::int32_t minimum_srt_buffer_packets = 32;

template <typename Value>
[[nodiscard]] bool read_value(
    const void* source, int source_size, Value& destination) noexcept
{
    static_assert(std::is_trivially_copyable_v<Value>);
    if (source == nullptr || source_size != static_cast<int>(sizeof(Value))) {
        return false;
    }
    std::memcpy(&destination, source, sizeof(Value));
    return true;
}

[[nodiscard]] bool read_boolean(
    const void* source, int source_size, bool& destination) noexcept
{
    static_assert(sizeof(bool) == 1, "The compatible SRT ABI requires 1-byte bool");
    if (source == nullptr) {
        return false;
    }
    if (source_size == static_cast<int>(sizeof(bool))) {
        unsigned char raw = 0;
        std::memcpy(&raw, source, sizeof(raw));
        if (raw > 1U) {
            return false;
        }
        destination = raw != 0U;
        return true;
    }
    std::int32_t compatible_integer = 0;
    if (!read_value(source, source_size, compatible_integer)
        || (compatible_integer != 0 && compatible_integer != 1)) {
        return false;
    }
    destination = compatible_integer != 0;
    return true;
}

template <typename Value>
[[nodiscard]] int write_value(
    void* destination, int* destination_size, Value source) noexcept
{
    static_assert(std::is_trivially_copyable_v<Value>);
    if (destination == nullptr || destination_size == nullptr
        || *destination_size < static_cast<int>(sizeof(Value))) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    std::memcpy(destination, &source, sizeof(Value));
    *destination_size = static_cast<int>(sizeof(Value));
    return 0;
}

[[nodiscard]] int write_string(
    void* destination, int* destination_size,
    std::string_view source) noexcept
{
    if (destination == nullptr || destination_size == nullptr
        || *destination_size
            < static_cast<int>(source.size() + 1U)) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    std::memcpy(destination, source.data(), source.size());
    static_cast<char*>(destination)[source.size()] = '\0';
    *destination_size =
        static_cast<int>(source.size());
    return 0;
}

[[nodiscard]] int invalid_parameter() noexcept
{
    set_last_error(SRT_EINVPARAM);
    return SRT_ERROR;
}

[[nodiscard]] int unsupported_option() noexcept
{
    set_last_error(SRT_EINVOP);
    return SRT_ERROR;
}

[[nodiscard]] constexpr bool is_pre_bind(SRT_SOCKOPT option) noexcept
{
    return option == SRTO_SNDBUF || option == SRTO_RCVBUF
        || option == SRTO_UDP_SNDBUF || option == SRTO_UDP_RCVBUF
        || option == SRTO_MSS || option == SRTO_REUSEADDR
        || option == SRTO_IPV6ONLY || option == SRTO_IPTTL
        || option == SRTO_IPTOS || option == SRTO_BINDTODEVICE
        || option == SRTO_ROBOTWEAX_DONTFRAG || option == SRTO_TRANSTYPE
        || option == SRTO_ROBOTWEAX_MCAST_INDEPENDENT
        || option == SRTO_ROBOTWEAX_MCAST_SOURCE
        || option == SRTO_ROBOTWEAX_MCAST_COORDINATED;
}

[[nodiscard]] constexpr bool is_pre_connection(
    SRT_SOCKOPT option) noexcept
{
    return option == SRTO_ROBOTWEAX_NPD_POLICY || option == SRTO_FC
        || option == SRTO_RENDEZVOUS || option == SRTO_CONNTIMEO
        || option == SRTO_PEERIDLETIMEO || option == SRTO_PASSPHRASE
        || option == SRTO_PBKEYLEN
#ifdef ENABLE_AEAD_API_PREVIEW
        || option == SRTO_CRYPTOMODE
#endif
        || option == SRTO_KMREFRESHRATE || option == SRTO_KMPREANNOUNCE
        || option == SRTO_ENFORCEDENCRYPTION
        || option == SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED
        || option == SRTO_ROBOTWEAX_STANDBYRTT_POLICY
        || option == SRTO_ROBOTWEAX_PATHID_REQUIRED
        || option == SRTO_ROBOTWEAX_PATHID_POLICY
        || option == SRTO_ROBOTWEAX_PATHID
        || option == SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT
        || option == SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        // Without the build option these report SRT_EINVOP in every state.
        || option == SRTO_ROBOTWEAX_PEERAUTH_POLICY
        || option == SRTO_ROBOTWEAX_PEERAUTH_KEY
        || option == SRTO_ROBOTWEAX_PEERAUTH_TRUSTED
        || option == SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP
        || option == SRTO_ROBOTWEAX_PEERAUTH_MODE
        || option == SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1
        || option == SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT
#endif
        || option == SRTO_ROBOTWEAX_ACP1_REQUIRED
        || option == SRTO_ROBOTWEAX_MCAST_GROUP
        || option == SRTO_ROBOTWEAX_MCAST_IFACE
        || option == SRTO_ROBOTWEAX_MCAST_TTL
        || option == SRTO_ROBOTWEAX_FECPOLICY
        || option == SRTO_ROBOTWEAX_TAILPROBE
        || option == SRTO_ROBOTWEAX_SESSIONAUTH || option == SRTO_CONGESTION
        || option == SRTO_MESSAGEAPI || option == SRTO_SENDER
        || option == SRTO_MINVERSION || option == SRTO_STREAMID
        || option == SRTO_GROUPCONNECT
        || option == SRTO_PACKETFILTER
        // Negotiated in the handshake or fixed at connection setup: a
        // later set would be echoed by the getter without taking effect.
        || option == SRTO_TSBPDMODE || option == SRTO_LATENCY
        || option == SRTO_RCVLATENCY || option == SRTO_PEERLATENCY
        || option == SRTO_TLPKTDROP || option == SRTO_NAKREPORT
        || option == SRTO_PAYLOADSIZE || option == SRTO_RETRANSMITALGO;
}

[[nodiscard]] constexpr bool is_connection_state(
    SRT_SOCKSTATUS state) noexcept
{
    return state == SRTS_LISTENING
        || state == SRTS_CONNECTING
        || state == SRTS_CONNECTED;
}

[[nodiscard]] int set_native(
    SocketOptions& options, SocketOption option, std::int64_t value) noexcept
{
    if (options.set(option, value) != Error::none) {
        return invalid_parameter();
    }
    return 0;
}

[[nodiscard]] constexpr std::int32_t srt_buffer_unit_bytes(
    std::int32_t maximum_segment_size) noexcept
{
    return maximum_segment_size - ipv4_udp_header_bytes;
}

[[nodiscard]] constexpr std::int32_t srt_buffer_packets_from_bytes(
    std::int32_t bytes, std::int32_t maximum_segment_size) noexcept
{
    return bytes / srt_buffer_unit_bytes(maximum_segment_size);
}


} // namespace

int get_socket_option(
    SRTSOCKET handle, SocketRecord& socket, SRT_SOCKOPT option,
    void* value, int* value_size) noexcept
{
    if (value == nullptr || value_size == nullptr || *value_size < 0) {
        return invalid_parameter();
    }

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (option == private_ag1_pre_commit_dropped) {
        // Exact size only, and only on a live AG1 listener child. The count
        // is a snapshot; reading it never clears it.
        std::shared_ptr<ag1::ReceiveObservations> seen;
        {
            std::lock_guard lock(socket.mutex);
            if (socket.state == SRTS_CLOSED) {
                set_last_error(SRT_EINVSOCK);
                return SRT_ERROR;
            }
            seen = socket.ag1_receive_observations;
        }
        if (!seen || *value_size != static_cast<int>(sizeof(std::uint64_t)))
            return invalid_parameter();
        const std::uint64_t count = seen->pre_commit_dropped();
        std::memcpy(value, &count, sizeof(count));
        return 0;
    }
#endif
    if (option == SRTO_EVENT || option == SRTO_SNDDATA
        || option == SRTO_RCVDATA) {
        std::shared_ptr<ConnectionRuntime> runtime;
        {
            std::lock_guard lock(socket.mutex);
            if (socket.state == SRTS_CLOSED) {
                set_last_error(SRT_EINVSOCK);
                return SRT_ERROR;
            }
            runtime = socket.runtime;
        }
        if (option == SRTO_EVENT) {
            const auto readiness = socket_readiness(handle);
            if (!readiness.exists) {
                set_last_error(SRT_EINVSOCK);
                return SRT_ERROR;
            }
            return write_value(value, value_size,
                static_cast<std::int32_t>(readiness.events));
        }
        const RuntimeBufferPacketCounts counts = runtime != nullptr
            ? runtime->buffer_packet_counts()
            : RuntimeBufferPacketCounts{};
        const std::size_t packets = option == SRTO_SNDDATA
            ? counts.unacknowledged_send
            : counts.available_receive;
        return write_value(value, value_size,
            static_cast<std::int32_t>(std::min<std::size_t>(
                packets,
                static_cast<std::size_t>(
                    std::numeric_limits<std::int32_t>::max()))));
    }

    std::lock_guard lock(socket.mutex);
    if (socket.state == SRTS_CLOSED) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    const PublicSocketOptions& options = socket.public_options;

    switch (option) {
    case SRTO_SNDSYN:
        return write_value(value, value_size, options.send_synchronous);
    case SRTO_RCVSYN:
        return write_value(value, value_size, options.receive_synchronous);
    case SRTO_SNDTIMEO:
        return write_value(
            value, value_size, options.send_timeout_milliseconds);
    case SRTO_RCVTIMEO:
        return write_value(
            value, value_size, options.receive_timeout_milliseconds);
    case SRTO_ISN:
        return write_value(
            value, value_size,
            static_cast<std::int32_t>(
                socket.connection_initial_sequence));
    case SRTO_FC:
        return write_value(value, value_size, options.flow_window_packets);
    case SRTO_MSS:
        return write_value(
            value, value_size, options.maximum_segment_size);
    case SRTO_SNDBUF:
        return write_value(value, value_size, options.send_buffer_bytes);
    case SRTO_RCVBUF:
        return write_value(value, value_size, options.receive_buffer_bytes);
    case SRTO_UDP_SNDBUF:
        return write_value(value, value_size, options.udp_send_buffer_bytes);
    case SRTO_UDP_RCVBUF:
        return write_value(value, value_size, options.udp_receive_buffer_bytes);
    case SRTO_REUSEADDR:
        return write_value(value, value_size, options.reuse_address);
    case SRTO_IPV6ONLY:
        return write_value(value, value_size,
            socket.effective_ipv6_only != -1
            ? socket.effective_ipv6_only
            : options.ipv6_only);
    case SRTO_IPTTL: {
        if (socket.channel == nullptr || socket.state == SRTS_INIT) {
            return write_value(
                value, value_size, options.ip_time_to_live);
        }
        const UdpIntegerOptionResult actual =
            socket.channel->socket.ip_time_to_live();
        if (!actual) {
            set_last_error(SRT_ESOCKFAIL, actual.system_error);
            return SRT_ERROR;
        }
        return write_value(value, value_size, actual.value);
    }
    case SRTO_IPTOS: {
        if (socket.channel == nullptr || socket.state == SRTS_INIT) {
            return write_value(
                value, value_size, options.ip_type_of_service);
        }
        const UdpIntegerOptionResult actual =
            socket.channel->socket.ip_type_of_service();
        if (actual.error == Error::unsupported
            && !options.ip_type_of_service_explicit) {
            return write_value(
                value, value_size, options.ip_type_of_service);
        }
        if (!actual) {
            set_last_error(actual.error == Error::unsupported
                    ? SRT_EINVOP : SRT_ESOCKFAIL,
                actual.system_error);
            return SRT_ERROR;
        }
        return write_value(value, value_size, actual.value);
    }
    case SRTO_BINDTODEVICE: {
        if (!UdpSocket::bind_to_device_supported()) {
            return unsupported_option();
        }
        if (*value_size
            < static_cast<int>(maximum_network_device_name_size)) {
            return invalid_parameter();
        }
        UdpDeviceOptionResult actual_device;
        std::string_view device{
            options.bound_device.data(), options.bound_device_size};
        if (socket.channel != nullptr && socket.state != SRTS_INIT) {
            actual_device =
                socket.channel->socket.bound_device();
            if (!actual_device) {
                set_last_error(
                    SRT_ESOCKFAIL, actual_device.system_error);
                return SRT_ERROR;
            }
            device = actual_device.view();
        }
        std::memcpy(value, device.data(), device.size());
        static_cast<char*>(value)[device.size()] = '\0';
        *value_size = static_cast<int>(device.size());
        return 0;
    }
    case SRTO_LINGER: {
        linger configured{};
        configured.l_onoff = options.linger_enabled ? 1 : 0;
        configured.l_linger = static_cast<decltype(linger::l_linger)>(
            options.linger_seconds);
        return write_value(value, value_size, configured);
    }
    case SRTO_MAXBW:
        return write_value(
            value, value_size, options.maximum_bandwidth_bytes_per_second);
#ifdef ENABLE_MAXREXMITBW
    case SRTO_MAXREXMITBW:
        return write_value(value, value_size,
            options.maximum_retransmission_bandwidth_bytes_per_second);
#endif
    case SRTO_STATE:
        return write_value(
            value, value_size, static_cast<std::int32_t>(socket.state));
    case SRTO_TSBPDMODE:
        return write_value(value, value_size, options.tsbpd_mode);
#ifdef ENABLE_AEAD_API_PREVIEW
    case SRTO_CRYPTOMODE: {
        const CryptoMode mode = socket.runtime != nullptr
            ? socket.runtime->crypto_mode()
            : static_cast<CryptoMode>(
                  socket.native_options.get(SocketOption::crypto_mode).value);
        return write_value(value, value_size, static_cast<std::int32_t>(mode));
    }
#endif
    case SRTO_LATENCY:
    case SRTO_RCVLATENCY:
        return write_value(value, value_size,
            socket.state == SRTS_CONNECTED
                ? static_cast<std::int32_t>(
                      socket.negotiated_live_options.receive_delay_milliseconds)
                : options.receiver_latency_milliseconds);
    case SRTO_INPUTBW:
        return write_value(
            value, value_size, options.input_bandwidth_bytes_per_second);
    case SRTO_MININPUTBW:
        return write_value(value, value_size,
            options.minimum_input_bandwidth_bytes_per_second);
    case SRTO_OHEADBW:
        return write_value(
            value, value_size, options.overhead_bandwidth_percent);
    case SRTO_TLPKTDROP:
        return write_value(value, value_size, options.too_late_packet_drop);
    case SRTO_DRIFTTRACER:
        return write_value(value, value_size, options.drift_tracer);
    case SRTO_SNDDROPDELAY:
        return write_value(
            value, value_size, options.sender_drop_delay_milliseconds);
    case SRTO_NAKREPORT:
        return write_value(value, value_size, options.periodic_nak);
    case SRTO_LOSSMAXTTL:
        return write_value(value, value_size,
            options.maximum_reorder_tolerance_packets);
    case SRTO_VERSION:
        return write_value(
            value, value_size, static_cast<std::int32_t>(SRT_VERSION_VALUE));
    case SRTO_ROBOTWEAX_VERSION:
        return write_value(value, value_size,
            static_cast<std::int32_t>(ROBOTWEAX_SRT_VERSION_VALUE));
    case SRTO_ROBOTWEAX_CRYPTO_BACKEND:
        return write_value(value, value_size,
            static_cast<std::int32_t>(ROBOTWEAX_SRT_COMPILED_CRYPTO_BACKEND));
    case SRTO_PEERVERSION:
        return write_value(value, value_size,
            static_cast<std::int32_t>(socket.peer_srt_version));
    case SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT:
        return write_value(value, value_size, options.identity_advertisement);
    case SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY:
        return write_value(value, value_size,
            static_cast<std::int32_t>(options.shared_handshake_key ? 1 : 0));
    case SRTO_ROBOTWEAX_NPD_STATS: {
        const auto snapshot = socket.runtime
            ? socket.runtime->npd_statistics()
            : ROBOTWEAX_SRT_NPD_STATS_V1 {.abi_version = 1,
                  .active = 0,
                  .deleted_units = 0,
                  .restored_units = 0,
                  .malformed_payloads = 0};
        return write_value(value, value_size, snapshot);
    }
    case SRTO_ROBOTWEAX_DONTFRAG: {
        if (socket.channel == nullptr || socket.state == SRTS_INIT) {
            return write_value(value, value_size,
                static_cast<std::int32_t>(options.ip_dont_fragment ? 1 : 0));
        }
        const UdpIntegerOptionResult actual =
            socket.channel->socket.dont_fragment();
        if (actual.error == Error::unsupported && !options.ip_dont_fragment) {
            return write_value(value, value_size, std::int32_t {0});
        }
        if (!actual) {
            set_last_error(
                actual.error == Error::unsupported ? SRT_EINVOP : SRT_ESOCKFAIL,
                actual.system_error);
            return SRT_ERROR;
        }
        return write_value(value, value_size, actual.value);
    }
    case SRTO_ROBOTWEAX_PMTU_STATS: {
        ROBOTWEAX_SRT_PMTU_STATS_V1 snapshot = socket.runtime
            ? socket.runtime->pmtu_statistics()
            : ROBOTWEAX_SRT_PMTU_STATS_V1 {
                  .abi_version = ROBOTWEAX_SRT_PMTU_STATS_VERSION,
                  .dontfrag_active = 0,
                  .oversize_send_drops = 0,
                  .last_refused_bytes = 0,
                  .last_system_error = 0};
        if (socket.channel != nullptr && socket.state != SRTS_INIT) {
            const UdpIntegerOptionResult actual =
                socket.channel->socket.dont_fragment();
            if (actual && actual.value != 0) {
                bool transmit_active = true;
                if (socket.multicast_transmit_channel != nullptr) {
                    const UdpIntegerOptionResult transmit =
                        socket.multicast_transmit_channel->socket
                            .dont_fragment();
                    transmit_active = transmit && transmit.value != 0;
                }
                if (transmit_active) {
                    snapshot.dontfrag_active = 1U;
                }
            }
        }
        return write_value(value, value_size, snapshot);
    }
    case SRTO_ROBOTWEAX_PEER_IDENTITY: {
        const auto& identity = socket.listen_callback_active
            ? socket.incoming_peer_identity
            : socket.peer_identity;
        ROBOTWEAX_SRT_PEER_IDENTITY_V1 snapshot {};
        snapshot.abi_version = ROBOTWEAX_SRT_PEER_IDENTITY_VERSION;
        if (identity.available()) {
            snapshot.available_fields = ROBOTWEAX_SRT_PEER_IDENTITY_NAME
                | (identity.release_size != 0
                        ? ROBOTWEAX_SRT_PEER_IDENTITY_RELEASE
                        : 0U);
            snapshot.name_length = identity.name_size;
            snapshot.release_length = identity.release_size;
            std::copy(
                identity.name.begin(), identity.name.end(), snapshot.name);
            std::copy(identity.release.begin(), identity.release.end(),
                snapshot.release);
        }
        return write_value(value, value_size, snapshot);
    }
    case SRTO_ROBOTWEAX_PEER_HANDSHAKE: {
        auto snapshot = socket.listen_callback_active
            ? socket.incoming_peer_handshake
            : ROBOTWEAX_SRT_PEER_HANDSHAKE_V1 {};
        snapshot.abi_version = ROBOTWEAX_SRT_PEER_HANDSHAKE_VERSION;
        return write_value(value, value_size, snapshot);
    }
    case SRTO_ROBOTWEAX_PEERGROUP:
        return write_value(value, value_size,
            socket.listen_callback_active ? socket.incoming_peer_group
                                          : SRT_INVALID_SOCK);
    case SRTO_ROBOTWEAX_GROUPDOMAIN:
        return write_value(value, value_size,
            socket.listen_callback_active ? socket.incoming_group_domain
                                          : std::uint64_t {0});
    case SRTO_GROUPTYPE:
        return write_value(value, value_size,
            static_cast<std::int32_t>(
                socket.listen_callback_active
                ? socket.incoming_group_type
                : SRT_GTYPE_UNDEFINED));
    case SRTO_CONNTIMEO:
        return write_value(
            value, value_size, options.connection_timeout_milliseconds);
    case SRTO_MINVERSION:
        return write_value(
            value, value_size, options.minimum_peer_srt_version);
    case SRTO_PEERIDLETIMEO:
        return write_value(
            value, value_size, options.peer_idle_timeout_milliseconds);
    case SRTO_PEERLATENCY:
        return write_value(value, value_size,
            socket.state == SRTS_CONNECTED
                ? static_cast<std::int32_t>(socket.negotiated_live_options
                          .peer_receive_delay_milliseconds)
                : options.peer_latency_milliseconds);
    case SRTO_PAYLOADSIZE:
        return write_value(value, value_size,
            socket.native_options.automatic_payload_size()
                    && socket.state != SRTS_CONNECTED
                    && socket.state != SRTS_BROKEN
                ? std::int32_t {0}
                : options.maximum_payload_size);
    case SRTO_MESSAGEAPI:
        return write_value(value, value_size, options.message_api);
    case SRTO_SENDER:
        return write_value(value, value_size, options.data_sender);
    case SRTO_TRANSTYPE:
        return write_value(value, value_size,
            static_cast<std::int32_t>(
                socket.native_options.packet_filter_configuration()
                        .sensor_profile()
                    ? SRTT_SENSOR
                    : options.transmission_type));
    case SRTO_RETRANSMITALGO:
        return write_value(
            value, value_size, options.retransmission_algorithm);
    case SRTO_RENDEZVOUS:
        return write_value(value, value_size, options.rendezvous);
    case SRTO_GROUPCONNECT:
        if (*value_size == static_cast<int>(sizeof(bool))) {
            return write_value(value, value_size, options.group_connect);
        }
        return write_value(value, value_size,
            static_cast<std::int32_t>(options.group_connect));
    case SRTO_STREAMID:
        return write_string(
            value, value_size, options.stream_id.view());
    case SRTO_PACKETFILTER:
        return write_string(
            value, value_size,
            socket.native_options.packet_filter());
    case SRTO_PBKEYLEN: {
        const std::int32_t key_length =
            socket.runtime != nullptr
            ? static_cast<std::int32_t>(
                  socket.runtime->crypto_key_length())
            : static_cast<std::int32_t>(
                  socket.native_options
                      .configured_encryption_key_length());
        return write_value(value, value_size, key_length);
    }
    case SRTO_KMSTATE: {
        // Legacy option: the sending direction on a socket marked with
        // SRTO_SENDER, otherwise the receiving direction.
        CryptoState state = CryptoState::unsecured;
        if (socket.runtime != nullptr) {
            state = options.data_sender
                ? socket.runtime->sender_crypto_state()
                : socket.runtime->receiver_crypto_state();
        }
        const auto reported = static_cast<std::int32_t>(state);
        return write_value(value, value_size, reported);
    }
    case SRTO_SNDKMSTATE: {
        const auto state = socket.runtime != nullptr
            ? socket.runtime->sender_crypto_state()
            : CryptoState::unsecured;
        return write_value(value, value_size,
            static_cast<std::int32_t>(state));
    }
    case SRTO_RCVKMSTATE: {
        const auto state = socket.runtime != nullptr
            ? socket.runtime->receiver_crypto_state()
            : CryptoState::unsecured;
        return write_value(value, value_size,
            static_cast<std::int32_t>(state));
    }
    case SRTO_KMREFRESHRATE:
        return write_value(value, value_size,
            static_cast<std::int32_t>(
                socket.native_options.get(
                    SocketOption::key_refresh_rate_packets).value));
    case SRTO_KMPREANNOUNCE:
        return write_value(value, value_size,
            static_cast<std::int32_t>(
                socket.native_options.get(
                    SocketOption::key_preannouncement_packets).value));
    case SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED:
        return write_value(value, value_size, options.standby_rtt_required);
    case SRTO_ROBOTWEAX_PATHID_REQUIRED:
        return write_value(value, value_size, options.path_identifier_required);
    case SRTO_ROBOTWEAX_NPD_POLICY:
        return write_value(value, value_size, options.npd_policy);
    case SRTO_ROBOTWEAX_STANDBYRTT_POLICY:
        return write_value(value, value_size,
            extension_policy(
                options.standby_rtt_required, options.standby_rtt_if_offered));
    case SRTO_ROBOTWEAX_PATHID_POLICY:
        return write_value(value, value_size,
            extension_policy(options.path_identifier_required,
                options.path_identifier_if_offered));
    case SRTO_ROBOTWEAX_MULTICAST: {
        if (!socket.listen_callback_active
            || *value_size
                < static_cast<int>(socket.incoming_multicast_key_size))
            return invalid_parameter();
        std::memcpy(value, socket.incoming_multicast_key.data(),
            socket.incoming_multicast_key_size);
        *value_size = static_cast<int>(socket.incoming_multicast_key_size);
        return 0;
    }
    case SRTO_ROBOTWEAX_MCAST_INDEPENDENT:
        return write_value(value, value_size, options.multicast_independent);
    case SRTO_ROBOTWEAX_MCAST_COORDINATED:
        return write_value(value, value_size, options.multicast_coordinated);
    case SRTO_ROBOTWEAX_MCAST_SOURCE:
        if (!options.multicast_source_set)
            return invalid_parameter();
        return write_ip_endpoint(socket.multicast_transmit_channel
                ? socket.multicast_transmit_source
                : options.multicast_source,
            static_cast<sockaddr*>(value), value_size);
    case SRTO_ROBOTWEAX_MCAST_GROUP:
    case SRTO_ROBOTWEAX_MCAST_IFACE: {
        const bool group = option == SRTO_ROBOTWEAX_MCAST_GROUP;
        if (group ? !options.multicast_group_set
                  : !options.multicast_interface_set)
            return invalid_parameter();
        return write_ip_endpoint(
            group ? options.multicast_group : options.multicast_interface,
            static_cast<sockaddr*>(value), value_size);
    }
    case SRTO_ROBOTWEAX_MCAST_TTL:
        return write_value(value, value_size, options.multicast_time_to_live);
    case SRTO_ROBOTWEAX_PATHID: {
        if (*value_size < static_cast<int>(options.path_identifier.size))
            return invalid_parameter();
        std::memcpy(value, options.path_identifier.bytes.data(),
            options.path_identifier.size);
        *value_size = static_cast<int>(options.path_identifier.size);
        return 0;
    }
    case SRTO_ROBOTWEAX_PEERAUTH_POLICY:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        return write_value(value, value_size,
            std::int32_t(socket.native_options.peer_authentication_required()));
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_PEERAUTH_TRUSTED:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    {
        const auto keys = socket.native_options.peer_authentication_trusted();
        if (*value_size < static_cast<int>(keys.size()))
            return invalid_parameter();
        if (!keys.empty())
            std::memcpy(value, keys.data(), keys.size());
        *value_size = static_cast<int>(keys.size());
        return 0;
    }
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_PEERAUTH_OFFERED:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CONNECTING && socket.listen_callback_active
            && socket.has_incoming_peer_authentication)
            return write_value(
                value, value_size, socket.incoming_peer_authentication);
#endif
        return unsupported_option();
    case SRTO_ROBOTWEAX_PEERAUTH_PEER:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CONNECTED && socket.runtime
            && !socket.runtime->terminal() && socket.has_authenticated_peer)
            return write_value(value, value_size, socket.authenticated_peer);
#endif
        return unsupported_option();
    case SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        return write_value(
            value, value_size, options.peer_auth_max_setup_per_ip);
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_PEERAUTH_MODE:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        return write_value(value, value_size,
            static_cast<std::int32_t>(
                socket.native_options.peer_authentication_mode()));
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CONNECTING && socket.listen_callback_active
            && socket.has_incoming_peer_authentication)
            return write_value(
                value, value_size, socket.incoming_peer_authentication_flags);
#endif
        return unsupported_option();
    case SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        return write_value(value, value_size,
            socket.native_options.peer_authentication_compat_no_acp1());
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        return write_value(
            value, value_size, options.group_commit_timeout_milliseconds);
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_PEERAUTH_KEY:
        return unsupported_option();
    case SRTO_ROBOTWEAX_ACP1_REQUIRED:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        return write_value(
            value, value_size, socket.native_options.experimental_acp1());
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_ACP1_ACTIVE:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        return write_value(value, value_size,
            socket.state == SRTS_CONNECTED && socket.runtime != nullptr
                && !socket.runtime->terminal() && socket.crypto != nullptr
                && socket.crypto->session_authentication() != nullptr
                && socket.crypto->session_authentication()
                    ->acp1_controls_active());
#else
        return unsupported_option();
#endif
    case SRTO_ROBOTWEAX_SESSIONAUTH:
        return write_value(
            value, value_size, socket.native_options.session_authentication());
    case SRTO_ROBOTWEAX_FECPOLICY:
        return write_value(value, value_size,
            static_cast<std::int32_t>(socket.native_options.fec_policy()));
    case SRTO_ROBOTWEAX_TAILPROBE:
        return write_value(
            value, value_size, socket.native_options.sender_tail_probe());
    case SRTO_ENFORCEDENCRYPTION:
        return write_value(value, value_size,
            socket.native_options.enforced_encryption());
    default:
        return unsupported_option();
    }
}

static int set_socket_option_value(SocketRecord& socket, SRT_SOCKOPT option,
    const void* value, int value_size) noexcept
{
    if ((value == nullptr && value_size != 0)
        || value_size < 0) {
        return invalid_parameter();
    }
    std::lock_guard lock(socket.mutex);
    if (socket.state == SRTS_CLOSED) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    if (option == SRTO_BINDTODEVICE
        && !UdpSocket::bind_to_device_supported()) {
        return unsupported_option();
    }
    // A lingering record is still discoverable, but closure has already
    // erased its configured secret. Do not allow a racing setter to restore
    // that secret after the erasure boundary.
    if (option == SRTO_PASSPHRASE && socket.state == SRTS_CLOSING) {
        set_last_error(SRT_ESCLOSED);
        return SRT_ERROR;
    }
    // Only the provisional non-group child may select its atomic profile
    // bundle during admission. UDP binding options remain pre-bind-only.
    const bool admission_profile_selection = option == SRTO_TRANSTYPE
        && socket.state == SRTS_CONNECTING && socket.listen_callback_active
        && socket.incoming_group_type == SRT_GTYPE_UNDEFINED;
    if (is_pre_bind(option) && socket.state != SRTS_INIT
        && !admission_profile_selection) {
        set_last_error(is_connection_state(socket.state)
                ? SRT_ECONNSOCK
                : SRT_EBOUNDSOCK);
        return SRT_ERROR;
    }
    if (is_pre_connection(option)
        && is_connection_state(socket.state)
        && !socket.listen_callback_active) {
        set_last_error(SRT_ECONNSOCK);
        return SRT_ERROR;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
    if (option == private_ag1_profile_listener) {
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (socket.live_ag1_listener_watch)
            return invalid_parameter();
#endif
        bool enabled = false;
        if (socket.state != SRTS_INIT
            || !read_boolean(value, value_size, enabled))
            return invalid_parameter();
        socket.private_profile_callback = enabled;
        return 0;
    }
    if (option == private_ag1_child_profile) {
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (!socket.live_ag1_setup_watch.expired())
            return invalid_parameter();
#endif
        Ag1ChildProfile selected;
        if (socket.state != SRTS_CONNECTING || !socket.listen_callback_active
            || !socket.private_profile_callback || socket.selected_child_profile
            || !read_value(value, value_size, selected) || selected.ag1 > 1)
            return invalid_parameter();
        socket.selected_child_profile = selected;
        return 0;
    }
#endif
    PublicSocketOptions& options = socket.public_options;
    if ((socket.coordinated_member
            || (options.multicast_coordinated
                && socket.state == SRTS_LISTENING))
        && option != SRTO_SNDSYN && option != SRTO_RCVSYN
        && option != SRTO_SNDTIMEO && option != SRTO_RCVTIMEO) {
        set_last_error(SRT_ECONNSOCK);
        return SRT_ERROR;
    }

    switch (option) {
    case SRTO_SNDSYN: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) return invalid_parameter();
        options.send_synchronous = parsed;
        return 0;
    }
    case SRTO_RCVSYN: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) return invalid_parameter();
        options.receive_synchronous = parsed;
        return 0;
    }
    case SRTO_SNDTIMEO:
    case SRTO_RCVTIMEO: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < -1) {
            return invalid_parameter();
        }
        if (option == SRTO_SNDTIMEO) {
            options.send_timeout_milliseconds = parsed;
        } else {
            options.receive_timeout_milliseconds = parsed;
        }
        return 0;
    }
    case SRTO_FC: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 32) {
            return invalid_parameter();
        }
        if (set_native(
                socket.native_options, SocketOption::flow_window_packets, parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.flow_window_packets = parsed;
        return 0;
    }
    case SRTO_MSS: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || parsed < static_cast<std::int32_t>(
                minimum_maximum_segment_size)
            || parsed > static_cast<std::int32_t>(
                default_maximum_segment_size)
            || parsed > options.udp_send_buffer_bytes
            || parsed > options.udp_receive_buffer_bytes) {
            return invalid_parameter();
        }
        const auto send_bytes = checked_srt_buffer_bytes(
            socket.native_options.send_buffer_packets(), parsed);
        const auto receive_bytes = checked_srt_buffer_bytes(
            socket.native_options.receive_buffer_packets(), parsed);
        if (!send_bytes || !receive_bytes)
            return invalid_parameter();
        if (set_native(
                socket.native_options,
                SocketOption::maximum_segment_size,
                parsed) == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.maximum_segment_size = parsed;
        options.send_buffer_bytes = *send_bytes;
        options.receive_buffer_bytes = *receive_bytes;
        options.maximum_payload_size =
            static_cast<std::int32_t>(
                socket.native_options.maximum_payload_size());
        return 0;
    }
    case SRTO_SNDBUF:
    case SRTO_RCVBUF: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed <= 0) {
            return invalid_parameter();
        }
        std::int32_t packets =
            srt_buffer_packets_from_bytes(
                parsed, options.maximum_segment_size);
        if (packets < minimum_srt_buffer_packets) {
            packets = minimum_srt_buffer_packets;
        }
        if (option == SRTO_RCVBUF) {
            packets = std::min(
                packets, options.flow_window_packets);
        }
        const auto bytes = checked_srt_buffer_bytes(
            static_cast<std::uint32_t>(packets), options.maximum_segment_size);
        if (!bytes)
            return invalid_parameter();
        if (option == SRTO_SNDBUF) {
            if (set_native(socket.native_options,
                    SocketOption::send_buffer_packets,
                    packets)
                == SRT_ERROR) {
                return SRT_ERROR;
            }
            options.send_buffer_bytes = *bytes;
        } else {
            if (set_native(socket.native_options,
                    SocketOption::receive_buffer_packets,
                    packets)
                == SRT_ERROR) {
                return SRT_ERROR;
            }
            options.receive_buffer_bytes = *bytes;
        }
        return 0;
    }
    case SRTO_UDP_SNDBUF:
    case SRTO_UDP_RCVBUF: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || parsed <= 0) {
            return invalid_parameter();
        }
        parsed = std::max(
            parsed, options.maximum_segment_size);
        if (option == SRTO_UDP_SNDBUF) {
            options.udp_send_buffer_bytes = parsed;
        } else {
            options.udp_receive_buffer_bytes = parsed;
        }
        return 0;
    }
    case SRTO_REUSEADDR: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) {
            return invalid_parameter();
        }
        options.reuse_address = parsed;
        return 0;
    }
    case SRTO_IPV6ONLY: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || parsed < -1 || parsed > 1) {
            return invalid_parameter();
        }
        options.ipv6_only = parsed;
        return 0;
    }
    case SRTO_IPTTL:
    case SRTO_IPTOS: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || (option == SRTO_IPTTL
                ? parsed < 1 || parsed > 255
                : parsed < 0 || parsed > 255)) {
            return invalid_parameter();
        }
        if (option == SRTO_IPTTL) {
            options.ip_time_to_live = parsed;
        } else {
            options.ip_type_of_service = parsed;
            options.ip_type_of_service_explicit = true;
        }
        return 0;
    }
    case SRTO_ROBOTWEAX_DONTFRAG: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || (parsed != 0 && parsed != 1)) {
            return invalid_parameter();
        }
        options.ip_dont_fragment = parsed != 0;
        return 0;
    }
    case SRTO_BINDTODEVICE: {
        if (!UdpSocket::bind_to_device_supported()) {
            return unsupported_option();
        }
        if (value_size
                >= static_cast<int>(maximum_network_device_name_size)
            || (value_size != 0
                && std::memchr(value, '\0',
                       static_cast<std::size_t>(value_size))
                    != nullptr)) {
            return invalid_parameter();
        }
        options.bound_device.fill('\0');
        if (value_size != 0) {
            std::memcpy(options.bound_device.data(), value,
                static_cast<std::size_t>(value_size));
        }
        options.bound_device_size =
            static_cast<std::uint8_t>(value_size);
        return 0;
    }
    case SRTO_LINGER: {
        linger parsed{};
        if (!read_value(value, value_size, parsed)) {
            return invalid_parameter();
        }
        const auto seconds = static_cast<std::uint64_t>(
            parsed.l_linger);
        if (seconds > static_cast<std::uint64_t>(
                          std::numeric_limits<std::int32_t>::max())) {
            return invalid_parameter();
        }
        options.linger_enabled = parsed.l_onoff != 0;
        options.linger_seconds =
            static_cast<std::int32_t>(seconds);
        return 0;
    }
#ifdef ENABLE_MAXREXMITBW
    case SRTO_MAXREXMITBW: {
        std::int64_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < -1) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second,
                parsed)
            == SRT_ERROR)
            return SRT_ERROR;
        options.maximum_retransmission_bandwidth_bytes_per_second = parsed;
        return 0;
    }
#endif
    case SRTO_MAXBW: {
        std::int64_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < -1) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                   SocketOption::maximum_bandwidth_bytes_per_second, parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.maximum_bandwidth_bytes_per_second = parsed;
        return 0;
    }
    case SRTO_TSBPDMODE: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)
            || (!parsed && standby_rtt_enabled(options)))
            return invalid_parameter();
        if (set_native(socket.native_options, SocketOption::tsbpd_mode,
                parsed ? 1 : 0)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.tsbpd_mode = parsed;
        return 0;
    }
#ifdef ENABLE_AEAD_API_PREVIEW
    case SRTO_CRYPTOMODE: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)) {
            return invalid_parameter();
        }
        return set_native(
            socket.native_options, SocketOption::crypto_mode, parsed);
    }
#endif
    case SRTO_LATENCY:
    case SRTO_RCVLATENCY: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 0
            || parsed > std::numeric_limits<std::uint16_t>::max()) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::receiver_latency_milliseconds, parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.receiver_latency_milliseconds = parsed;
        if (option == SRTO_LATENCY) {
            if (set_native(socket.native_options,
                    SocketOption::peer_latency_milliseconds, parsed)
                == SRT_ERROR) {
                return SRT_ERROR;
            }
            options.peer_latency_milliseconds = parsed;
        }
        return 0;
    }
    case SRTO_INPUTBW: {
        std::int64_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 0) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::input_bandwidth_bytes_per_second, parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.input_bandwidth_bytes_per_second = parsed;
        return 0;
    }
    case SRTO_MININPUTBW: {
        std::int64_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 0) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::minimum_input_bandwidth_bytes_per_second,
                parsed) == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.minimum_input_bandwidth_bytes_per_second = parsed;
        return 0;
    }
    case SRTO_OHEADBW: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || parsed < 5 || parsed > 100) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::overhead_bandwidth_percent, parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.overhead_bandwidth_percent = parsed;
        return 0;
    }
    case SRTO_TLPKTDROP: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) return invalid_parameter();
        if (set_native(socket.native_options,
                SocketOption::too_late_packet_drop, parsed ? 1 : 0)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.too_late_packet_drop = parsed;
        return 0;
    }
    case SRTO_DRIFTTRACER: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::drift_tracer, parsed ? 1 : 0)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.drift_tracer = parsed;
        return 0;
    }
    case SRTO_SNDDROPDELAY: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < -1) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::sender_drop_delay_milliseconds, parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.sender_drop_delay_milliseconds = parsed;
        return 0;
    }
    case SRTO_NAKREPORT: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) return invalid_parameter();
        if (set_native(socket.native_options,
                SocketOption::periodic_nak, parsed ? 1 : 0)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.periodic_nak = parsed;
        return 0;
    }
    case SRTO_LOSSMAXTTL: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 0) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::maximum_reorder_tolerance_packets,
                parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.maximum_reorder_tolerance_packets = parsed;
        return 0;
    }
    case SRTO_CONNTIMEO: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 0) {
            return invalid_parameter();
        }
        options.connection_timeout_milliseconds = parsed;
        return 0;
    }
    case SRTO_MINVERSION: {
        std::int32_t parsed = 0;
        constexpr std::int32_t maximum_encoded_version = 0x00ff'ffff;
        if (!read_value(value, value_size, parsed)
            || parsed < 0 || parsed > maximum_encoded_version) {
            return invalid_parameter();
        }
        options.minimum_peer_srt_version = parsed;
        return 0;
    }
    case SRTO_PEERIDLETIMEO: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 0) {
            return invalid_parameter();
        }
        options.peer_idle_timeout_milliseconds = parsed;
        return 0;
    }
    case SRTO_PEERLATENCY: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 0
            || parsed > std::numeric_limits<std::uint16_t>::max()) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::peer_latency_milliseconds, parsed)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.peer_latency_milliseconds = parsed;
        return 0;
    }
    case SRTO_PAYLOADSIZE: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || parsed < 0 || parsed > SRT_LIVE_MAX_PLSIZE) {
            return invalid_parameter();
        }
        // Bonding groups use a common configured payload size across paths.
        // On a group, zero resets that size to the Live default.
        const auto requested =
            parsed == 0 && socket.group_id != SRT_INVALID_SOCK
            ? std::min<std::int32_t>(SRT_LIVE_DEF_PLSIZE,
                  static_cast<std::int32_t>(
                      socket.native_options.maximum_payload_size_limit()))
            : parsed;
        if (set_native(socket.native_options,
                SocketOption::maximum_payload_size, requested)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.maximum_payload_size = static_cast<std::int32_t>(
            socket.native_options.maximum_payload_size());
        return 0;
    }
    case SRTO_MESSAGEAPI: {
        bool npd_message = false;
        if (options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF
            && (!read_boolean(value, value_size, npd_message) || !npd_message))
            return invalid_parameter();
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)
            || (!parsed && standby_rtt_enabled(options))) {
            return invalid_parameter();
        }
        if (set_native(socket.native_options,
                SocketOption::message_api, parsed ? 1 : 0)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.message_api = parsed;
        return 0;
    }
    case SRTO_SENDER: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) {
            return invalid_parameter();
        }
        options.data_sender = parsed;
        return 0;
    }
    case SRTO_CONGESTION: {
        if (value == nullptr) {
            return invalid_parameter();
        }
        const std::string_view name = value_size == 0
            ? "live"
            : std::string_view {static_cast<const char*>(value),
                  static_cast<std::size_t>(value_size)};
        CongestionController selected_controller {};
        if (options.group_connect
            && parse_congestion_controller(name, selected_controller)
            && is_experimental_congestion_controller(selected_controller))
            return invalid_parameter();
        if (standby_rtt_enabled(options)
            || options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF) {
            SocketOptions selected = socket.native_options;
            if (selected.set_congestion_controller(name) != Error::none
                || selected.congestion_controller()
                    != CongestionController::live)
                return invalid_parameter();
            socket.native_options = selected;
            return 0;
        }
        if (socket.native_options
                .set_congestion_controller(name)
            != Error::none) {
            return invalid_parameter();
        }
        return 0;
    }
    case SRTO_STREAMID: {
        const std::string_view stream_id{
            value_size == 0
                ? ""
                : static_cast<const char*>(value),
            static_cast<std::size_t>(value_size)};
        if (!options.stream_id.assign(stream_id)) {
            return invalid_parameter();
        }
        return 0;
    }
    case SRTO_TRANSTYPE: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || (parsed != static_cast<std::int32_t>(SRTT_LIVE)
                && parsed != static_cast<std::int32_t>(SRTT_FILE)
                && parsed != static_cast<std::int32_t>(SRTT_SENSOR)
                && parsed != static_cast<std::int32_t>(SRTT_CONTROL))) {
            return invalid_parameter();
        }
        if ((path_identifier_enabled(options) || standby_rtt_enabled(options)
                || options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF)
            && parsed != static_cast<std::int32_t>(SRTT_LIVE))
            return invalid_parameter();
        SocketOptions selected = socket.native_options;
        if (selected.packet_filter_configuration().sensor_profile()
            && parsed != static_cast<std::int32_t>(SRTT_SENSOR)
            && selected.set_packet_filter({}) != Error::none) {
            return invalid_parameter();
        }
        if (parsed == static_cast<std::int32_t>(SRTT_CONTROL)
            && selected.packet_filter_configuration().enabled
            && selected.set_packet_filter({}) != Error::none) {
            return invalid_parameter();
        }
        const std::int32_t base_type =
            parsed == static_cast<std::int32_t>(SRTT_SENSOR)
            ? static_cast<std::int32_t>(SRTT_LIVE)
            : parsed == static_cast<std::int32_t>(SRTT_CONTROL)
            ? static_cast<std::int32_t>(TransmissionType::control)
            : parsed;
        if (selected.set(SocketOption::transmission_type, base_type)
                != Error::none
            || (parsed == static_cast<std::int32_t>(SRTT_SENSOR)
                && selected.set_packet_filter(sensor_profile_filter_v1)
                    != Error::none)) {
            return invalid_parameter();
        }
        socket.native_options = selected;
        options.transmission_type =
            static_cast<SRT_TRANSTYPE>(parsed);
        if (options.transmission_type == SRTT_LIVE
            || options.transmission_type == SRTT_SENSOR) {
            const bool sensor = options.transmission_type == SRTT_SENSOR;
            options.tsbpd_mode = !sensor;
            options.receiver_latency_milliseconds = 120;
            options.peer_latency_milliseconds = 0;
            options.too_late_packet_drop = !sensor;
            options.sender_drop_delay_milliseconds = 0;
            options.message_api = true;
            options.periodic_nak = !sensor;
            options.retransmission_algorithm = sensor ? 0 : 1;
            options.maximum_payload_size =
                static_cast<std::int32_t>(
                    socket.native_options
                        .maximum_payload_size());
            options.linger_enabled = false;
            options.linger_seconds = 0;
        } else {
            const bool control = options.transmission_type == SRTT_CONTROL;
            options.tsbpd_mode = false;
            options.receiver_latency_milliseconds = 0;
            options.peer_latency_milliseconds = 0;
            options.too_late_packet_drop = false;
            options.sender_drop_delay_milliseconds = -1;
            options.message_api = control;
            options.periodic_nak = false;
            options.retransmission_algorithm = 0;
            options.maximum_payload_size =
                static_cast<std::int32_t>(
                    socket.native_options
                        .maximum_payload_size());
            options.linger_enabled = true;
            options.linger_seconds = 180;
        }
        return 0;
    }
    case SRTO_PACKETFILTER: {
        if (value == nullptr) {
            return invalid_parameter();
        }
        const std::string_view configuration{
            static_cast<const char*>(value),
            static_cast<std::size_t>(value_size)};
        if (options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF
            && (configuration.starts_with("rwx-")
                || configuration == sensor_profile_filter_v1))
            return invalid_parameter();
        if (configuration.starts_with("rwx-")
            && (options.group_connect || socket.group_id != SRT_INVALID_SOCK))
            return invalid_parameter();
        if ((path_identifier_enabled(options)
                && configuration == sensor_profile_filter_v1)
            || (socket.native_options.packet_filter_configuration()
                    .sensor_profile()
                && configuration != sensor_profile_filter_v1)) {
            return invalid_parameter();
        }
        if (socket.native_options.set_packet_filter(
                configuration) != Error::none) {
            return invalid_parameter();
        }
        if (socket.native_options.packet_filter_configuration()
                .sensor_profile()) {
            options.transmission_type = SRTT_SENSOR;
        }
        options.maximum_payload_size =
            static_cast<std::int32_t>(
                socket.native_options
                    .maximum_payload_size());
        options.tsbpd_mode =
            socket.native_options.get(SocketOption::tsbpd_mode).value != 0;
        options.too_late_packet_drop =
            socket.native_options.get(SocketOption::too_late_packet_drop).value
            != 0;
        options.message_api =
            socket.native_options.get(SocketOption::message_api).value != 0;
        options.periodic_nak =
            socket.native_options.get(SocketOption::periodic_nak).value != 0;
        options.retransmission_algorithm = static_cast<std::int32_t>(
            socket.native_options.get(SocketOption::retransmit_flag).value);
        return 0;
    }
    case SRTO_RETRANSMITALGO: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || (parsed != 0 && parsed != 1)) {
            return invalid_parameter();
        }
        // Keep the local algorithm setting independent of the negotiated
        // DATA-header retransmission-bit capability.
        options.retransmission_algorithm = parsed;
        return 0;
    }
    case SRTO_RENDEZVOUS: {
        bool npd_conflict = false;
        if (options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF
            && (!read_boolean(value, value_size, npd_conflict) || npd_conflict))
            return invalid_parameter();
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) {
            return invalid_parameter();
        }
        if (parsed
            && (socket.group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
                || options.multicast_group_set || options.multicast_independent
                || options.multicast_source_set
                || options.multicast_coordinated))
            return invalid_parameter();
        if (parsed
            && (path_identifier_enabled(options)
                || standby_rtt_enabled(options))
            && !(socket.group_id != SRT_INVALID_SOCK
                && socket.native_options.experimental_acp1()))
            return invalid_parameter();
        if (set_native(socket.native_options,
                SocketOption::rendezvous, parsed ? 1 : 0)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        options.rendezvous = parsed;
        return 0;
    }
    case SRTO_GROUPCONNECT: {
        bool npd_conflict = false;
        if (options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF
            && (!read_boolean(value, value_size, npd_conflict) || npd_conflict))
            return invalid_parameter();
        bool parsed = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.native_options.peer_authentication_compat_no_acp1()
            && (!read_boolean(value, value_size, parsed) || parsed))
            return invalid_parameter();
#endif
        if (!read_boolean(value, value_size, parsed)
            || (parsed
                && (is_experimental_congestion_controller(
                        socket.native_options.congestion_controller())
                    || socket.native_options.packet_filter_configuration()
                        .experimental()
                    || socket.native_options.fec_policy()
                        == FecPolicy::arqfirst))) {
            return invalid_parameter();
        }
        options.group_connect = parsed;
        return 0;
    }
    case SRTO_PASSPHRASE: {
        const std::string_view passphrase =
            value_size == 0
            ? std::string_view{}
            : std::string_view{
                  static_cast<const char*>(value),
                  static_cast<std::size_t>(value_size)};
        return socket.native_options.set_passphrase(passphrase)
                == Error::none
            ? 0 : invalid_parameter();
    }
    case SRTO_PBKEYLEN: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)) {
            return invalid_parameter();
        }
        return set_native(socket.native_options,
            SocketOption::encryption_key_length, parsed);
    }
    case SRTO_KMREFRESHRATE:
    case SRTO_KMPREANNOUNCE: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || parsed < 0) {
            return invalid_parameter();
        }
        return set_native(socket.native_options,
            option == SRTO_KMREFRESHRATE
                ? SocketOption::key_refresh_rate_packets
                : SocketOption::key_preannouncement_packets,
            parsed);
    }
    case SRTO_ROBOTWEAX_GROUPDOMAIN: {
        std::uint64_t domain = 0;
        if (!socket.listen_callback_active
            || socket.incoming_group_type == SRT_GTYPE_UNDEFINED
            || !read_value(value, value_size, domain) || domain == 0)
            return invalid_parameter();
        socket.incoming_group_domain = domain;
        return 0;
    }
    case SRTO_ROBOTWEAX_MULTICAST: {
        if (!socket.listen_callback_active
            || socket.incoming_group_type != ROBOTWEAX_SRT_GTYPE_MULTICAST
            || socket.native_options.experimental_acp1() || value == nullptr
            || value_size <= 0
            || value_size
                > static_cast<int>(socket.incoming_multicast_key.size()))
            return invalid_parameter();
        std::memcpy(socket.incoming_multicast_key.data(), value,
            static_cast<std::size_t>(value_size));
        socket.incoming_multicast_key_size =
            static_cast<std::size_t>(value_size);
        return 0;
    }
    case SRTO_ROBOTWEAX_MCAST_COORDINATED: {
        bool parsed = false;
        if (socket.listen_callback_active || socket.group_id != SRT_INVALID_SOCK
            || !read_boolean(value, value_size, parsed)
            || (parsed
                && (options.rendezvous
                    || socket.native_options.experimental_acp1())))
            return invalid_parameter();
        options.multicast_coordinated = parsed;
        return 0;
    }
    case SRTO_ROBOTWEAX_MCAST_INDEPENDENT: {
        bool parsed = false;
        if (socket.listen_callback_active
            || !read_boolean(value, value_size, parsed)
            || (parsed
                && (options.rendezvous
                    || socket.native_options.experimental_acp1()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                    || socket.native_options.peer_authentication_required()
#endif
                    || options.transmission_type != SRTT_LIVE
                    || (socket.group_id != SRT_INVALID_SOCK
                        && socket.group_type
                            != ROBOTWEAX_SRT_GTYPE_MULTICAST))))
            return invalid_parameter();
        options.multicast_independent = parsed;
        return 0;
    }
    case SRTO_ROBOTWEAX_MCAST_SOURCE: {
        IpEndpoint endpoint;
        if (socket.listen_callback_active || socket.group_id != SRT_INVALID_SOCK
            || options.rendezvous || socket.native_options.experimental_acp1()
            || decode_ip_endpoint(static_cast<const sockaddr*>(value),
                   value_size, endpoint, true)
                == SRT_ERROR
            || endpoint.is_wildcard() || endpoint.is_multicast()
            || endpoint.scope_id != 0U)
            return invalid_parameter();
        if (!endpoint.is_ipv4())
            return unsupported_option();
        options.multicast_source = endpoint;
        options.multicast_source_set = true;
        return 0;
    }
    case SRTO_ROBOTWEAX_MCAST_GROUP:
    case SRTO_ROBOTWEAX_MCAST_IFACE: {
        const bool group = option == SRTO_ROBOTWEAX_MCAST_GROUP;
        if (group
            && (options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                || socket.native_options.peer_authentication_required()
#endif
                    ))
            return invalid_parameter();
        IpEndpoint endpoint;
        // The independent-source profile freezes its network options at
        // bind, like every pre-bind option: a bound socket reports that, not
        // an invalid value.
        if (options.multicast_independent && socket.state == SRTS_OPENED
            && !socket.listen_callback_active) {
            set_last_error(SRT_EBOUNDSOCK);
            return SRT_ERROR;
        }
        if ((socket.state != SRTS_INIT && socket.state != SRTS_OPENED)
            || (options.multicast_independent && socket.state != SRTS_INIT)
            || socket.listen_callback_active
            || decode_ip_endpoint(static_cast<const sockaddr*>(value),
                   value_size, endpoint, !group)
                == SRT_ERROR
            || (group
                && (!endpoint.is_multicast() || endpoint.port == 0U
                    || options.rendezvous
                    || options.transmission_type != SRTT_LIVE))
            || (!group && endpoint.is_multicast()))
            return invalid_parameter();
        if (group) {
            options.multicast_group = endpoint;
            options.multicast_group_set = true;
        } else {
            options.multicast_interface = endpoint;
            options.multicast_interface_set = true;
        }
        return 0;
    }
    case SRTO_ROBOTWEAX_MCAST_TTL: {
        std::int32_t parsed = 0;
        if (options.multicast_independent && socket.state == SRTS_OPENED
            && !socket.listen_callback_active) {
            set_last_error(SRT_EBOUNDSOCK);
            return SRT_ERROR;
        }
        if ((socket.state != SRTS_INIT && socket.state != SRTS_OPENED)
            || (options.multicast_independent && socket.state != SRTS_INIT)
            || socket.listen_callback_active
            || !read_value(value, value_size, parsed) || parsed < 0
            || parsed > 255)
            return invalid_parameter();
        options.multicast_time_to_live = parsed;
        return 0;
    }
    case SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED: {
        bool parsed = false;
        if ((socket.state != SRTS_INIT && socket.state != SRTS_OPENED)
            || socket.listen_callback_active
            || !read_boolean(value, value_size, parsed)
            || (parsed
                && ((options.rendezvous
                        && !(socket.group_id != SRT_INVALID_SOCK
                            && socket.native_options.experimental_acp1()))
                    || options.transmission_type != SRTT_LIVE
                    || !options.message_api || !options.tsbpd_mode
                    || socket.native_options.congestion_controller()
                        != CongestionController::live)))
            return invalid_parameter();
        options.standby_rtt_required = parsed;
        options.standby_rtt_if_offered = false;
        return 0;
    }
    case SRTO_ROBOTWEAX_PATHID_REQUIRED: {
        bool parsed = false;
        if ((socket.state != SRTS_INIT && socket.state != SRTS_OPENED)
            || socket.listen_callback_active
            || !read_boolean(value, value_size, parsed)
            || (parsed
                && ((options.rendezvous
                        && !(socket.group_id != SRT_INVALID_SOCK
                            && socket.native_options.experimental_acp1()))
                    || options.transmission_type != SRTT_LIVE)))
            return invalid_parameter();
        options.path_identifier_required = parsed;
        options.path_identifier_if_offered = false;
        return 0;
    }
    case SRTO_ROBOTWEAX_NPD_POLICY: {
        std::int32_t parsed = 0;
        if (socket.group_id != SRT_INVALID_SOCK) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        if ((socket.state != SRTS_INIT && socket.state != SRTS_OPENED)
            || socket.listen_callback_active
            || !read_value(value, value_size, parsed)
            || parsed < ROBOTWEAX_SRT_EXTENSION_OFF
            || parsed > ROBOTWEAX_SRT_EXTENSION_IF_OFFERED
            || (parsed != ROBOTWEAX_SRT_EXTENSION_OFF
                && (options.rendezvous || options.group_connect
                    || options.multicast_group_set
                    || options.transmission_type != SRTT_LIVE
                    || !options.message_api
                    || socket.native_options.congestion_controller()
                        != CongestionController::live
                    || socket.native_options.packet_filter_configuration()
                        .experimental())))
            return invalid_parameter();
        if (socket.native_options.reserve_npd_prefix(
                parsed != ROBOTWEAX_SRT_EXTENSION_OFF)
            != Error::none)
            return invalid_parameter();
        options.npd_policy = parsed;
        options.maximum_payload_size = static_cast<std::int32_t>(
            socket.native_options.maximum_payload_size());
        return 0;
    }
    case SRTO_ROBOTWEAX_STANDBYRTT_POLICY:
    case SRTO_ROBOTWEAX_PATHID_POLICY: {
        // REQUIRED keeps the bilateral contract of the *_REQUIRED options;
        // IF_OFFERED additionally lets a Listener admit peers without the
        // extension. Callers reject IF_OFFERED when they connect.
        const bool standby = option == SRTO_ROBOTWEAX_STANDBYRTT_POLICY;
        std::int32_t parsed = 0;
        if ((socket.state != SRTS_INIT && socket.state != SRTS_OPENED)
            || socket.listen_callback_active
            || !read_value(value, value_size, parsed)
            || parsed < ROBOTWEAX_SRT_EXTENSION_OFF
            || parsed > ROBOTWEAX_SRT_EXTENSION_IF_OFFERED)
            return invalid_parameter();
        if (parsed != ROBOTWEAX_SRT_EXTENSION_OFF
            && ((options.rendezvous
                    && !(parsed == ROBOTWEAX_SRT_EXTENSION_REQUIRED
                        && socket.group_id != SRT_INVALID_SOCK
                        && socket.native_options.experimental_acp1()))
                || options.transmission_type != SRTT_LIVE
                || (standby
                    && (!options.message_api || !options.tsbpd_mode
                        || socket.native_options.congestion_controller()
                            != CongestionController::live))))
            return invalid_parameter();
        // A group or one of its members is always a Caller side.
        if (parsed == ROBOTWEAX_SRT_EXTENSION_IF_OFFERED
            && socket.group_id != SRT_INVALID_SOCK)
            return invalid_parameter();
        bool& required = standby ? options.standby_rtt_required
                                 : options.path_identifier_required;
        bool& if_offered = standby ? options.standby_rtt_if_offered
                                   : options.path_identifier_if_offered;
        required = parsed == ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        if_offered = parsed == ROBOTWEAX_SRT_EXTENSION_IF_OFFERED;
        return 0;
    }
    case SRTO_ROBOTWEAX_PATHID: {
        if ((socket.state != SRTS_INIT && socket.state != SRTS_OPENED)
            || socket.listen_callback_active || value_size > 32)
            return invalid_parameter();
        options.path_identifier = {};
        options.path_identifier.size = static_cast<std::uint32_t>(value_size);
        if (value_size != 0)
            std::memcpy(options.path_identifier.bytes.data(), value,
                static_cast<std::size_t>(value_size));
        return 0;
    }
    case SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || parsed < ROBOTWEAX_SRT_IDENTITY_OFF
            || parsed > ROBOTWEAX_SRT_IDENTITY_NAME_AND_RELEASE)
            return invalid_parameter();
        options.identity_advertisement = parsed;
        return 0;
    }
    case SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY: {
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)
            || (parsed != 0 && parsed != 1))
            return invalid_parameter();
        options.shared_handshake_key = parsed == 1;
        return 0;
    }
    case SRTO_ROBOTWEAX_PEERAUTH_POLICY:
    case SRTO_ROBOTWEAX_PEERAUTH_KEY:
    case SRTO_ROBOTWEAX_PEERAUTH_TRUSTED: {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CLOSING || socket.state == SRTS_CLOSED)
            return unsupported_option();
        if (option == SRTO_ROBOTWEAX_PEERAUTH_POLICY) {
            std::int32_t parsed = 0;
            const bool multicast_conflict =
                socket.group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
                || socket.incoming_group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
                || options.multicast_group_set || options.multicast_independent
                || options.multicast_source_set
                || options.multicast_coordinated;
            if (!read_value(value, value_size, parsed)
                || (parsed != 0 && multicast_conflict))
                return invalid_parameter();
            if (set_native(socket.native_options,
                    SocketOption::peer_authentication_policy, parsed)
                == SRT_ERROR)
                return SRT_ERROR;
            options.maximum_payload_size = static_cast<std::int32_t>(
                socket.native_options.maximum_payload_size());
            return 0;
        }
        const auto bytes = std::span {static_cast<const std::byte*>(value),
            static_cast<std::size_t>(value_size)};
        const auto error = option == SRTO_ROBOTWEAX_PEERAUTH_KEY
            ? socket.native_options.set_peer_authentication_key(bytes)
            : socket.native_options.set_peer_authentication_trusted(bytes);
        return error == Error::none       ? 0
            : error == Error::unsupported ? unsupported_option()
                                          : invalid_parameter();
#else
        return unsupported_option();
#endif
    }
    case SRTO_ROBOTWEAX_PEERAUTH_OFFERED:
    case SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS:
    case SRTO_ROBOTWEAX_PEERAUTH_PEER:
        return unsupported_option();
    case SRTO_ROBOTWEAX_PEERAUTH_MODE: {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CLOSING || socket.state == SRTS_CLOSED)
            return unsupported_option();
        std::int32_t parsed = 0;
        const bool multicast_conflict =
            socket.group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
            || socket.incoming_group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
            || options.multicast_group_set || options.multicast_independent
            || options.multicast_source_set || options.multicast_coordinated;
        if (!read_value(value, value_size, parsed) || multicast_conflict)
            return invalid_parameter();
        return set_native(socket.native_options,
            SocketOption::peer_authentication_mode, parsed);
#else
        return unsupported_option();
#endif
    }
    case SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1: {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CLOSING || socket.state == SRTS_CLOSED)
            return unsupported_option();
        bool parsed = false;
        const bool group_conflict = socket.group_id != SRT_INVALID_SOCK
            || socket.incoming_group_type != SRT_GTYPE_UNDEFINED
            || (options.group_connect && !socket.listen_callback_active);
        if (!read_boolean(value, value_size, parsed)
            || (parsed && group_conflict))
            return invalid_parameter();
        return set_native(socket.native_options,
            SocketOption::peer_authentication_compat_no_acp1, parsed ? 1 : 0);
#else
        return unsupported_option();
#endif
    }
    case SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT: {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CLOSING || socket.state == SRTS_CLOSED)
            return unsupported_option();
        std::int32_t parsed = 0;
        if (socket.group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
            || !read_value(value, value_size, parsed) || parsed < 1'000
            || parsed > 30'000)
            return invalid_parameter();
        options.group_commit_timeout_milliseconds = parsed;
        return 0;
#else
        return unsupported_option();
#endif
    }
    case SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP: {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket.state == SRTS_CLOSING || socket.state == SRTS_CLOSED) {
            return unsupported_option();
        }
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed) || parsed < 1
            || parsed > 64) {
            return invalid_parameter();
        }
        options.peer_auth_max_setup_per_ip = parsed;
        return 0;
#else
        return unsupported_option();
#endif
    }
    case SRTO_ROBOTWEAX_ACP1_REQUIRED: {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed))
            return invalid_parameter();
        if (parsed
            && (socket.group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
                || socket.incoming_group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
                || options.multicast_group_set || options.multicast_independent
                || options.multicast_source_set
                || options.multicast_coordinated))
            return invalid_parameter();
        if (socket.group_id != SRT_INVALID_SOCK
            && parsed != socket.native_options.experimental_acp1())
            return invalid_parameter();
        return set_native(socket.native_options,
            SocketOption::experimental_acp1, parsed ? 1 : 0);
#else
        return unsupported_option();
#endif
    }
    case SRTO_ROBOTWEAX_SESSIONAUTH:
    case SRTO_ENFORCEDENCRYPTION: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) {
            return invalid_parameter();
        }
        return set_native(socket.native_options,
            option == SRTO_ROBOTWEAX_SESSIONAUTH
                ? SocketOption::session_authentication
                : SocketOption::enforced_encryption,
            parsed ? 1 : 0);
    }
    case SRTO_ROBOTWEAX_FECPOLICY: {
        // Follows the SRTO_DRIFTTRACER pattern: the native option owns the
        // state; the acceptance rules live in SocketOptions::set. Group
        // sockets and members reject the non-default policy.
        std::int32_t parsed = 0;
        if (!read_value(value, value_size, parsed)) {
            return invalid_parameter();
        }
        if (parsed != ROBOTWEAX_SRT_FECPOLICY_ALWAYS
            && (options.group_connect || socket.group_id != SRT_INVALID_SOCK)) {
            return invalid_parameter();
        }
        return set_native(
            socket.native_options, SocketOption::fec_policy, parsed);
    }
    case SRTO_ROBOTWEAX_TAILPROBE: {
        bool parsed = false;
        if (!read_boolean(value, value_size, parsed)) {
            return invalid_parameter();
        }
        if (parsed
            && (options.group_connect || socket.group_id != SRT_INVALID_SOCK)) {
            return invalid_parameter();
        }
        return set_native(socket.native_options,
            SocketOption::sender_tail_probe, parsed ? 1 : 0);
    }
    case SRTO_ROBOTWEAX_ACP1_ACTIVE:
    case SRTO_ISN:
    case SRTO_STATE:
    case SRTO_EVENT:
    case SRTO_SNDDATA:
    case SRTO_RCVDATA:
    case SRTO_VERSION:
    case SRTO_PEERVERSION:
    case SRTO_GROUPTYPE:
    case SRTO_ROBOTWEAX_PEER_HANDSHAKE:
    case SRTO_ROBOTWEAX_NPD_STATS:
    case SRTO_ROBOTWEAX_PMTU_STATS:
    case SRTO_ROBOTWEAX_PEER_IDENTITY:
    case SRTO_KMSTATE:
    case SRTO_SNDKMSTATE:
    case SRTO_RCVKMSTATE:
        return unsupported_option();
    default:
        return unsupported_option();
    }
}

int set_socket_option(SocketRecord& socket, SRT_SOCKOPT option,
    const void* value, int value_size) noexcept
{
    std::lock_guard option_lock(socket.option_mutex);
    const int result =
        set_socket_option_value(socket, option, value, value_size);
    if (result != 0) {
        return result;
    }
    std::shared_ptr<ConnectionRuntime> runtime;
    SocketOptions options;
    {
        std::lock_guard lock(socket.mutex);
        runtime = socket.runtime;
        if (socket.coordinated_member)
            runtime
                .reset(); // Only application I/O flags are mutable; no rebind.
        options = socket.native_options;
    }
    // Retain option_lock through publication so an older snapshot cannot
    // overwrite a newer setter, including updates made through a group.
    if (runtime != nullptr) {
        runtime->apply_options(options);
    }
    return 0;
}

} // namespace robotweax::srt::compat
