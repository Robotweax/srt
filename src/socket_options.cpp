#include "robotweax/srt/socket_options.hpp"

#include <algorithm>
#include <limits>

namespace robotweax::srt {
Error SocketOptions::reserve_npd_prefix(bool enabled) noexcept
{
    SocketOptions candidate = *this;
    candidate.npd_prefix_reserved_ = enabled;
    if (candidate.maximum_payload_size_limit() == 0U)
        return Error::invalid_payload_size;
    candidate.maximum_payload_size_ =
        std::min(candidate.requested_maximum_payload_size_,
            candidate.maximum_payload_size_limit());
    *this = candidate;
    return Error::none;
}

namespace {

[[nodiscard]] constexpr bool is_boolean(std::int64_t value) noexcept
{
    return value == 0 || value == 1;
}

} // namespace

void SocketOptions::apply_sensor_profile_bundle() noexcept
{
    transmission_type_ = TransmissionType::live;
    congestion_controller_ = CongestionController::live;
    tsbpd_mode_ = false;
    too_late_packet_drop_ = false;
    message_api_ = true;
    periodic_nak_ = false;
    retransmit_flag_ = false;
}

#ifdef ENABLE_AEAD_API_PREVIEW
bool SocketOptions::supports_aes_gcm_transport_bundle(
    TransmissionType transmission_type,
    CongestionController congestion_controller, bool tsbpd_mode,
    bool message_api) const noexcept
{
    const bool live_message = transmission_type == TransmissionType::live
        && congestion_controller == CongestionController::live && tsbpd_mode
        && message_api;
    const bool file_stream = transmission_type == TransmissionType::file
        && congestion_controller == CongestionController::file && !tsbpd_mode
        && !message_api;
    const bool control_message = transmission_type == TransmissionType::control
        && congestion_controller == CongestionController::control && !tsbpd_mode
        && message_api && enforced_encryption_;
    const bool sensor_message = transmission_type == TransmissionType::live
        && congestion_controller == CongestionController::live && !tsbpd_mode
        && message_api && enforced_encryption_;
    if (packet_filter_configuration_.sensor_profile()) {
        return sensor_message;
    }
    return packet_filter_configuration_.enabled
        ? live_message
        : (live_message || file_stream || control_message);
}
#endif

SocketOptions::~SocketOptions()
{
    default_crypto_provider().secure_erase(
        std::as_writable_bytes(std::span {passphrase_}));
}

Error SocketOptions::set(SocketOption option, std::int64_t value) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (option == SocketOption::peer_authentication_policy) {
        if (!is_boolean(value)
            || (value != 0
                && (rendezvous_ || experimental_acp1_
                    || packet_filter_configuration_.experimental()
                    || maximum_segment_size_ < 512 || !enforced_encryption_
                    || crypto_mode_ != CryptoMode::aes_gcm)))
            return Error::invalid_state;
        if (value != 0 && packet_filter_configuration_.enabled) {
            auto candidate = *this;
            candidate.peer_authentication_required_ = true;
            if (candidate.maximum_payload_size_limit() == 0U)
                return Error::invalid_state;
        }
        peer_authentication_required_ = value != 0;
        maximum_payload_size_ = std::min(
            requested_maximum_payload_size_, maximum_payload_size_limit());
        return Error::none;
    }
    if (option == SocketOption::peer_authentication_mode) {
        if (value
                != static_cast<std::int64_t>(PeerAuthenticationMode::hybrid_psk)
            && value
                != static_cast<std::int64_t>(
                    PeerAuthenticationMode::passwordless))
            return Error::invalid_state;
        peer_authentication_mode_ = static_cast<PeerAuthenticationMode>(value);
        return Error::none;
    }
    if (option == SocketOption::peer_authentication_compat_no_acp1) {
        if (!is_boolean(value))
            return Error::invalid_state;
        peer_authentication_compat_no_acp1_ = value != 0;
        return Error::none;
    }
    if (peer_authentication_required_
        && ((option == SocketOption::maximum_segment_size && value < 512)
            || (option == SocketOption::experimental_acp1 && value != 0)
            || (option == SocketOption::rendezvous && value != 0)
            || (option == SocketOption::enforced_encryption && value != 1)
            || (option == SocketOption::crypto_mode
                && value != static_cast<std::int64_t>(CryptoMode::aes_gcm))))
        return Error::invalid_state;
#endif
    switch (option) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    case SocketOption::peer_authentication_policy:
    case SocketOption::peer_authentication_mode:
    case SocketOption::peer_authentication_compat_no_acp1:
        return Error::invalid_state; // handled above
#endif

    case SocketOption::input_bandwidth_bytes_per_second:
        if (value < 0) return Error::invalid_state;
        input_bandwidth_ = static_cast<std::uint64_t>(value);
        return Error::none;
    case SocketOption::minimum_input_bandwidth_bytes_per_second:
        if (value < 0) return Error::invalid_state;
        minimum_input_bandwidth_ = static_cast<std::uint64_t>(value);
        return Error::none;
    case SocketOption::maximum_bandwidth_bytes_per_second:
        if (value < -1) return Error::invalid_state;
        maximum_bandwidth_ = value;
        return Error::none;
#ifdef ENABLE_MAXREXMITBW
    case SocketOption::maximum_retransmission_bandwidth_bytes_per_second:
        if (value < -1)
            return Error::invalid_state;
        maximum_retransmission_bandwidth_ = value;
        return Error::none;
#endif
    case SocketOption::overhead_bandwidth_percent:
        if (value < 0 || value > 100) return Error::invalid_state;
        overhead_percent_ = static_cast<std::uint32_t>(value);
        return Error::none;
    case SocketOption::receiver_latency_milliseconds:
        if (value < 0 || value > std::numeric_limits<std::uint16_t>::max()) {
            return Error::invalid_state;
        }
        receiver_latency_milliseconds_ = static_cast<std::uint16_t>(value);
        return Error::none;
    case SocketOption::peer_latency_milliseconds:
        if (value < 0 || value > std::numeric_limits<std::uint16_t>::max()) {
            return Error::invalid_state;
        }
        peer_latency_milliseconds_ = static_cast<std::uint16_t>(value);
        return Error::none;
    case SocketOption::sender_drop_delay_milliseconds:
        if (value < -1 || value > std::numeric_limits<std::int32_t>::max()) {
            return Error::invalid_state;
        }
        if (control_profile() && value != -1) {
            return Error::invalid_state;
        }
        sender_drop_delay_milliseconds_ = static_cast<std::int32_t>(value);
        return Error::none;
    case SocketOption::drift_tracer:
        if (!is_boolean(value)) return Error::invalid_state;
        drift_tracer_ = value != 0;
        return Error::none;
    case SocketOption::tsbpd_mode:
        if (!is_boolean(value)) return Error::invalid_state;
        if ((is_experimental_congestion_controller(congestion_controller_)
                || packet_filter_configuration_.experimental()
                || fec_policy_ == FecPolicy::arqfirst)
            && value == 0)
            return Error::invalid_state;
        if ((packet_filter_configuration_.sensor_profile() || control_profile())
            && value != 0) {
            return Error::invalid_state;
        }
#ifdef ENABLE_AEAD_API_PREVIEW
        if (crypto_mode_ == CryptoMode::aes_gcm
            && !supports_aes_gcm_transport_bundle(transmission_type_,
                congestion_controller_, value != 0, message_api_)) {
            return Error::invalid_state;
        }
#endif
        tsbpd_mode_ = value != 0;
        return Error::none;
    case SocketOption::too_late_packet_drop:
        if (!is_boolean(value)) return Error::invalid_state;
        if ((packet_filter_configuration_.sensor_profile() || control_profile())
            && value != 0) {
            return Error::invalid_state;
        }
        too_late_packet_drop_ = value != 0;
        return Error::none;
    case SocketOption::periodic_nak:
        if (!is_boolean(value)) return Error::invalid_state;
        if ((packet_filter_configuration_.sensor_profile() || control_profile())
            && value != 0) {
            return Error::invalid_state;
        }
        periodic_nak_ = value != 0;
        return Error::none;
    case SocketOption::retransmit_flag:
        if (!is_boolean(value)) return Error::invalid_state;
        if ((packet_filter_configuration_.sensor_profile() || control_profile())
            && value != 0) {
            return Error::invalid_state;
        }
        retransmit_flag_ = value != 0;
        return Error::none;
    case SocketOption::maximum_reorder_tolerance_packets:
        if (value < 0
            || value > std::numeric_limits<std::int32_t>::max()) {
            return Error::invalid_state;
        }
        maximum_reorder_tolerance_packets_ =
            static_cast<std::uint32_t>(value);
        if (reorder_tolerance_revision_
            != std::numeric_limits<std::uint64_t>::max()) {
            ++reorder_tolerance_revision_;
        }
        return Error::none;
    case SocketOption::send_buffer_packets:
        if (value <= 0 || value >= SequenceNumber::half_range) return Error::invalid_state;
        send_buffer_packets_ = static_cast<std::size_t>(value);
        return Error::none;
    case SocketOption::receive_buffer_packets:
        if (value <= 0 || value >= SequenceNumber::half_range) return Error::invalid_state;
        receive_buffer_packets_ = static_cast<std::size_t>(value);
        return Error::none;
    case SocketOption::flow_window_packets:
        if (value <= 0 || value >= SequenceNumber::half_range) return Error::invalid_state;
        flow_window_packets_ = static_cast<std::uint32_t>(value);
        return Error::none;
    case SocketOption::maximum_segment_size:
        if (experimental_acp1_ && value < 256)
            return Error::invalid_state;
        if (value < static_cast<std::int64_t>(
                minimum_maximum_segment_size)
            || value > static_cast<std::int64_t>(
                default_maximum_segment_size)) {
            return Error::invalid_state;
        }
        if (effective_session_authentication()
            && packet_filter_configuration_.enabled
            && static_cast<std::size_t>(value) <= packet_header_size_
                    + packet_filter_configuration_.extra_header_size()
                    + authenticated_fec_overhead
                    + (npd_prefix_reserved_ ? 1U : 0U)
                    + (requires_authenticated_data()
                            ? srt_gcm_authentication_tag_size
                            : 0U))
            return Error::invalid_state;
        if (npd_prefix_reserved_) {
            auto candidate = *this;
            candidate.maximum_segment_size_ = static_cast<std::size_t>(value);
            if (candidate.maximum_payload_size_limit() == 0U)
                return Error::invalid_state;
        }
        maximum_segment_size_ = static_cast<std::size_t>(value);
        maximum_payload_size_ = std::min(
            requested_maximum_payload_size_,
            maximum_payload_size_limit());
        return Error::none;
    case SocketOption::maximum_payload_size: {
        const auto limit = maximum_payload_size_limit();
        if (value < 0 || limit == 0U
            || value > static_cast<std::int64_t>(limit)) {
            return Error::invalid_state;
        }
        // Zero follows the packet budget after MSS and address negotiation.
        requested_maximum_payload_size_ = value == 0
            ? automatic_payload_size_limit
            : static_cast<std::size_t>(value);
        maximum_payload_size_ =
            std::min(requested_maximum_payload_size_, limit);
        return Error::none;
    }
    case SocketOption::encryption_key_length:
        if (value != 0 && value != 16 && value != 24 && value != 32) {
            return Error::invalid_state;
        }
        encryption_key_length_ = static_cast<std::size_t>(value);
        return Error::none;
    case SocketOption::key_refresh_rate_packets: {
        if (value < 0 || value > maximum_key_refresh_rate) {
            return Error::invalid_state;
        }
        const auto raw = static_cast<std::uint32_t>(value);
        const std::uint32_t effective_refresh =
            raw == 0U ? default_key_refresh_rate : raw;
        // A positive preannouncement must fit below half the refresh period.
        // Zero is the default sentinel, not a usable clamped announcement.
        if (effective_refresh < 3U) {
            return Error::invalid_state;
        }
        const std::uint32_t effective_preannouncement =
            key_preannouncement_packets_ == 0U
            ? default_key_preannouncement
            : key_preannouncement_packets_;
        key_refresh_rate_packets_ = raw;
        if (effective_preannouncement
            > (effective_refresh - 1U) / 2U) {
            key_preannouncement_packets_ =
                (effective_refresh - 1U) / 2U;
        }
        return Error::none;
    }
    case SocketOption::key_preannouncement_packets: {
        if (value < 0
            || value > std::numeric_limits<std::uint32_t>::max()) {
            return Error::invalid_state;
        }
        const auto raw = static_cast<std::uint32_t>(value);
        const std::uint32_t effective =
            raw == 0U ? default_key_preannouncement : raw;
        const std::uint32_t refresh =
            key_refresh_rate_packets_ == 0U
            ? default_key_refresh_rate
            : key_refresh_rate_packets_;
        if (effective == 0U
            || effective > (refresh - 1U) / 2U) {
            return Error::invalid_state;
        }
        key_preannouncement_packets_ = raw;
        return Error::none;
    }
    case SocketOption::enforced_encryption:
        if (!is_boolean(value)) return Error::invalid_state;
        if (value == 0
            && (requires_authenticated_data() || session_authentication_)) {
            return Error::invalid_state;
        }
        enforced_encryption_ = value != 0;
        return Error::none;
    case SocketOption::experimental_acp1:
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        if (!is_boolean(value) || (value != 0 && maximum_segment_size_ < 256U)
            || (value == 0 && rendezvous_ && session_authentication_))
            return Error::invalid_state;
        experimental_acp1_ = value != 0;
        return Error::none;
#else
        return Error::invalid_state;
#endif
    case SocketOption::fec_policy:
        // Accepted only for the configuration the ARQ-first evidence covers;
        // every other combination is rejected (SRT_EINVPARAM at the C API).
        if (value != static_cast<std::int64_t>(FecPolicy::always)
            && value != static_cast<std::int64_t>(FecPolicy::arqfirst))
            return Error::invalid_state;
        if (value == static_cast<std::int64_t>(FecPolicy::arqfirst)
            && !supports_arqfirst_fec())
            return Error::invalid_state;
        // The tail loss probe is only proposed together with ARQ-first FEC;
        // turn it off before returning to the always-on policy.
        if (value == static_cast<std::int64_t>(FecPolicy::always)
            && sender_tail_probe_)
            return Error::invalid_state;
        fec_policy_ = static_cast<FecPolicy>(value);
        return Error::none;
    case SocketOption::sender_tail_probe:
        if (!is_boolean(value))
            return Error::invalid_state;
        if (value != 0 && fec_policy_ != FecPolicy::arqfirst)
            return Error::invalid_state;
        sender_tail_probe_ = value != 0;
        return Error::none;
    case SocketOption::session_authentication:
        if (value != 0 && packet_filter_configuration_.experimental())
            return Error::invalid_state;
        if (!is_boolean(value)
            || (value != 0
                && (!enforced_encryption_
                    || (rendezvous_ && !experimental_acp1_))))
            return Error::invalid_state;
        if (value != 0 && packet_filter_configuration_.enabled
            && maximum_payload_size_limit() <= authenticated_fec_overhead
            && !effective_session_authentication())
            return Error::invalid_state;
        session_authentication_ = value != 0;
        maximum_payload_size_ = std::min(
            requested_maximum_payload_size_, maximum_payload_size_limit());
        return Error::none;
    case SocketOption::rendezvous:
        if (!is_boolean(value)
            || (value != 0
                && is_experimental_congestion_controller(
                    congestion_controller_))
            || (value != 0 && packet_filter_configuration_.experimental())
            || (value != 0 && fec_policy_ == FecPolicy::arqfirst)
            || (value != 0 && session_authentication_ && !experimental_acp1_))
            return Error::invalid_state;
        rendezvous_ = value != 0;
        return Error::none;
    case SocketOption::message_api:
        if (!is_boolean(value)) return Error::invalid_state;
        if ((is_experimental_congestion_controller(congestion_controller_)
                || packet_filter_configuration_.experimental())
            && value == 0)
            return Error::invalid_state;
        if ((packet_filter_configuration_.sensor_profile() || control_profile())
            && value == 0) {
            return Error::invalid_state;
        }
#ifdef ENABLE_AEAD_API_PREVIEW
        if (crypto_mode_ == CryptoMode::aes_gcm
            && !supports_aes_gcm_transport_bundle(transmission_type_,
                congestion_controller_, tsbpd_mode_, value != 0)) {
            return Error::invalid_state;
        }
#endif
        message_api_ = value != 0;
        return Error::none;
    case SocketOption::transmission_type:
        if (value == static_cast<std::int64_t>(TransmissionType::live)) {
            transmission_type_ = TransmissionType::live;
            congestion_controller_ = CongestionController::live;
            tsbpd_mode_ = true;
            receiver_latency_milliseconds_ = 120;
            peer_latency_milliseconds_ = 0;
            too_late_packet_drop_ = true;
            sender_drop_delay_milliseconds_ = 0;
            message_api_ = true;
            periodic_nak_ = true;
            retransmit_flag_ = true;
            requested_maximum_payload_size_ = 1'316;
            maximum_payload_size_ = std::min(
                requested_maximum_payload_size_,
                maximum_payload_size_limit());
            if (packet_filter_configuration_.sensor_profile()) {
                apply_sensor_profile_bundle();
            }
            return Error::none;
        }
        if (value == static_cast<std::int64_t>(TransmissionType::file)) {
            if (packet_filter_configuration_.sensor_profile()
                || packet_filter_configuration_.experimental()
                || fec_policy_ == FecPolicy::arqfirst) {
                return Error::invalid_state;
            }
#ifdef ENABLE_AEAD_API_PREVIEW
            if (crypto_mode_ == CryptoMode::aes_gcm
                && packet_filter_configuration_.enabled) {
                return Error::invalid_state;
            }
#endif
            transmission_type_ = TransmissionType::file;
            congestion_controller_ = CongestionController::file;
            tsbpd_mode_ = false;
            receiver_latency_milliseconds_ = 0;
            peer_latency_milliseconds_ = 0;
            too_late_packet_drop_ = false;
            sender_drop_delay_milliseconds_ = -1;
            message_api_ = false;
            periodic_nak_ = false;
            // FileCC selects the classic retransmission algorithm, but it
            // still advertises the DATA-header retransmission-bit capability.
            retransmit_flag_ = true;
            requested_maximum_payload_size_ =
                maximum_data_payload_size;
            maximum_payload_size_ = std::min(
                requested_maximum_payload_size_,
                maximum_payload_size_limit());
            return Error::none;
        }
        if (value == static_cast<std::int64_t>(TransmissionType::control)) {
            if (packet_filter_configuration_.enabled
                || fec_policy_ == FecPolicy::arqfirst) {
                return Error::invalid_state;
            }
#ifdef ENABLE_AEAD_API_PREVIEW
            if (crypto_mode_ == CryptoMode::aes_gcm && !enforced_encryption_) {
                return Error::invalid_state;
            }
#endif
            transmission_type_ = TransmissionType::control;
            congestion_controller_ = CongestionController::control;
            tsbpd_mode_ = false;
            receiver_latency_milliseconds_ = 0;
            peer_latency_milliseconds_ = 0;
            too_late_packet_drop_ = false;
            sender_drop_delay_milliseconds_ = -1;
            message_api_ = true;
            periodic_nak_ = false;
            retransmit_flag_ = false;
            requested_maximum_payload_size_ = maximum_data_payload_size;
            maximum_payload_size_ = std::min(
                requested_maximum_payload_size_, maximum_payload_size_limit());
            return Error::none;
        }
        return Error::invalid_state;
    case SocketOption::congestion_controller:
        if (value == static_cast<std::int64_t>(
                CongestionController::live)
            || value == static_cast<std::int64_t>(
                CongestionController::file)) {
            if ((packet_filter_configuration_.sensor_profile()
                    || packet_filter_configuration_.experimental())
                && value
                    != static_cast<std::int64_t>(CongestionController::live)) {
                return Error::invalid_state;
            }
            if (control_profile()) {
                return Error::invalid_state;
            }
#ifdef ENABLE_AEAD_API_PREVIEW
            if (crypto_mode_ == CryptoMode::aes_gcm
                && !supports_aes_gcm_transport_bundle(transmission_type_,
                    static_cast<CongestionController>(value), tsbpd_mode_,
                    message_api_)) {
                return Error::invalid_state;
            }
#endif
            congestion_controller_ =
                static_cast<CongestionController>(value);
            return Error::none;
        }
        return Error::invalid_state;
#ifdef ENABLE_AEAD_API_PREVIEW
    case SocketOption::crypto_mode:
        if (experimental_acp1_
            && value != static_cast<std::int64_t>(CryptoMode::aes_gcm))
            return Error::invalid_state;
        if (value == static_cast<std::int64_t>(CryptoMode::aes_gcm)
            && packet_filter_configuration_.experimental())
            return Error::invalid_state;
        if (value < static_cast<std::int64_t>(CryptoMode::automatic)
            || value > static_cast<std::int64_t>(CryptoMode::aes_gcm)) {
            return Error::invalid_state;
        }
        if (value == static_cast<std::int64_t>(CryptoMode::aes_gcm)
            && !supports_aes_gcm_transport_bundle(transmission_type_,
                congestion_controller_, tsbpd_mode_, message_api_)) {
            return Error::invalid_state;
        }
        if (effective_session_authentication()
            && packet_filter_configuration_.enabled
            && maximum_payload_size_limit(
                   value == static_cast<std::int64_t>(CryptoMode::aes_gcm)
                       ? CryptoMode::aes_gcm
                       : CryptoMode::aes_ctr)
                == 0U)
            return Error::invalid_state;
        crypto_mode_ = static_cast<CryptoMode>(value);
        maximum_payload_size_ = std::min(
            requested_maximum_payload_size_, maximum_payload_size_limit());
        return Error::none;
#endif
    }
    return Error::unsupported;
}

SocketOptionResult SocketOptions::get(SocketOption option) const noexcept
{
    switch (option) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    case SocketOption::peer_authentication_policy:
        return {.value = peer_authentication_required_ ? 1 : 0};
    case SocketOption::peer_authentication_mode:
        return {.value = static_cast<std::int64_t>(peer_authentication_mode_)};
    case SocketOption::peer_authentication_compat_no_acp1:
        return {.value = peer_authentication_compat_no_acp1_ ? 1 : 0};
#endif

    case SocketOption::input_bandwidth_bytes_per_second: return {.value = static_cast<std::int64_t>(input_bandwidth_)};
    case SocketOption::minimum_input_bandwidth_bytes_per_second: return {.value = static_cast<std::int64_t>(minimum_input_bandwidth_)};
    case SocketOption::maximum_bandwidth_bytes_per_second: return {.value = maximum_bandwidth_};
#ifdef ENABLE_MAXREXMITBW
    case SocketOption::maximum_retransmission_bandwidth_bytes_per_second:
        return {.value = maximum_retransmission_bandwidth_};
#endif
    case SocketOption::overhead_bandwidth_percent: return {.value = overhead_percent_};
    case SocketOption::receiver_latency_milliseconds: return {.value = receiver_latency_milliseconds_};
    case SocketOption::peer_latency_milliseconds: return {.value = peer_latency_milliseconds_};
    case SocketOption::sender_drop_delay_milliseconds: return {.value = sender_drop_delay_milliseconds_};
    case SocketOption::drift_tracer: return {.value = drift_tracer_ ? 1 : 0};
    case SocketOption::tsbpd_mode: return {.value = tsbpd_mode_ ? 1 : 0};
    case SocketOption::too_late_packet_drop: return {.value = too_late_packet_drop_ ? 1 : 0};
    case SocketOption::periodic_nak: return {.value = periodic_nak_ ? 1 : 0};
    case SocketOption::retransmit_flag: return {.value = retransmit_flag_ ? 1 : 0};
    case SocketOption::maximum_reorder_tolerance_packets:
        return {.value = maximum_reorder_tolerance_packets_};
    case SocketOption::send_buffer_packets: return {.value = static_cast<std::int64_t>(send_buffer_packets_)};
    case SocketOption::receive_buffer_packets: return {.value = static_cast<std::int64_t>(receive_buffer_packets_)};
    case SocketOption::flow_window_packets: return {.value = flow_window_packets_};
    case SocketOption::maximum_segment_size:
        return {.value = static_cast<std::int64_t>(
            maximum_segment_size_)};
    case SocketOption::maximum_payload_size: return {.value = static_cast<std::int64_t>(maximum_payload_size_)};
    case SocketOption::encryption_key_length: return {.value = static_cast<std::int64_t>(encryption_key_length_)};
    case SocketOption::key_refresh_rate_packets: return {.value = key_refresh_rate_packets_};
    case SocketOption::key_preannouncement_packets: return {.value = key_preannouncement_packets_};
    case SocketOption::experimental_acp1:
        return {.value = experimental_acp1_ ? 1 : 0};
    case SocketOption::fec_policy:
        return {.value = static_cast<std::int64_t>(fec_policy_)};
    case SocketOption::sender_tail_probe:
        return {.value = sender_tail_probe_ ? 1 : 0};
    case SocketOption::session_authentication:
        return {.value = session_authentication_ ? 1 : 0};
    case SocketOption::enforced_encryption: return {.value = enforced_encryption_ ? 1 : 0};
    case SocketOption::rendezvous: return {.value = rendezvous_ ? 1 : 0};
    case SocketOption::message_api: return {.value = message_api_ ? 1 : 0};
    case SocketOption::transmission_type:
        return {.value = static_cast<std::int64_t>(transmission_type_)};
    case SocketOption::congestion_controller:
        return {.value = static_cast<std::int64_t>(
            congestion_controller_)};
#ifdef ENABLE_AEAD_API_PREVIEW
    case SocketOption::crypto_mode:
        return {.value = static_cast<std::int64_t>(crypto_mode_)};
#endif
    }
    return {.error = Error::unsupported};
}

Error SocketOptions::set_passphrase(
    std::string_view passphrase) noexcept
{
    if (!passphrase.empty() && packet_filter_configuration_.experimental())
        return Error::invalid_state;
    if (!passphrase.empty()
        && (passphrase.size() < minimum_passphrase_size
            || passphrase.size() > maximum_passphrase_size)) {
        return Error::invalid_state;
    }
    default_crypto_provider().secure_erase(
        std::as_writable_bytes(std::span {passphrase_}));
    std::copy(passphrase.begin(), passphrase.end(),
        passphrase_.begin());
    passphrase_size_ = passphrase.size();
    passphrase_forgotten_ = false;
    return Error::none;
}

void SocketOptions::forget_passphrase() noexcept
{
    if (passphrase_size_ != 0U)
        passphrase_forgotten_ = true;
    default_crypto_provider().secure_erase(
        std::as_writable_bytes(std::span {passphrase_}));
    passphrase_size_ = 0U;
}

Error SocketOptions::set_packet_filter(
    std::string_view configuration) noexcept
{
    if ((control_profile()
            || is_experimental_congestion_controller(congestion_controller_))
        && !configuration.empty()) {
        return Error::invalid_state;
    }
    const auto parsed =
        parse_packet_filter_configuration(
            configuration);
    if (!parsed) {
        return parsed.error;
    }
    if (parsed.configuration.experimental()
        && (transmission_type_ != TransmissionType::live
            || congestion_controller_ != CongestionController::live
            || !message_api_ || !tsbpd_mode_ || rendezvous_
            || session_authentication_ || encryption_enabled()
#ifdef ENABLE_AEAD_API_PREVIEW
            || crypto_mode_ == CryptoMode::aes_gcm
#endif
            ))
        return Error::invalid_state;
    if (parsed.configuration.sensor_profile()
        && (transmission_type_ != TransmissionType::live
            || congestion_controller_ != CongestionController::live
            || !message_api_)) {
        return Error::invalid_state;
    }
    if (fec_policy_ == FecPolicy::arqfirst
        && !arqfirst_fec_compatible(parsed.configuration)) {
        return Error::invalid_state;
    }
#ifdef ENABLE_AEAD_API_PREVIEW
    if (parsed.configuration.sensor_profile()
        && crypto_mode_ == CryptoMode::aes_gcm && !enforced_encryption_) {
        return Error::invalid_state;
    }
    if (parsed.configuration.enabled && crypto_mode_ == CryptoMode::aes_gcm
        && (transmission_type_ != TransmissionType::live
            || congestion_controller_ != CongestionController::live
            || (!tsbpd_mode_ && !parsed.configuration.sensor_profile())
            || !message_api_)) {
        return Error::invalid_state;
    }
#endif
    if (effective_session_authentication() && parsed.configuration.enabled) {
        auto candidate = *this;
        candidate.packet_filter_configuration_ = parsed.configuration;
        if (candidate.maximum_payload_size_limit() == 0U)
            return Error::invalid_state;
    }
    packet_filter_configuration_ =
        parsed.configuration;
    if (packet_filter_configuration_.sensor_profile()) {
        apply_sensor_profile_bundle();
    }
    maximum_payload_size_ = std::min(
        requested_maximum_payload_size_,
        maximum_payload_size_limit());
    return Error::none;
}

Error SocketOptions::set_congestion_controller(
    std::string_view name) noexcept
{
    CongestionController parsed =
        CongestionController::live;
    if (!parse_congestion_controller(name, parsed)) {
        return Error::invalid_state;
    }
    if (is_experimental_congestion_controller(parsed)
        && (transmission_type_ != TransmissionType::live || !tsbpd_mode_
            || !message_api_ || rendezvous_
            || packet_filter_configuration_.enabled))
        return Error::invalid_state;
    if (packet_filter_configuration_.sensor_profile()
        && parsed != CongestionController::live) {
        return Error::invalid_state;
    }
    if (packet_filter_configuration_.experimental()
        && parsed != CongestionController::live)
        return Error::invalid_state;
    if (control_profile() || parsed == CongestionController::control) {
        return Error::invalid_state;
    }
    if (fec_policy_ == FecPolicy::arqfirst
        && parsed != CongestionController::live) {
        return Error::invalid_state;
    }
#ifdef ENABLE_AEAD_API_PREVIEW
    if (crypto_mode_ == CryptoMode::aes_gcm
        && !supports_aes_gcm_transport_bundle(
            transmission_type_, parsed, tsbpd_mode_, message_api_)) {
        return Error::invalid_state;
    }
#endif
    congestion_controller_ = parsed;
    return Error::none;
}

void SocketOptions::set_effective_packet_filter(
    const PacketFilterConfiguration&
        configuration) noexcept
{
    packet_filter_configuration_ = configuration;
    if (packet_filter_configuration_.sensor_profile()) {
        apply_sensor_profile_bundle();
    }
    maximum_payload_size_ = std::min(
        requested_maximum_payload_size_,
        maximum_payload_size_limit());
}

void SocketOptions::constrain_to_address_family(
    IpAddressFamily family) noexcept
{
    packet_header_size_ =
        family == IpAddressFamily::ipv6
        ? ipv6_srt_packet_overhead
        : ipv4_srt_packet_overhead;
    maximum_payload_size_ = std::min(
        requested_maximum_payload_size_,
        maximum_payload_size_limit(family));
}

HandshakeExtensionParameters SocketOptions::handshake_parameters() const noexcept
{
    HandshakeExtensionParameters result;
    result.flags = 0;
    if (tsbpd_mode_) {
        result.flags |= static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_send)
            | static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive);
    }
    if (too_late_packet_drop_) {
        result.flags |= static_cast<std::uint32_t>(HandshakeExtensionFlag::too_late_packet_drop);
    }
    if (periodic_nak_) {
        result.flags |= static_cast<std::uint32_t>(HandshakeExtensionFlag::periodic_nak);
    }
    if (retransmit_flag_) {
        result.flags |= static_cast<std::uint32_t>(HandshakeExtensionFlag::retransmit_flag);
    }
    if (!message_api_) {
        result.flags |= static_cast<std::uint32_t>(
            HandshakeExtensionFlag::stream);
    }
    if (encryption_enabled()) {
        result.flags |= static_cast<std::uint32_t>(
            HandshakeExtensionFlag::crypt);
    }
    result.flags |= static_cast<std::uint32_t>(
        HandshakeExtensionFlag::packet_filter);
    result.receiver_tsbpd_delay_milliseconds = receiver_latency_milliseconds_;
    result.sender_tsbpd_delay_milliseconds = peer_latency_milliseconds_;
    return result;
}

CryptoConfiguration SocketOptions::crypto_configuration() const noexcept
{
    return {
        .passphrase = passphrase(),
#ifdef ENABLE_AEAD_API_PREVIEW
        .mode = crypto_mode_,
        .enable_aes_gcm = true,
#endif
        .key_length = encryption_key_length_ == 0U ? minimum_aes_key_size
                                                   : encryption_key_length_,
        .refresh_rate_packets = key_refresh_rate_packets_ == 0U
            ? default_key_refresh_rate
            : key_refresh_rate_packets_,
        .preannouncement_packets = key_preannouncement_packets_ == 0U
            ? default_key_preannouncement
            : key_preannouncement_packets_,
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        .peer_authentication_passwordless = peer_authentication_passwordless(),
#endif
    };
}

LiveRateController::Configuration SocketOptions::live_rate_configuration() const noexcept
{
    return {
        .input_bandwidth_bytes_per_second = input_bandwidth_,
        .minimum_input_bandwidth_bytes_per_second =
            minimum_input_bandwidth_,
        .maximum_bandwidth_bytes_per_second = maximum_bandwidth_,
        .overhead_percent = overhead_percent_,
        .maximum_payload_size = maximum_payload_size_,
        .packet_header_size = packet_header_size_,
    };
}

} // namespace robotweax::srt
