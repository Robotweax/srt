#include "robotweax/srt/handshake.hpp"

#include "hsv5_version_policy.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>

namespace robotweax::srt {
namespace {

constexpr int packet_filter_rejection_reason = 14;
constexpr int message_api_rejection_reason = 12;
constexpr int congestion_rejection_reason = 13;
constexpr int group_rejection_reason = 15;
constexpr int version_rejection_reason = 8;
constexpr int rogue_rejection_reason = 4;
constexpr std::uint16_t induction_datagram_socket_type = 2;

[[nodiscard]] std::uint32_t read_u32(const std::byte* bytes) noexcept
{
    return (std::to_integer<std::uint32_t>(bytes[0]) << 24U)
        | (std::to_integer<std::uint32_t>(bytes[1]) << 16U)
        | (std::to_integer<std::uint32_t>(bytes[2]) << 8U)
        | std::to_integer<std::uint32_t>(bytes[3]);
}

void write_u32(std::byte* bytes, std::uint32_t value) noexcept
{
    bytes[0] = static_cast<std::byte>((value >> 24U) & 0xffU);
    bytes[1] = static_cast<std::byte>((value >> 16U) & 0xffU);
    bytes[2] = static_cast<std::byte>((value >> 8U) & 0xffU);
    bytes[3] = static_cast<std::byte>(value & 0xffU);
}

[[nodiscard]] bool valid_request(std::int32_t request) noexcept
{
    return request == static_cast<std::int32_t>(HandshakeRequest::induction)
        || request == static_cast<std::int32_t>(HandshakeRequest::wave_a_hand)
        || request == static_cast<std::int32_t>(HandshakeRequest::conclusion)
        || request == static_cast<std::int32_t>(HandshakeRequest::agreement)
        || request >= 1'000;
}

[[nodiscard]] constexpr bool valid_initial_sequence(
    std::uint32_t value) noexcept
{
    return value <= SequenceNumber::mask;
}

[[nodiscard]] constexpr bool valid_flow_window(std::uint32_t value) noexcept
{
    return value >= 2U
        && value
        <= static_cast<std::uint32_t>(std::numeric_limits<std::int32_t>::max());
}

} // namespace

HandshakeDecodeResult decode_handshake(std::span<const std::byte> payload) noexcept
{
    const auto decoded = decode_handshake_payload(payload);
    if (!decoded) {
        return {.error = decoded.error};
    }
    return {.handshake = decoded.handshake};
}

HandshakePayloadDecodeResult decode_handshake_payload(
    std::span<const std::byte> payload) noexcept
{
    if (payload.size() < handshake_size) {
        return {.error = Error::invalid_handshake_size};
    }

    Handshake packet;
    packet.version = read_u32(payload.data());
    const std::uint32_t fields = read_u32(payload.data() + 4);
    packet.encryption_field = static_cast<std::uint16_t>(fields >> 16U);
    packet.extension_field = static_cast<std::uint16_t>(fields & 0xffffU);
    const std::uint32_t initial_sequence = read_u32(payload.data() + 8);
    packet.initial_sequence = SequenceNumber {initial_sequence};
    packet.maximum_transmission_unit = read_u32(payload.data() + 12);
    packet.flow_window = read_u32(payload.data() + 16);
    const std::int32_t request = static_cast<std::int32_t>(read_u32(payload.data() + 20));
    packet.request = static_cast<HandshakeRequest>(request);
    packet.socket_id = read_u32(payload.data() + 24);
    packet.syn_cookie = read_u32(payload.data() + 28);
    for (std::size_t index = 0; index < packet.peer_address.size(); ++index) {
        packet.peer_address[index] = read_u32(payload.data() + 32 + index * 4);
    }

    // A rejection is read for its reason only. Deployed listeners
    // (zsiec/srtgo 0.4.0) send it with MSS and flow window zero.
    const bool rejection = request >= 1'000;
    if ((packet.version != handshake_version_4
            && packet.version != handshake_version_5)
        || !valid_initial_sequence(initial_sequence)
        || (!rejection
            && (packet.maximum_transmission_unit < 76U
                || !valid_flow_window(packet.flow_window)))
        || !valid_request(request)) {
        return {.error = Error::invalid_handshake_value};
    }
    return {
        .handshake = packet,
        .extensions = payload.subspan(handshake_size),
    };
}

HandshakeEncodeResult encode_handshake_payload(
    const Handshake& handshake,
    std::span<const std::byte> extensions,
    std::span<std::byte> destination) noexcept
{
    const std::size_t required = handshake_size + extensions.size();
    if (destination.size() < required) {
        return {.error = Error::buffer_too_small};
    }
    const auto error = encode_handshake(handshake, destination.first(handshake_size));
    if (error != Error::none) {
        return {.error = error};
    }
    std::copy(extensions.begin(), extensions.end(), destination.begin() + handshake_size);
    return {.bytes_written = required};
}

Error encode_handshake(const Handshake& packet, std::span<std::byte> destination) noexcept
{
    if (destination.size() < handshake_size) {
        return Error::buffer_too_small;
    }
    const auto request = static_cast<std::int32_t>(packet.request);
    if ((packet.version != handshake_version_4
            && packet.version != handshake_version_5)
        || !valid_initial_sequence(packet.initial_sequence.value())
        || packet.maximum_transmission_unit < 76U
        || !valid_flow_window(packet.flow_window) || !valid_request(request)) {
        return Error::invalid_handshake_value;
    }

    write_u32(destination.data(), packet.version);
    write_u32(destination.data() + 4,
        (static_cast<std::uint32_t>(packet.encryption_field) << 16U)
            | packet.extension_field);
    write_u32(destination.data() + 8, packet.initial_sequence.value());
    write_u32(destination.data() + 12, packet.maximum_transmission_unit);
    write_u32(destination.data() + 16, packet.flow_window);
    write_u32(destination.data() + 20, static_cast<std::uint32_t>(request));
    write_u32(destination.data() + 24, packet.socket_id);
    write_u32(destination.data() + 28, packet.syn_cookie);
    for (std::size_t index = 0; index < packet.peer_address.size(); ++index) {
        write_u32(destination.data() + 32 + index * 4, packet.peer_address[index]);
    }
    return Error::none;
}

HandshakeMachine::HandshakeMachine(Configuration configuration) noexcept
    : configuration_(configuration)
    , negotiated_initial_sequence_(configuration.initial_sequence)
    , peer_initial_sequence_(configuration.initial_sequence)
{
}

Handshake HandshakeMachine::base_packet(HandshakeRequest request) const noexcept
{
    Handshake packet;
    packet.version = request == HandshakeRequest::induction
        ? handshake_version_4
        : handshake_version_5;
    packet.initial_sequence = configuration_.initial_sequence;
    packet.maximum_transmission_unit = configuration_.maximum_transmission_unit;
    packet.flow_window = configuration_.flow_window;
    packet.request = request;
    packet.socket_id = configuration_.local_socket_id;
    if (request == HandshakeRequest::induction) {
        // The caller's INDUCTION announces the datagram socket type (2)
        // in the Extension Field, as the HSv5 handshake specification
        // requires and the reference implementation sends.
        packet.extension_field = induction_datagram_socket_type;
    } else {
        packet.encryption_field =
            configuration_.encryption_field;
    }
    return packet;
}

HandshakeExtensionParameters HandshakeMachine::response_extension_parameters() const noexcept
{
    auto response = configuration_.extension_parameters;
    if (has_peer_extension_parameters_) {
        response.receiver_tsbpd_delay_milliseconds = std::max(
            response.receiver_tsbpd_delay_milliseconds,
            peer_extension_parameters_.sender_tsbpd_delay_milliseconds);
        response.sender_tsbpd_delay_milliseconds = std::max(
            response.sender_tsbpd_delay_milliseconds,
            peer_extension_parameters_.receiver_tsbpd_delay_milliseconds);
    }
    return response;
}

HandshakeActions HandshakeMachine::reject_locally(
    int rejection_reason) noexcept
{
    rejection_reason_ = rejection_reason;
    state_ = HandshakeState::rejected;
    HandshakeActions actions;
    actions.push({
        .kind = HandshakeActionKind::rejected,
        .rejection_reason = rejection_reason,
    });
    return actions;
}

Error HandshakeMachine::set_session_authentication(
    SessionAuthenticationParameters parameters) noexcept
{
    if (!configuration_.require_session_authentication
        || configuration_.role != ConnectionRole::caller
        || (state_ != HandshakeState::awaiting_induction_response
            && state_ != HandshakeState::awaiting_conclusion_response))
        return Error::invalid_state;
    if (state_ == HandshakeState::awaiting_induction_response
            ? !parameters.is_offer()
            : !parameters.is_proof())
        return Error::invalid_key_material;
    configuration_.session_authentication = parameters;
    return Error::none;
}

bool HandshakeMachine::valid_standby_rtt_configuration() const noexcept
{
    if (!configuration_.require_standby_rtt)
        return !valid_standby_rtt_nonce(configuration_.standby_rtt_nonce);
    const auto flags = configuration_.extension_parameters.flags;
    const auto tsbpd = HandshakeExtensionFlag::tsbpd_send
        | HandshakeExtensionFlag::tsbpd_receive;
    return valid_standby_rtt_nonce(configuration_.standby_rtt_nonce)
        && configuration_.congestion_controller == CongestionController::live
        && !buffer_mode(configuration_.extension_parameters)
        && (flags & tsbpd) == tsbpd
        && (configuration_.role == ConnectionRole::listener
                ? configuration_.group_membership_negotiator != nullptr
                : configuration_.has_group_membership
                    && configuration_.group_membership.type
                        == GroupType::backup);
}

bool HandshakeMachine::valid_multicast_source_configuration() const noexcept
{
    if (!configuration_.require_multicast_source)
        return configuration_.multicast_source == IpEndpoint {};
    if (!configuration_.group_membership_policy.admit_multicast_dispatch
        || configuration_.congestion_controller != CongestionController::live
        || buffer_mode(configuration_.extension_parameters)
        || configuration_.packet_filter_configuration.enabled)
        return false;
    if (configuration_.role == ConnectionRole::caller)
        return configuration_.multicast_source == IpEndpoint {}
        && configuration_.has_group_membership
            && configuration_.group_membership.type == GroupType::multicast;
    return configuration_.group_membership_negotiator != nullptr
        && configuration_.multicast_dispatch_provider != nullptr
        && valid_multicast_source({.kind = MulticastSourceKind::announcement,
            .group_id = group_handle_mask | 1U,
            .endpoint = configuration_.multicast_source});
}

bool HandshakeMachine::accepts_multicast_source_offer(
    const HandshakeMessage& message) const noexcept
{
    return message.has_multicast_source
        == configuration_.require_multicast_source
        && (!message.has_multicast_source
            || (valid_multicast_source(message.multicast_source)
                && message.multicast_source.kind == MulticastSourceKind::offer
                && message.has_group_membership
                && message.group_membership.type == GroupType::multicast
                && validate_group_membership(message.group_membership,
                       configuration_.group_membership_policy)
                    == GroupMembershipValidation::compatible
                && (!has_peer_group_membership_
                    || (message.group_membership.group_id
                            == peer_group_membership_.group_id
                        && message.group_membership.flags
                            == peer_group_membership_.flags
                        && message.group_membership.weight
                            == peer_group_membership_.weight))));
}

HandshakeActions HandshakeMachine::start() noexcept
{
    HandshakeActions actions;
    if ((configuration_.require_npd
            && (configuration_.has_group_membership
                || configuration_.congestion_controller
                    != CongestionController::live
                || buffer_mode(configuration_.extension_parameters)))
        || !valid_standby_rtt_configuration()
        || !valid_multicast_source_configuration()
        || state_ != HandshakeState::idle
        || configuration_.role != ConnectionRole::caller
        || (configuration_.require_path_identifier
            && (!configuration_.has_group_membership
                || !configuration_.path_identifier.valid()
                || configuration_.congestion_controller
                    != CongestionController::live))
        || (!configuration_.require_path_identifier
            && configuration_.path_identifier.size != 0U)) {
        actions.push({.kind = HandshakeActionKind::failed});
        state_ = HandshakeState::failed;
        return actions;
    }
    state_ = HandshakeState::awaiting_induction_response;
    actions.push({.kind = HandshakeActionKind::send, .packet = base_packet(HandshakeRequest::induction)});
    actions.push({.kind = HandshakeActionKind::arm_timer,
        .timeout_milliseconds = configuration_.timeout_milliseconds});
    return actions;
}

Error HandshakeMachine::set_key_material_request(
    const KeyMaterialBuffer& request,
    std::uint16_t encryption_field) noexcept
{
    if (configuration_.role != ConnectionRole::caller
        || state_ != HandshakeState::awaiting_induction_response
        || (request.size != 0U
            && key_length_for_encryption_field(
                   encryption_field)
                == 0U)) {
        return Error::invalid_state;
    }
    configuration_.key_material_request = request;
    configuration_.encryption_field = encryption_field;
    return Error::none;
}

HandshakeActions HandshakeMachine::reject(
    int rejection_reason) noexcept
{
    HandshakeActions actions;
    const std::int64_t wire_reason =
        1'000LL + static_cast<std::int64_t>(rejection_reason);
    if (configuration_.role != ConnectionRole::listener
        || state_ != HandshakeState::awaiting_conclusion_response
        || rejection_reason < 0
        || wire_reason
            > std::numeric_limits<std::int32_t>::max()) {
        state_ = HandshakeState::failed;
        actions.push({.kind = HandshakeActionKind::failed});
        return actions;
    }
    auto rejection = base_packet(static_cast<HandshakeRequest>(
        static_cast<std::int32_t>(wire_reason)));
    rejection.version = handshake_version_5;
    rejection.initial_sequence = negotiated_initial_sequence_;
    rejection.syn_cookie = cookie_;
    rejection_reason_ = rejection_reason;
    state_ = HandshakeState::rejected;
    actions.push({
        .kind = HandshakeActionKind::send,
        .packet = rejection,
    });
    actions.push({
        .kind = HandshakeActionKind::rejected,
        .rejection_reason = rejection_reason,
    });
    return actions;
}

HandshakeActions HandshakeMachine::receive(const Handshake& incoming) noexcept
{
    return receive(HandshakeMessage{.packet = incoming});
}

bool HandshakeMachine::is_stale_induction(
    const HandshakeMessage& message) const noexcept
{
    return configuration_.role == ConnectionRole::caller
        && state_ == HandshakeState::awaiting_conclusion_response
        && message.packet.request == HandshakeRequest::induction;
}

bool HandshakeMachine::ignores_setup_message(
    const HandshakeMessage& message) const noexcept
{
    const auto& packet = message.packet;
    const bool rejection = static_cast<std::int32_t>(packet.request) >= 1'000;
    if (configuration_.role != ConnectionRole::caller) {
        // Before the cookie is confirmed the machine is driven only by the
        // listener's own admission path. Afterwards a setup packet needs no
        // more than the caller's address and socket ID to reach this child,
        // so it must not undo what the caller already proved.
        if (state_ == HandshakeState::awaiting_authentication_confirmation) {
            // Every remaining flight belongs to the confirmed caller.
            return packet.socket_id != peer_socket_id_
                || packet.syn_cookie != cookie_
                || (!rejection && packet.request != HandshakeRequest::conclusion
                    && packet.request != HandshakeRequest::agreement);
        }
        if (state_ == HandshakeState::connected) {
            // Only a repeated CONCLUSION is answered. The connection itself
            // ends through the runtime, as with a reference listener.
            return packet.request != HandshakeRequest::conclusion
                || packet.socket_id != peer_socket_id_
                || packet.syn_cookie != cookie_
                || packet.initial_sequence != peer_initial_sequence_;
        }
        return false;
    }
    if (state_ == HandshakeState::awaiting_induction_response) {
        // Compatible early rejections precede learning a cookie. Endpoint
        // filtering remains the available binding in this phase.
        return !rejection
            && (packet.request != HandshakeRequest::induction
                || packet.syn_cookie == 0U);
    }
    if (state_ == HandshakeState::awaiting_conclusion_response) {
        // INDUCTION may echo our ID (reference libsrt) or identify a listener,
        // not the accepted child. Do not pin that ID across CONCLUSION.
        // Deployed listeners answer CONCLUSION with cookie 0 instead of
        // echoing it: gosrt 0.11.0 on the response, zsiec/srtgo 0.4.0 on a
        // rejection. Accept exactly that; any nonzero value must still be the
        // learned cookie. Session authentication is a Robotweax-only
        // profile whose listeners echo the cookie, so there a zero cookie
        // gives an off-path sender no way around the learned one.
        return (!rejection && packet.request != HandshakeRequest::conclusion)
            || !(packet.syn_cookie == cookie_
                || (packet.syn_cookie == 0U
                    && !configuration_.require_session_authentication));
    }
    return true;
}

HandshakeActions HandshakeMachine::receive(const HandshakeMessage& message) noexcept
{
    HandshakeActions actions;
    const auto& incoming = message.packet;
    if (ignores_setup_message(message))
        return actions;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // The legacy state machine cannot authorize peer-authenticated admission.
    // Until the dedicated admission owner is installed, fail closed instead
    // of treating this recognized proof record as optional metadata.
    if (message.has_peer_authentication) {
        state_ = HandshakeState::failed;
        actions.push({.kind = HandshakeActionKind::failed});
        return actions;
    }
#endif
    if (!valid_standby_rtt_configuration()
        || !valid_multicast_source_configuration()) {
        state_ = HandshakeState::failed;
        actions.push({.kind = HandshakeActionKind::failed});
        return actions;
    }
    if (is_stale_induction(message)) {
        return actions;
    }
    const auto request_value = static_cast<std::int32_t>(incoming.request);
    if (request_value >= 1'000) {
        rejection_reason_ = request_value - 1'000;
        state_ = HandshakeState::rejected;
        actions.push({
            .kind = HandshakeActionKind::rejected,
            .rejection_reason = rejection_reason_,
        });
        return actions;
    }

    if (configuration_.role == ConnectionRole::caller
        && state_ == HandshakeState::connected) {
        return actions;
    }

    if (configuration_.role == ConnectionRole::listener) {
        if (state_ == HandshakeState::awaiting_authentication_confirmation) {
            if (incoming.request == HandshakeRequest::conclusion
                    ? !accepts_multicast_source_offer(message)
                    : message.has_multicast_source)
                return actions;
            const StandbyRttIdentity expected =
                incoming.request == HandshakeRequest::conclusion
                ? StandbyRttIdentity {.caller = standby_rtt_identity_.caller}
                : standby_rtt_identity_;
            if (message.has_standby_rtt != configuration_.require_standby_rtt
                || (message.has_standby_rtt && message.standby_rtt != expected))
                return actions;
            if (configuration_.require_npd
                && (!message.has_npd || !message.npd_valid
                    || message.has_group_membership
                    || configuration_.congestion_controller
                        != CongestionController::live
                    || buffer_mode(message.extension_parameters)))
                return actions;
            if (message.has_path_identifier
                    != configuration_.require_path_identifier
                || (message.has_path_identifier
                    && message.path_identifier != peer_path_identifier_))
                return actions;
            if (incoming.request == HandshakeRequest::agreement
                && incoming.version == handshake_version_5
                && incoming.socket_id == peer_socket_id_
                && incoming.syn_cookie == cookie_
                && message.has_session_authentication
                && configuration_.session_authentication_confirmation.is_proof()
                && configuration_.session_authentication_confirmation.matches(
                    message.session_authentication)) {
                state_ = HandshakeState::connected;
                // Retain the server response in the publication result for
                // the normal runtime replay boundary.
                actions.push(session_challenge_);
                actions.push({.kind = HandshakeActionKind::connected});
            } else if (incoming.request == HandshakeRequest::conclusion
                && incoming.socket_id == peer_socket_id_
                && incoming.syn_cookie == cookie_
                && message.has_session_authentication
                && message.session_authentication.is_offer()
                && message.session_authentication.caller_nonce
                    == configuration_.session_authentication.caller_nonce) {
                actions.push(session_challenge_);
            }
            return actions;
        }
        if (state_ == HandshakeState::idle && incoming.request == HandshakeRequest::induction) {
            if (incoming.version != handshake_version_4) {
                state_ = HandshakeState::failed;
                actions.push({.kind = HandshakeActionKind::failed});
                return actions;
            }
            if (configuration_.cookie_generator == nullptr) {
                state_ = HandshakeState::failed;
                actions.push({.kind = HandshakeActionKind::failed});
                return actions;
            }
            peer_socket_id_ = incoming.socket_id;
            retry_count_ = 0;
            negotiated_initial_sequence_ = incoming.initial_sequence;
            peer_initial_sequence_ = incoming.initial_sequence;
            cookie_ = configuration_.cookie_generator(incoming, configuration_.cookie_context);
            if (cookie_ == 0U) {
                state_ = HandshakeState::failed;
                actions.push({.kind = HandshakeActionKind::failed});
                return actions;
            }
            auto response = base_packet(HandshakeRequest::induction);
            response.version = handshake_version_5;
            response.encryption_field =
                configuration_.encryption_field;
            response.extension_field = handshake_srt_magic;
            response.initial_sequence = negotiated_initial_sequence_;
            response.syn_cookie = cookie_;
            response.encryption_field =
                configuration_.encryption_field != 0U
                ? configuration_.encryption_field
                : incoming.encryption_field;
            state_ = HandshakeState::awaiting_conclusion_response;
            actions.push({.kind = HandshakeActionKind::send, .packet = response});
            actions.push({.kind = HandshakeActionKind::arm_timer,
                .timeout_milliseconds = configuration_.timeout_milliseconds});
            return actions;
        }
        if (state_ == HandshakeState::awaiting_conclusion_response
            && incoming.request == HandshakeRequest::conclusion
            && cookie_ != 0U
            && incoming.syn_cookie == cookie_) {
            if (incoming.version != handshake_version_5) {
                return reject(version_rejection_reason);
            }
            if (incoming.socket_id == 0U
                || incoming.socket_id == configuration_.local_socket_id) {
                return reject(rogue_rejection_reason);
            }
            if (!accepts_multicast_source_offer(message))
                return reject(group_rejection_reason);
            // An HSv5 CONCLUSION must carry HSREQ: without it there is no
            // peer version, no latency and no flags to negotiate from, and
            // libsrt rejects the caller as rogue rather than assume defaults.
            if (!message.has_handshake_extension
                || message.extension_type
                    != HandshakeExtensionType::handshake_request) {
                return reject(rogue_rejection_reason);
            }
            if (message.has_session_authentication
                    != configuration_.require_session_authentication
                || (configuration_.require_session_authentication
                    && (message.session_authentication.version
                            != configuration_.session_authentication.version
                        || !message.session_authentication.is_offer()
                        || message.session_authentication.caller_nonce
                            != configuration_.session_authentication
                                .caller_nonce)))
                return reject(rogue_rejection_reason);
            if (configuration_.require_npd
                && (!message.has_npd || !message.npd_valid
                    || message.has_group_membership
                    || configuration_.congestion_controller
                        != CongestionController::live
                    || buffer_mode(message.extension_parameters)))
                return reject(rogue_rejection_reason);
            if (message.has_path_identifier
                    != configuration_.require_path_identifier
                || (message.has_path_identifier
                    && (!message.path_identifier.valid()
                        || !message.has_group_membership
                        || configuration_.congestion_controller
                            != CongestionController::live)))
                return reject(group_rejection_reason);
            const auto tsbpd = HandshakeExtensionFlag::tsbpd_send
                | HandshakeExtensionFlag::tsbpd_receive;
            if (message.has_standby_rtt != configuration_.require_standby_rtt
                || (message.has_standby_rtt
                    && (!message.standby_rtt.is_offer()
                        || !message.has_group_membership
                        || message.group_membership.type != GroupType::backup
                        || buffer_mode(message.extension_parameters)
                        || (message.extension_parameters.flags & tsbpd) != tsbpd
                        || message.standby_rtt.caller
                            == configuration_.standby_rtt_nonce)))
                return reject(group_rejection_reason);
            const HandshakeExtensionParameters peer_parameters =
                message.extension_parameters;
            {
                const auto version_status = detail::classify_hsv5_peer_version(
                    peer_parameters.srt_version,
                    configuration_.minimum_peer_srt_version);
                if (version_status == detail::Hsv5PeerVersionStatus::pre_hsv5) {
                    return reject(rogue_rejection_reason);
                }
                if (version_status
                    == detail::Hsv5PeerVersionStatus::
                        below_configured_minimum) {
                    return reject(version_rejection_reason);
                }
            }
            if (!compatible_transmission_mode(
                    configuration_.extension_parameters,
                    peer_parameters)) {
                return reject(
                    message_api_rejection_reason);
            }
            const CongestionController peer_controller =
                message.has_congestion_extension
                ? message.congestion_controller
                : CongestionController::live;
            if (peer_controller
                != configuration_.congestion_controller) {
                return reject(
                    congestion_rejection_reason);
            }
            const bool negotiate_filter =
                message.has_packet_filter_extension;
            if (negotiate_filter
                && (configuration_.packet_filter_configuration.experimental()
                    || message.packet_filter_configuration.experimental())
                && !message.has_handshake_extension)
                return reject(packet_filter_rejection_reason);
            if ((configuration_.congestion_controller
                        == CongestionController::control
                    || is_experimental_congestion_controller(
                        configuration_.congestion_controller))
                && negotiate_filter) {
                return reject(packet_filter_rejection_reason);
            }
            if (negotiate_filter) {
                const auto filter =
                    negotiate_packet_filter_configuration(
                        configuration_
                            .packet_filter_configuration,
                        message
                            .packet_filter_configuration);
                if (!filter
                    || (configuration_.receive_capacity_packets != 0U
                        && !fec_geometry_fits_receive_capacity(
                            filter.configuration,
                            configuration_.receive_capacity_packets))) {
                    return reject(
                        packet_filter_rejection_reason);
                }
                negotiated_packet_filter_ =
                    filter.configuration;
            } else if (configuration_.packet_filter_configuration
                           .sensor_profile()
                || configuration_.packet_filter_configuration.experimental()) {
                // Sensor delivery and compiled filter framing are bilateral
                // contracts; the listener requires an explicit exact offer.
                return reject(packet_filter_rejection_reason);
            }
            if (message.has_stream_id_extension
                && message.has_handshake_extension
                && message.extension_type
                    == HandshakeExtensionType::handshake_request) {
                peer_stream_id_ = message.stream_id;
                has_peer_stream_id_ = true;
            } else {
                peer_stream_id_ = {};
                has_peer_stream_id_ = false;
            }
            peer_path_identifier_ = message.path_identifier;
            if (message.has_group_membership) {
                const auto policy = configuration_.group_membership_policy;
                if (validate_group_membership(message.group_membership, policy)
                        != GroupMembershipValidation::compatible
                    || configuration_.group_membership_negotiator == nullptr) {
                    return reject(group_rejection_reason);
                }
                GroupMembership local{};
                if (!configuration_.group_membership_negotiator(
                        message.group_membership, local,
                        configuration_.group_membership_context)
                    || validate_group_membership(local, policy)
                        != GroupMembershipValidation::compatible
                    || local.type != message.group_membership.type) {
                    return reject(group_rejection_reason);
                }
                // A dispatch admission must announce the multicast group;
                // the announcement's ID is the mirror group this Listener
                // answers with, so receivers filter on the same value.
                MulticastDispatch dispatch {};
                bool has_dispatch = false;
                if (local.type == GroupType::multicast) {
                    if (configuration_.multicast_dispatch_provider == nullptr
                        || !configuration_.multicast_dispatch_provider(
                            dispatch, configuration_.multicast_dispatch_context)
                        || dispatch.group_id != local.group_id
                        || !valid_multicast_dispatch(dispatch)) {
                        return reject(group_rejection_reason);
                    }
                    has_dispatch = true;
                    if (configuration_.require_multicast_source) {
                        local_multicast_source_ = {
                            .kind = MulticastSourceKind::announcement,
                            .group_id = dispatch.group_id,
                            .endpoint = configuration_.multicast_source};
                        if (configuration_.multicast_source.family
                            != dispatch.multicast_group.family)
                            return reject(group_rejection_reason);
                    }
                }
                peer_group_membership_ =
                    message.group_membership;
                has_peer_group_membership_ = true;
                local_group_response_ = local;
                has_local_group_response_ = true;
                local_multicast_dispatch_ = dispatch;
                has_local_multicast_dispatch_ = has_dispatch;
            } else {
                peer_group_membership_ = {};
                has_peer_group_membership_ = false;
                local_group_response_ = {};
                has_local_group_response_ = false;
                local_multicast_dispatch_ = {};
                has_local_multicast_dispatch_ = false;
            }
            if (message.has_handshake_extension) {
                peer_extension_parameters_ =
                    message.extension_parameters;
                has_peer_extension_parameters_ = true;
                peer_identity_ = message.implementation_identity;
            }
            listener_conclusion_mss_ =
                std::min(configuration_.maximum_transmission_unit,
                    incoming.maximum_transmission_unit);
            peer_socket_id_ = incoming.socket_id;
            peer_flow_window_ = incoming.flow_window;
            retry_count_ = 0;
            auto response = base_packet(HandshakeRequest::conclusion);
            response.maximum_transmission_unit = listener_conclusion_mss_;
            response.initial_sequence = negotiated_initial_sequence_;
            response.syn_cookie = cookie_;
            response.encryption_field =
                configuration_.encryption_field != 0U
                ? configuration_.encryption_field
                : incoming.encryption_field;
            if (message.has_handshake_extension
                && message.extension_type == HandshakeExtensionType::handshake_request) {
                response.extension_field |= 1U;
            }
            if (message.has_key_material_extension
                && message.key_material_extension_type
                    == HandshakeExtensionType::key_material_request) {
                response.extension_field |= 2U;
            }
            if (configuration_.require_standby_rtt)
                standby_rtt_identity_ = {.caller = message.standby_rtt.caller,
                    .listener = configuration_.standby_rtt_nonce};
            const bool has_congestion_extension =
                configuration_.congestion_controller
                    != CongestionController::live;
            if (has_congestion_extension || negotiated_packet_filter_.enabled
                || has_local_group_response_
                || configuration_.require_standby_rtt
                || configuration_.require_npd) {
                response.extension_field |= 4U;
            }
            state_ = configuration_.require_session_authentication
                ? HandshakeState::awaiting_authentication_confirmation
                : HandshakeState::connected;
            actions.push({
                .kind = HandshakeActionKind::send,
                .packet = response,
                .has_handshake_extension = message.has_handshake_extension,
                .extension_type = HandshakeExtensionType::handshake_response,
                .extension_parameters = response_extension_parameters(),
                .has_key_material_extension =
                    message.has_key_material_extension,
                .key_material_extension_type =
                    HandshakeExtensionType::key_material_response,
                .key_material = message.key_material,
                .has_congestion_extension = has_congestion_extension,
                .congestion_controller = configuration_.congestion_controller,
                .has_packet_filter_extension =
                    negotiated_packet_filter_.enabled,
                .packet_filter_configuration = negotiated_packet_filter_,
                .has_group_membership = has_local_group_response_,
                .group_membership = local_group_response_,
                .has_path_identifier = configuration_.require_path_identifier,
                .path_identifier = peer_path_identifier_,
                .has_multicast_dispatch = has_local_multicast_dispatch_,
                .multicast_dispatch = local_multicast_dispatch_,
                .has_multicast_source = configuration_.require_multicast_source,
                .multicast_source = local_multicast_source_,
                .has_standby_rtt = configuration_.require_standby_rtt,
                .standby_rtt = standby_rtt_identity_,
                .implementation_identity =
                    configuration_.implementation_identity,
                .has_npd = configuration_.require_npd,
            });
            if (configuration_.require_session_authentication) {
                auto& response_action = actions.values[0];
                response_action.packet.extension_field |=
                    handshake_extension_flag_config;
                response_action.has_session_authentication = true;
                response_action.session_authentication =
                    configuration_.session_authentication;
                session_challenge_ = response_action;
                retry_count_ = 0;
                actions.push({.kind = HandshakeActionKind::arm_timer,
                    .timeout_milliseconds =
                        configuration_.timeout_milliseconds});
            } else {
                actions.push({.kind = HandshakeActionKind::connected});
            }
            return actions;
        }
        if (state_ == HandshakeState::connected
            && incoming.request == HandshakeRequest::conclusion
            && incoming.syn_cookie == cookie_) {
            if (!accepts_multicast_source_offer(message))
                return actions;
            if (incoming.version != handshake_version_5
                || incoming.socket_id != peer_socket_id_
                || incoming.initial_sequence != peer_initial_sequence_
                || (configuration_.require_npd
                    && (!message.has_npd || !message.npd_valid))
                || message.has_path_identifier
                    != configuration_.require_path_identifier
                || (message.has_path_identifier
                    && message.path_identifier != peer_path_identifier_)) {
                return actions;
            }
            if (message.has_standby_rtt != configuration_.require_standby_rtt
                || (message.has_standby_rtt
                    && message.standby_rtt
                        != StandbyRttIdentity {
                            .caller = standby_rtt_identity_.caller}))
                return actions;
            auto response = base_packet(HandshakeRequest::conclusion);
            response.maximum_transmission_unit = listener_conclusion_mss_;
            response.initial_sequence = negotiated_initial_sequence_;
            response.syn_cookie = cookie_;
            response.extension_field =
                (message.has_handshake_extension ? 1U : 0U)
                | (message.has_key_material_extension ? 2U : 0U)
                | ((configuration_.congestion_controller
                           != CongestionController::live
                       || negotiated_packet_filter_.enabled
                       || has_local_group_response_
                       || configuration_.require_standby_rtt
                       || configuration_.require_npd)
                        ? 4U
                        : 0U);
            actions.push({
                .kind = HandshakeActionKind::send,
                .packet = response,
                .has_handshake_extension = message.has_handshake_extension,
                .extension_type = HandshakeExtensionType::handshake_response,
                .extension_parameters = response_extension_parameters(),
                .has_key_material_extension =
                    message.has_key_material_extension,
                .key_material_extension_type =
                    HandshakeExtensionType::key_material_response,
                .key_material = message.key_material,
                .has_congestion_extension = configuration_.congestion_controller
                    != CongestionController::live,
                .congestion_controller = configuration_.congestion_controller,
                .has_packet_filter_extension =
                    negotiated_packet_filter_.enabled,
                .packet_filter_configuration = negotiated_packet_filter_,
                .has_group_membership = has_local_group_response_,
                .group_membership = local_group_response_,
                .has_path_identifier = configuration_.require_path_identifier,
                .path_identifier = peer_path_identifier_,
                .has_multicast_dispatch = has_local_multicast_dispatch_,
                .multicast_dispatch = local_multicast_dispatch_,
                .has_multicast_source = configuration_.require_multicast_source,
                .multicast_source = local_multicast_source_,
                .has_standby_rtt = configuration_.require_standby_rtt,
                .standby_rtt = standby_rtt_identity_,
                .implementation_identity =
                    configuration_.implementation_identity,
                .has_npd = configuration_.require_npd,
            });
            return actions;
        }
    } else {
        if (state_ == HandshakeState::awaiting_induction_response
            && incoming.request == HandshakeRequest::induction
            && incoming.syn_cookie != 0U) {
            if (incoming.version != handshake_version_5) {
                return reject_locally(version_rejection_reason);
            }
            if (incoming.extension_field != handshake_srt_magic) {
                return reject_locally(rogue_rejection_reason);
            }
            peer_socket_id_ = incoming.socket_id;
            cookie_ = incoming.syn_cookie;
            retry_count_ = 0;
            auto conclusion = base_packet(HandshakeRequest::conclusion);
            conclusion.syn_cookie = cookie_;
            conclusion.extension_field = 1U
                | (configuration_.key_material_request.size != 0U ? 2U : 0U)
                | ((configuration_.congestion_controller
                           != CongestionController::live
                       || !configuration_.stream_id.empty()
                       || configuration_.packet_filter_configuration.enabled
                       || configuration_.has_group_membership
                       || configuration_.require_npd)
                        ? 4U
                        : 0U);
            state_ = HandshakeState::awaiting_conclusion_response;
            actions.push({
                .kind = HandshakeActionKind::send,
                .packet = conclusion,
                .has_handshake_extension = true,
                .extension_type = HandshakeExtensionType::handshake_request,
                .extension_parameters = configuration_.extension_parameters,
                .has_key_material_extension =
                    configuration_.key_material_request.size != 0U,
                .key_material_extension_type =
                    HandshakeExtensionType::key_material_request,
                .key_material = configuration_.key_material_request,
                .has_stream_id_extension = !configuration_.stream_id.empty(),
                .stream_id = configuration_.stream_id,
                .has_congestion_extension = configuration_.congestion_controller
                    != CongestionController::live,
                .congestion_controller = configuration_.congestion_controller,
                .has_packet_filter_extension =
                    configuration_.packet_filter_configuration.enabled,
                .packet_filter_configuration =
                    configuration_.packet_filter_configuration,
                .has_group_membership = configuration_.has_group_membership,
                .group_membership = configuration_.group_membership,
                .has_path_identifier = configuration_.require_path_identifier,
                .path_identifier = configuration_.path_identifier,
                .has_multicast_source = configuration_.require_multicast_source,
                .multicast_source = {},
                .has_standby_rtt = configuration_.require_standby_rtt,
                .standby_rtt = {.caller = configuration_.standby_rtt_nonce},
                .implementation_identity =
                    configuration_.implementation_identity,
                .has_npd = configuration_.require_npd,
            });
            if (configuration_.require_session_authentication) {
                actions.values[0].packet.extension_field |=
                    handshake_extension_flag_config;
                actions.values[0].has_session_authentication = true;
                actions.values[0].session_authentication =
                    configuration_.session_authentication;
            }
            actions.push({.kind = HandshakeActionKind::arm_timer,
                .timeout_milliseconds = configuration_.timeout_milliseconds});
            return actions;
        }
        if (state_ == HandshakeState::awaiting_conclusion_response
            && incoming.request == HandshakeRequest::conclusion
            && (incoming.syn_cookie == cookie_
                || (!configuration_.require_session_authentication
                    && incoming.syn_cookie == 0U))) {
            if (incoming.version != handshake_version_5) {
                return reject_locally(version_rejection_reason);
            }
            if (message.has_handshake_extension
                && message.extension_type
                    != HandshakeExtensionType::handshake_response) {
                return actions;
            }
            // The listener's CONCLUSION must answer with HSRSP; libsrt treats
            // an HSv5 conclusion without it as rogue.
            if (!message.has_handshake_extension) {
                return reject_locally(rogue_rejection_reason);
            }
            // A CONCLUSION response carrying zero or the caller's own socket ID
            // cannot address an accepted peer socket (such as a closed-listener
            // replay echoing the caller's request). Reject it instead of
            // installing a broken peer route.
            if (incoming.socket_id == 0U
                || incoming.socket_id == configuration_.local_socket_id) {
                return reject_locally(rogue_rejection_reason);
            }
            {
                const auto version_status = detail::classify_hsv5_peer_version(
                    message.extension_parameters.srt_version,
                    configuration_.minimum_peer_srt_version);
                if (version_status == detail::Hsv5PeerVersionStatus::pre_hsv5) {
                    return reject_locally(rogue_rejection_reason);
                }
                if (version_status
                    == detail::Hsv5PeerVersionStatus::
                        below_configured_minimum) {
                    return reject_locally(version_rejection_reason);
                }
            }
            // The listener validates the caller's transmission mode and
            // returns rejection reason 12 if it cannot accept it. A
            // successful CONCLUSION is authoritative; HSRSP reports the
            // responder's parameters and is not a second negotiation round.
            // CONFIG extensions are proposals validated by the responder.
            // A successful CONCLUSION need not echo the accepted controller.
            // If it does include one, it must still match the proposal.
            // control-v1 is a versioned delivery contract, so unlike FileCC
            // its response must explicitly confirm the profile identity.
            if ((configuration_.congestion_controller
                        == CongestionController::control
                    || is_experimental_congestion_controller(
                        configuration_.congestion_controller))
                && (!message.has_congestion_extension
                    || !message.has_handshake_extension)) {
                return reject_locally(congestion_rejection_reason);
            }
            if (message.has_congestion_extension
                && message.congestion_controller
                    != configuration_.congestion_controller) {
                rejection_reason_ =
                    congestion_rejection_reason;
                state_ = HandshakeState::rejected;
                actions.push({
                    .kind =
                        HandshakeActionKind::rejected,
                    .rejection_reason =
                        congestion_rejection_reason,
                });
                return actions;
            }
            if ((configuration_.congestion_controller
                        == CongestionController::control
                    || is_experimental_congestion_controller(
                        configuration_.congestion_controller))
                && message.has_packet_filter_extension) {
                return reject_locally(packet_filter_rejection_reason);
            }
            if (configuration_.packet_filter_configuration.experimental()
                && !message.has_handshake_extension)
                return reject_locally(packet_filter_rejection_reason);
            if (message.has_packet_filter_extension) {
                const auto filter =
                    apply_packet_filter_response(
                        configuration_
                            .packet_filter_configuration,
                        message
                            .packet_filter_configuration);
                if (!filter
                    || (configuration_.receive_capacity_packets != 0U
                        && !fec_geometry_fits_receive_capacity(
                            filter.configuration,
                            configuration_.receive_capacity_packets))) {
                    rejection_reason_ =
                        packet_filter_rejection_reason;
                    state_ = HandshakeState::rejected;
                    actions.push({
                        .kind =
                            HandshakeActionKind::rejected,
                        .rejection_reason =
                            packet_filter_rejection_reason,
                    });
                    return actions;
                }
                negotiated_packet_filter_ =
                    filter.configuration;
            } else if (configuration_
                    .packet_filter_configuration.enabled) {
                rejection_reason_ =
                    packet_filter_rejection_reason;
                state_ = HandshakeState::rejected;
                actions.push({
                    .kind =
                        HandshakeActionKind::rejected,
                    .rejection_reason =
                        packet_filter_rejection_reason,
                });
                return actions;
            }
            if (configuration_.require_npd
                && (!message.has_npd || !message.npd_valid
                    || message.has_group_membership
                    || configuration_.congestion_controller
                        != CongestionController::live
                    || buffer_mode(message.extension_parameters))) {
                // This CONCLUSION answered the caller's cookie, so the
                // listener has admitted a connection the caller now abandons.
                admitted_peer_after_npd_rejection_ = incoming.socket_id;
                return reject_locally(rogue_rejection_reason);
            }
            if (message.has_path_identifier
                    != configuration_.require_path_identifier
                || (message.has_path_identifier
                    && message.path_identifier
                        != configuration_.path_identifier))
                return reject_locally(group_rejection_reason);
            const auto tsbpd = HandshakeExtensionFlag::tsbpd_send
                | HandshakeExtensionFlag::tsbpd_receive;
            if (message.has_standby_rtt != configuration_.require_standby_rtt
                || (message.has_standby_rtt
                    && (!message.standby_rtt.is_pair()
                        || message.standby_rtt.caller
                            != configuration_.standby_rtt_nonce
                        || !message.has_handshake_extension
                        || (message.extension_parameters.flags & tsbpd)
                            != tsbpd)))
                return reject_locally(group_rejection_reason);
            if (message.has_multicast_source
                    != configuration_.require_multicast_source
                || (message.has_multicast_source
                    && (!valid_multicast_source(message.multicast_source)
                        || message.multicast_source.kind
                            != MulticastSourceKind::announcement
                        || !message.has_multicast_dispatch
                        || !valid_multicast_dispatch(message.multicast_dispatch)
                        || message.multicast_source.group_id
                            != message.multicast_dispatch.group_id
                        || message.multicast_source.endpoint.family
                            != message.multicast_dispatch.multicast_group
                                .family)))
                return reject_locally(group_rejection_reason);
            if (configuration_.has_group_membership) {
                const bool dispatch_expected =
                    configuration_.group_membership.type
                    == GroupType::multicast;
                if (!message.has_group_membership
                    || validate_group_membership(message.group_membership,
                           configuration_.group_membership_policy)
                        != GroupMembershipValidation::compatible
                    || message.group_membership.type
                        != configuration_.group_membership.type
                    || message.group_membership.flags
                        != configuration_.group_membership.flags
                    // A dispatch receiver needs the announcement and it
                    // must name the group the Listener answered with; a
                    // bonding peer must not send one.
                    || message.has_multicast_dispatch != dispatch_expected
                    || (dispatch_expected
                        && message.multicast_dispatch.group_id
                            != message.group_membership.group_id)) {
                    rejection_reason_ = group_rejection_reason;
                    state_ = HandshakeState::rejected;
                    actions.push({
                        .kind = HandshakeActionKind::rejected,
                        .rejection_reason = group_rejection_reason,
                    });
                    return actions;
                }
                peer_group_membership_ =
                    message.group_membership;
                has_peer_group_membership_ = true;
                peer_multicast_dispatch_ = message.multicast_dispatch;
                has_peer_multicast_dispatch_ = message.has_multicast_dispatch;
            } else if (message.has_group_membership
                || message.has_multicast_dispatch) {
                rejection_reason_ = group_rejection_reason;
                state_ = HandshakeState::rejected;
                actions.push({
                    .kind = HandshakeActionKind::rejected,
                    .rejection_reason = group_rejection_reason,
                });
                return actions;
            }
            if (message.has_handshake_extension) {
                peer_extension_parameters_ =
                    message.extension_parameters;
                has_peer_extension_parameters_ = true;
                peer_identity_ = message.implementation_identity;
            }
            peer_socket_id_ = incoming.socket_id;
            peer_flow_window_ = incoming.flow_window;
            peer_initial_sequence_ = incoming.initial_sequence;
            retry_count_ = 0;
            if (message.has_session_authentication
                != configuration_.require_session_authentication)
                return reject_locally(rogue_rejection_reason);
            if (configuration_.require_standby_rtt)
                standby_rtt_identity_ = message.standby_rtt;
            if (configuration_.require_session_authentication) {
                if (!configuration_.session_authentication.is_proof())
                    return reject_locally(rogue_rejection_reason);
                session_confirmation_ = {.kind = HandshakeActionKind::send,
                    .packet = base_packet(HandshakeRequest::agreement)};
                session_confirmation_.packet.syn_cookie = cookie_;
                session_confirmation_.packet.extension_field =
                    handshake_extension_flag_config;
                session_confirmation_.has_npd = configuration_.require_npd;
                session_confirmation_.has_session_authentication = true;
                session_confirmation_.session_authentication =
                    configuration_.session_authentication;
                session_confirmation_.has_path_identifier =
                    configuration_.require_path_identifier;
                session_confirmation_.path_identifier =
                    configuration_.path_identifier;
                session_confirmation_.has_standby_rtt =
                    configuration_.require_standby_rtt;
                session_confirmation_.standby_rtt = standby_rtt_identity_;
                actions.push(session_confirmation_);
            }
            peer_multicast_source_ = message.multicast_source;
            has_peer_multicast_source_ = message.has_multicast_source;
            state_ = HandshakeState::connected;
            actions.push({.kind = HandshakeActionKind::connected});
            return actions;
        }
    }

    actions.push({.kind = HandshakeActionKind::failed});
    state_ = HandshakeState::failed;
    return actions;
}

HandshakeActions HandshakeMachine::timeout() noexcept
{
    HandshakeActions actions;
    if (state_ == HandshakeState::connected || state_ == HandshakeState::rejected) {
        return actions;
    }
    if (retry_count_ >= configuration_.maximum_retries) {
        state_ = HandshakeState::failed;
        actions.push({.kind = HandshakeActionKind::failed});
        return actions;
    }
    ++retry_count_;

    if (configuration_.role == ConnectionRole::caller
        && state_ == HandshakeState::awaiting_induction_response) {
        actions.push({
            .kind = HandshakeActionKind::send,
            .packet = base_packet(HandshakeRequest::induction),
        });
    } else if (configuration_.role == ConnectionRole::caller
        && state_ == HandshakeState::awaiting_conclusion_response) {
        auto conclusion = base_packet(HandshakeRequest::conclusion);
        conclusion.syn_cookie = cookie_;
        conclusion.extension_field = 1U
            | (configuration_.key_material_request.size != 0U ? 2U : 0U)
            | ((configuration_.congestion_controller
                       != CongestionController::live
                   || !configuration_.stream_id.empty()
                   || configuration_.packet_filter_configuration.enabled
                   || configuration_.has_group_membership
                   || configuration_.require_npd)
                    ? 4U
                    : 0U);
        actions.push({
            .kind = HandshakeActionKind::send,
            .packet = conclusion,
            .has_handshake_extension = true,
            .extension_type = HandshakeExtensionType::handshake_request,
            .extension_parameters = configuration_.extension_parameters,
            .has_key_material_extension =
                configuration_.key_material_request.size != 0U,
            .key_material_extension_type =
                HandshakeExtensionType::key_material_request,
            .key_material = configuration_.key_material_request,
            .has_stream_id_extension = !configuration_.stream_id.empty(),
            .stream_id = configuration_.stream_id,
            .has_congestion_extension = configuration_.congestion_controller
                != CongestionController::live,
            .congestion_controller = configuration_.congestion_controller,
            .has_packet_filter_extension =
                configuration_.packet_filter_configuration.enabled,
            .packet_filter_configuration =
                configuration_.packet_filter_configuration,
            .has_group_membership = configuration_.has_group_membership,
            .group_membership = configuration_.group_membership,
            .has_path_identifier = configuration_.require_path_identifier,
            .path_identifier = configuration_.path_identifier,
            .has_multicast_source = configuration_.require_multicast_source,
            .multicast_source = {},
            .has_standby_rtt = configuration_.require_standby_rtt,
            .standby_rtt = {.caller = configuration_.standby_rtt_nonce},
            .implementation_identity = configuration_.implementation_identity,
            .has_npd = configuration_.require_npd,
        });
    } else if (configuration_.role == ConnectionRole::listener
        && state_ == HandshakeState::awaiting_authentication_confirmation) {
        actions.push(session_challenge_);
    } else if (configuration_.role == ConnectionRole::listener
        && state_ == HandshakeState::awaiting_conclusion_response) {
        auto induction = base_packet(HandshakeRequest::induction);
        induction.version = handshake_version_5;
        induction.encryption_field =
            configuration_.encryption_field;
        induction.extension_field = handshake_srt_magic;
        induction.initial_sequence = negotiated_initial_sequence_;
        induction.syn_cookie = cookie_;
        actions.push({.kind = HandshakeActionKind::send, .packet = induction});
    } else {
        state_ = HandshakeState::failed;
        actions.push({.kind = HandshakeActionKind::failed});
        return actions;
    }
    if (configuration_.role == ConnectionRole::caller
        && configuration_.require_session_authentication
        && state_ == HandshakeState::awaiting_conclusion_response
        && actions.size != 0U) {
        actions.values[0].packet.extension_field |=
            handshake_extension_flag_config;
        actions.values[0].has_session_authentication = true;
        actions.values[0].session_authentication =
            configuration_.session_authentication;
    }
    actions.push({
        .kind = HandshakeActionKind::arm_timer,
        .timeout_milliseconds = configuration_.timeout_milliseconds,
    });
    return actions;
}

} // namespace robotweax::srt
