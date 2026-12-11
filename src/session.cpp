#include "robotweax/srt/session.hpp"
#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/crypto.hpp"
#include "null_packet_deletion.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
#include "compiled_congestion.hpp"
#include <new>
#endif

#include "sender_drop_trace.hpp"

#include "robotweax/srt/codec.hpp"

#include <algorithm>
#include <limits>

#if defined(_MSC_VER)
#define ROBOTWEAX_SRT_NOINLINE __declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
#define ROBOTWEAX_SRT_NOINLINE __attribute__((noinline))
#else
#define ROBOTWEAX_SRT_NOINLINE
#endif

namespace robotweax::srt {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
void extensions::SessionControllerDeleter::operator()(
    ControllerInstance* instance) const noexcept
{
    delete instance;
}

Error ReliabilitySession::configure_experimental_controller(
    CongestionController controller, std::uint64_t maximum_rate,
    std::uint32_t maximum_window, std::uint64_t now) noexcept
{
    const auto* descriptor = extensions::compiled_controller(controller);
    return descriptor == nullptr
        ? Error::unsupported
        : configure_experimental_controller(
              *descriptor, maximum_rate, maximum_window, now);
}

Error ReliabilitySession::configure_experimental_controller(
    const extensions::ControllerDescriptor& descriptor,
    std::uint64_t maximum_rate, std::uint32_t maximum_window,
    std::uint64_t now) noexcept
{
    if (reliability_mode_ != ReliabilityMode::live || experimental_controller_
        || packet_filter_policy_.enabled())
        return Error::invalid_state;
    decltype(experimental_controller_) selected {
        new (std::nothrow) extensions::ControllerInstance};
    if (!selected)
        return Error::io_error;
    const auto initialized =
        selected->start(descriptor, {maximum_rate, maximum_window});
    if (initialized != Error::none)
        return initialized;
    const auto initial = selected->dispatch({.now_microseconds = now});
    if (initial.error != Error::none)
        return initial.error;
    experimental_rate_ = initial.decision.rate_bytes_per_second;
    experimental_window_ = initial.decision.window_packets;
    experimental_window_ceiling_ = maximum_window;
    experimental_controller_ = std::move(selected);
    live_rate_controller_.reset();
    return Error::none;
}

Error ReliabilitySession::experimental_feedback(
    extensions::ControllerEventKind kind, std::uint64_t now,
    std::uint64_t acknowledged_bytes, std::uint32_t lost_packets) noexcept
{
    if (!experimental_controller_)
        return Error::none;
    if (experimental_error_ != Error::none)
        return experimental_error_;
    const auto result = experimental_controller_->dispatch({.kind = kind,
        .now_microseconds = now,
        .acknowledged_bytes = acknowledged_bytes,
        .lost_packets = lost_packets,
        .round_trip_time_microseconds = rtt_.smoothed_microseconds()});
    experimental_error_ = result.error;
    if (result.error == Error::none) {
        experimental_rate_ = result.decision.rate_bytes_per_second;
        experimental_window_ = result.decision.window_packets;
    }
    return experimental_error_;
}

Error ReliabilitySession::poll_experimental_controller(
    std::uint64_t now) noexcept
{
    return experimental_feedback(extensions::ControllerEventKind::tick, now);
}
#endif
namespace {

constexpr std::uint64_t sensor_retirement_repeat_interval_microseconds =
    10'000U;
constexpr std::uint64_t sensor_repair_deadline_microseconds = 20'000U;
constexpr auto maximum_peer_drop_distance =
    static_cast<std::int32_t>(SequenceNumber::half_range / 2U);

[[nodiscard]] constexpr bool is_newer_peer_ack_number(std::uint32_t candidate,
    std::uint32_t previous, bool peer_uses_32bit_ack_numbers) noexcept
{
    if (peer_uses_32bit_ack_numbers || candidate >= 0x8000'0000U) {
        return candidate != previous
            && static_cast<std::int32_t>(candidate - previous) > 0;
    }
    constexpr std::uint32_t mask_31 = 0x7fff'ffffU;
    const std::uint32_t delta = (candidate - previous) & mask_31;
    return delta != 0U && delta < 0x4000'0000U;
}
struct NakRangeSlices {
    Error error = Error::none;
    std::optional<SequenceRange> stale;
    std::optional<SequenceRange> current;

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

[[nodiscard]] NakRangeSlices split_nak_range(
    const SendBuffer& send_buffer, SequenceRange range) noexcept
{
    if (range.last.distance_from(range.first) < 0) {
        return {
            .error = Error::invalid_control_payload,
            .stale = std::nullopt,
            .current = std::nullopt,
        };
    }

    const SequenceNumber first = send_buffer.first_sequence();
    const std::int32_t first_offset = range.first.distance_from(first);
    const std::int32_t last_offset = range.last.distance_from(first);
    const std::size_t span = send_buffer.sequence_span();

    if (first_offset >= 0) {
        if (last_offset < first_offset
            || static_cast<std::size_t>(last_offset) >= span) {
            return {
                .error = Error::invalid_control_payload,
                .stale = std::nullopt,
                .current = std::nullopt,
            };
        }
        return {
            .error = Error::none,
            .stale = std::nullopt,
            .current = range,
        };
    }
    if (last_offset < 0) {
        return {
            .error = Error::none,
            .stale = range,
            .current = std::nullopt,
        };
    }
    if (static_cast<std::size_t>(last_offset) >= span) {
        return {
            .error = Error::invalid_control_payload,
            .stale = std::nullopt,
            .current = std::nullopt,
        };
    }
    return {
        .error = Error::none,
        .stale =
            SequenceRange {
                .first = range.first,
                .last = first.advanced(SequenceNumber::mask),
            },
        .current =
            SequenceRange {
                .first = first,
                .last = range.last,
            },
    };
}

} // namespace

ReliabilitySession::ReliabilitySession(Configuration configuration)
    : send_buffer_(configuration.local_initial_sequence,
          configuration.send_capacity_packets,
          configuration.maximum_payload_size)
    , initial_send_sequence_(configuration.local_initial_sequence)
    , peer_acknowledged_sequence_(configuration.local_initial_sequence)
    , receive_buffer_(configuration.peer_initial_sequence,
          configuration.receive_capacity_packets)
    , pending_peer_drops_(configuration.receive_capacity_packets)
    , receive_loss_list_(configuration.receive_capacity_packets)
    , filter_loss_list_(configuration.receive_capacity_packets)
    , filter_loss_bitmap_(configuration.receive_capacity_packets)
    , timer_scheduler_(configuration.start_microseconds)
    , sender_retransmission_timer_(configuration.start_microseconds)
    , highest_received_sequence_(
          configuration.peer_initial_sequence.advanced(SequenceNumber::mask))
    , peer_send_horizon_(
          configuration.peer_initial_sequence.advanced(SequenceNumber::mask))
    , npd_enabled_(configuration.npd_enabled)
    , peer_socket_id_(configuration.peer_socket_id)
{
    filter_loss_ranges_.reserve(configuration.receive_capacity_packets);
    if (configuration.member_receive_initial_sequence.has_value()) {
        member_receive_horizon_ =
            configuration.member_receive_initial_sequence->advanced(
                SequenceNumber::mask);
    }
}

Error ReliabilitySession::queue_message(std::span<const std::byte> message,
    PacketTimestamp timestamp, bool in_order,
    std::uint64_t enqueue_microseconds, std::uint64_t expiration_microseconds,
    std::size_t input_framing_per_packet) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_error_ != Error::none)
        return experimental_error_;
#endif
    if (message.empty())
        return Error::invalid_state;
    if (is_sensor_profile_
        && message.size() > send_buffer_.maximum_payload_size()) {
        return Error::invalid_payload_size;
    }
    // The codec writes every returned byte; keep OFF free of buffer clearing.
    std::array<std::byte, maximum_data_payload_size> npd_payload;
    std::span<const std::byte> queued = message;
    npd::Result encoded;
    if (npd_enabled_) {
        if (message.size() >= send_buffer_.maximum_payload_size())
            return Error::invalid_payload_size;
        encoded = npd::encode_payload(message, npd_payload);
        if (!encoded)
            return encoded.error;
        queued = std::span {npd_payload}.first(encoded.bytes_written);
    }
    compact_sensor_retired_prefix();
    const auto initial_position = send_buffer_.next_sequence_position();
    auto error = send_buffer_.enqueue_message(queued, next_message_number_,
        timestamp, peer_socket_id_, in_order, enqueue_microseconds,
        expiration_microseconds);
    if (error == Error::buffer_too_small
        && reliability_mode_ == ReliabilityMode::live && !is_sensor_profile_
        && send_buffer_.has_retained_drop()) {
        compact_file_retired_prefix(true);
        error = send_buffer_.enqueue_message(queued, next_message_number_,
            timestamp, peer_socket_id_, in_order, enqueue_microseconds,
            expiration_microseconds);
    }
    if (error == Error::none) {
        npd_deleted_units_ += encoded.null_units;
        if (live_rate_controller_.has_value()) {
            const auto packets =
                send_buffer_.next_sequence_position() - initial_position;
            live_rate_controller_->observe_input(message.size(),
                enqueue_microseconds, packets * input_framing_per_packet);
        }
        next_message_number_ = (next_message_number_ + 1U) & 0x03ff'ffffU;
        if (next_message_number_ == 0U) {
            next_message_number_ = 1U;
        }
    }
    return error;
}

Error ReliabilitySession::queue_group_message(
    std::span<const std::byte> message, SequenceNumber first_sequence,
    std::uint32_t message_number, PacketTimestamp timestamp, bool in_order,
    std::uint64_t enqueue_microseconds, std::uint64_t expiration_microseconds,
    std::size_t input_framing_per_packet) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_error_ != Error::none)
        return experimental_error_;
#endif
    if (is_sensor_profile_
        && message.size() > send_buffer_.maximum_payload_size()) {
        return Error::invalid_payload_size;
    }
    const std::uint32_t normalized_message =
        message_number & 0x03ff'ffffU;
    const bool sender_empty = send_buffer_.sequence_span() == 0U;
    if (normalized_message == 0U
        || !send_buffer_.synchronize_empty(first_sequence)
        || send_buffer_.next_sequence() != first_sequence) {
        return Error::invalid_state;
    }
    if (sender_empty) {
        next_message_number_ = normalized_message;
    } else if (next_message_number_ != normalized_message) {
        return Error::invalid_state;
    }
    const auto initial_position = send_buffer_.next_sequence_position();
    Error error = send_buffer_.enqueue_message(message, normalized_message,
        timestamp, peer_socket_id_, in_order, enqueue_microseconds,
        expiration_microseconds);
    if (error == Error::buffer_too_small
        && reliability_mode_ == ReliabilityMode::live && !is_sensor_profile_
        && send_buffer_.has_retained_drop()) {
        compact_file_retired_prefix(true);
        error = send_buffer_.enqueue_message(message, normalized_message,
            timestamp, peer_socket_id_, in_order, enqueue_microseconds,
            expiration_microseconds);
    }
    if (error == Error::none) {
        if (live_rate_controller_.has_value()) {
            const auto packets =
                send_buffer_.next_sequence_position() - initial_position;
            live_rate_controller_->observe_input(message.size(),
                enqueue_microseconds, packets * input_framing_per_packet);
        }
        next_message_number_ =
            (normalized_message + 1U) & 0x03ff'ffffU;
        if (next_message_number_ == 0U) {
            next_message_number_ = 1U;
        }
    }
    return error;
}

Error ReliabilitySession::preflight_group_original(const DataHeader& header,
    std::size_t plaintext_size, CryptoMode mode) const noexcept
{
    if (file_rate_controller_ || !live_rate_controller_ || !message_api_
        || packet_filter_policy_.enabled()
        || header.boundary != MessageBoundary::solo || header.retransmitted
        || header.message_number == 0U || header.message_number > 0x03ff'ffffU
        || (header.destination_socket_id & group_handle_mask) == 0U
        || (mode == CryptoMode::automatic
                ? header.encryption_key != EncryptionKey::none
                : (header.encryption_key != EncryptionKey::even
                      && header.encryption_key != EncryptionKey::odd))
        || (send_buffer_.sequence_span() != 0U
            && header.message_number != next_message_number_))
        return Error::invalid_state;
    return send_buffer_.preflight_group_original(
        header.sequence, plaintext_size, mode);
}

Error ReliabilitySession::import_group_original(const DataHeader& header,
    std::span<const std::byte> wire_payload, std::size_t plaintext_size,
    CryptoMode mode, std::uint64_t enqueue_microseconds,
    std::uint64_t expiration_microseconds,
    GroupOriginalDelivery delivery) noexcept
{
    const auto checked = preflight_group_original(header, plaintext_size, mode);
    if (checked != Error::none)
        return checked;
    const auto imported =
        send_buffer_.import_group_original(header, wire_payload, plaintext_size,
            mode, enqueue_microseconds, expiration_microseconds, delivery);
    if (imported == Error::none) {
        if (live_rate_controller_)
            live_rate_controller_->observe_input(
                plaintext_size, enqueue_microseconds);
        next_message_number_ = (header.message_number + 1U) & 0x03ff'ffffU;
        if (next_message_number_ == 0U)
            next_message_number_ = 1U;
    }
    return imported;
}

Error ReliabilitySession::skip_group_sequences(
    SequenceNumber next_sequence) noexcept
{
    const SequenceNumber current = send_buffer_.next_sequence();
    const std::int32_t distance = next_sequence.distance_from(current);
    if (distance < 0 || distance > maximum_peer_drop_distance
        || send_buffer_.sequence_span() != 0U) {
        return Error::invalid_state;
    }
    if (distance == 0) {
        return Error::none;
    }
    const std::array skipped {
        SequenceRange {
            .first = current,
            .last = next_sequence.advanced(SequenceNumber::mask),
        },
    };
    const bool had_pending = send_buffer_.has_pending_drop_request();
    if (!send_buffer_.queue_range_drop_requests(skipped)) {
        return Error::buffer_too_small;
    }
    if (!send_buffer_.synchronize_empty(next_sequence)) {
        return Error::invalid_state;
    }
    if (!had_pending
        && current.distance_from(peer_acknowledged_sequence_) > 0) {
        peer_acknowledged_sequence_ = current;
    }
    prune_peer_window_sequence();
    return Error::none;
}

Error ReliabilitySession::retire_group_prefix(
    SequenceNumber confirmed_sequence) noexcept
{
    const auto current = send_buffer_.next_sequence();
    const auto first = send_buffer_.first_sequence();
    const auto distance = confirmed_sequence.distance_from(first);
    if (confirmed_sequence.distance_from(current) < 0 || distance < 0
        || distance > maximum_peer_drop_distance) {
        return Error::invalid_state;
    }
    if (distance == 0) {
        return Error::none;
    }
    // Cover both the retained tail and the unsent gap. Advancing only from
    // current would leave a receiver waiting for the old member's tail.
    const std::array retired {
        SequenceRange {
            .first = first,
            .last = confirmed_sequence.advanced(SequenceNumber::mask),
        },
    };
    const bool had_pending = send_buffer_.has_pending_drop_request();
    if (!send_buffer_.queue_range_drop_requests(retired)) {
        return Error::buffer_too_small;
    }
    // This retires group-confirmed storage without fabricating a peer ACK or
    // changing this member's response time, RTT or congestion feedback.
    (void)send_buffer_.acknowledge_before(current);
    if (!send_buffer_.synchronize_empty(confirmed_sequence)) {
        return Error::invalid_state;
    }
    // Keep the peer-ack floor inside the current sequence epoch across
    // repeated idle retirements (past 2^30 / 2^31 rollover) without
    // suppressing any still-queued or newly-queued DROPREQ range.
    if (!had_pending && first.distance_from(peer_acknowledged_sequence_) > 0) {
        peer_acknowledged_sequence_ = first;
    }
    prune_peer_window_sequence();
    return Error::none;
}

void ReliabilitySession::record_sender_dropped_range(
    std::uint64_t start_position, std::uint64_t end_position) noexcept
{
    if (!group_ack_tracking_enabled_ || start_position >= end_position
        || ack_interval_overflow_) {
        return;
    }
    if (!sender_dropped_ranges_.insert(start_position, end_position)) {
        ack_interval_overflow_ = true;
        ++ack_interval_overflow_events_;
    }
}

void ReliabilitySession::record_authenticated_peer_ack(
    std::uint64_t floor_position) noexcept
{
    authenticated_peer_ack_known_ = true;
    if (floor_position <= authenticated_peer_ack_watermark_) {
        return;
    }
    const std::uint64_t previous = authenticated_peer_ack_watermark_;
    authenticated_peer_ack_watermark_ = floor_position;
    if (!group_ack_tracking_enabled_ || ack_interval_overflow_) {
        return;
    }
    if (!clean_ack_ranges_.insert_difference(
            previous, floor_position, sender_dropped_ranges_)) {
        ack_interval_overflow_ = true;
        ++ack_interval_overflow_events_;
    }
}

void ReliabilitySession::prune_group_ack_tracking_before(
    std::uint64_t local_position) noexcept
{
    if (!group_ack_tracking_enabled_) {
        return;
    }
    clean_ack_ranges_.prune_before(local_position);
    sender_dropped_ranges_.prune_before(local_position);
}

GroupFloorAckResult ReliabilitySession::acknowledge_group_floor(
    const GroupFloorAckRequest& request) noexcept
{
    GroupFloorAckResult result;
    const auto& ack = request.acknowledgement;
    const SequenceNumber floor = ack.next_sequence;
    const SequenceNumber member_first = send_buffer_.first_sequence();
    const SequenceNumber member_next = send_buffer_.next_sequence();
    const std::uint64_t first_abs_pos =
        send_buffer_.next_sequence_position() - send_buffer_.sequence_span();

    // 1. Read-only validation: any violation mutates nothing and withholds ACKACK.
    if (floor.distance_from(request.group_next_sequence) > 0) {
        result.error = Error::invalid_control_payload;
        return result;
    }
    const std::int32_t advance_from_first = floor.distance_from(member_first);
    if (advance_from_first > maximum_peer_drop_distance
        || advance_from_first < -maximum_peer_drop_distance) {
        result.error = Error::invalid_control_payload;
        return result;
    }
    if (!request.caller_committed) {
        if (ack.kind == AcknowledgementKind::lite
            || floor.distance_from(initial_send_sequence_) < 0) {
            result.error = Error::invalid_control_payload;
            return result;
        }
    }

    bool floor_abs_pos_valid = false;
    std::uint64_t floor_abs_pos = 0;
    if (advance_from_first >= 0) {
        const auto delta = static_cast<std::uint64_t>(advance_from_first);
        if (delta
            > (std::numeric_limits<std::uint64_t>::max)() - first_abs_pos) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        floor_abs_pos = first_abs_pos + delta;
        floor_abs_pos_valid = true;
    } else {
        const auto lag = static_cast<std::uint64_t>(-advance_from_first);
        if (lag <= first_abs_pos) {
            floor_abs_pos = first_abs_pos - lag;
            floor_abs_pos_valid = true;
        } else if (!request.caller_committed) {
            result.error = Error::invalid_control_payload;
            return result;
        }
    }

    const auto check_crypto_pre_ack_alive = [&]() noexcept -> bool {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (!request.caller_committed && request.crypto != nullptr
            && request.crypto->pre_ack_deferral_active()
            && request.crypto->packets_on_active_key()
                >= request.crypto->pre_ack_ceiling()) {
            return false;
        }
#endif
        return true;
    };
    const auto complete_crypto_commit = [&]() noexcept -> Error {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (!request.caller_committed && request.crypto != nullptr) {
            return request.crypto->complete_group_bound_pre_ack();
        }
#endif
        return Error::none;
    };

    const std::int32_t advance_from_next = floor.distance_from(member_next);
    if (advance_from_first < 0) {
        // Sub-case A1 (stale valid first floor) or B1 (post-commit behind cursor):
        // no SendBuffer rewind and no double crypto skip charge.
        if (!check_crypto_pre_ack_alive()) {
            result.error = Error::cryptographic_failure;
            result.crypto_ceiling_failed = true;
            return result;
        }
        const Error commit_error = complete_crypto_commit();
        if (commit_error != Error::none) {
            result.error = commit_error;
            result.crypto_ceiling_failed = true;
            return result;
        }
        if (floor_abs_pos_valid) {
            validated_peer_ack_position_ =
                std::max(validated_peer_ack_position_, floor_abs_pos);
            record_authenticated_peer_ack(floor_abs_pos);
        }
        if (!request.caller_committed) {
            result.committed_now = true;
        }
    } else if (advance_from_next <= 0) {
        // Sub-case A2 or B2 (floor within member's local SendBuffer):
        // validate prospective crypto skip ceiling BEFORE mutating SendBuffer.
        if (!check_crypto_pre_ack_alive()) {
            result.error = Error::cryptographic_failure;
            result.crypto_ceiling_failed = true;
            return result;
        }
        const bool need_crypto_skip = request.crypto != nullptr
            && request.crypto->enabled()
            && !request.crypto->has_shared_transmit_schedule()
            && request.crypto->prepared_sequence_position_known()
            && floor_abs_pos > request.crypto->consumed_sequence_end();
        if (need_crypto_skip
            && !request.crypto->can_skip_to_position(floor_abs_pos)) {
            result.error = Error::cryptographic_failure;
            result.crypto_ceiling_failed = true;
            return result;
        }
        const Error ack_error = send_buffer_.acknowledge_before(floor);
        if (ack_error != Error::none) {
            result.error = ack_error;
            return result;
        }
        if (need_crypto_skip) {
            const Error skip_error =
                request.crypto->note_idle_sequence_skip(floor_abs_pos);
            if (skip_error != Error::none) {
                result.error = skip_error;
                result.crypto_ceiling_failed = true;
                return result;
            }
        }
        const Error commit_error = complete_crypto_commit();
        if (commit_error != Error::none) {
            result.error = commit_error;
            result.crypto_ceiling_failed = true;
            return result;
        }
        if (floor.distance_from(peer_acknowledged_sequence_) > 0) {
            peer_acknowledged_sequence_ = floor;
        }
        validated_peer_ack_position_ =
            std::max(validated_peer_ack_position_, floor_abs_pos);
        record_authenticated_peer_ack(floor_abs_pos);
        if (!request.caller_committed) {
            result.committed_now = true;
        }
        sender_retransmission_timer_.on_acknowledgement_received(
            request.now_microseconds, send_buffer_.packets_in_flight() != 0U);
    } else {
        // Sub-case A3 or B2-sibling-ahead (member_next < floor <= group_next):
        // validate prospective whole-jump ceiling BEFORE mutating SendBuffer.
        if (!check_crypto_pre_ack_alive()) {
            result.error = Error::cryptographic_failure;
            result.crypto_ceiling_failed = true;
            return result;
        }
        const bool need_crypto_skip = request.crypto != nullptr
            && request.crypto->enabled()
            && !request.crypto->has_shared_transmit_schedule()
            && request.crypto->prepared_sequence_position_known()
            && floor_abs_pos > request.crypto->consumed_sequence_end();
        if (need_crypto_skip
            && !request.crypto->can_skip_to_position(floor_abs_pos)) {
            result.error = Error::cryptographic_failure;
            result.crypto_ceiling_failed = true;
            return result;
        }
        const auto skipped_past_next =
            (floor.value() - member_next.value()) & SequenceNumber::mask;
        if (skipped_past_next > (std::numeric_limits<std::uint64_t>::max)()
                - send_buffer_.next_sequence_position()) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        const Error tail_error = send_buffer_.acknowledge_before(member_next);
        if (tail_error != Error::none) {
            result.error = tail_error;
            return result;
        }
        if (!send_buffer_.synchronize_empty(floor)) {
            result.error = Error::invalid_state;
            return result;
        }
        if (need_crypto_skip) {
            const Error skip_error =
                request.crypto->note_idle_sequence_skip(floor_abs_pos);
            if (skip_error != Error::none) {
                result.error = skip_error;
                result.crypto_ceiling_failed = true;
                return result;
            }
        }
        const Error commit_error = complete_crypto_commit();
        if (commit_error != Error::none) {
            result.error = commit_error;
            result.crypto_ceiling_failed = true;
            return result;
        }
        if (floor.distance_from(peer_acknowledged_sequence_) > 0) {
            peer_acknowledged_sequence_ = floor;
        }
        prune_peer_window_sequence();
        validated_peer_ack_position_ =
            std::max(validated_peer_ack_position_, floor_abs_pos);
        record_authenticated_peer_ack(floor_abs_pos);
        if (!request.caller_committed) {
            result.committed_now = true;
        }
        sender_retransmission_timer_.on_no_packets_in_flight();
    }

    result.floor_position = floor_abs_pos;
    result.floor_sequence = floor;
    if (ack.kind != AcknowledgementKind::lite) {
        const bool has_ack_number = ack.kind == AcknowledgementKind::full
            || ack.acknowledgement_number != 0U;
        const std::uint32_t ack_number = ack.acknowledgement_number;
        if (has_ack_number && ack_number >= 0x8000'0000U) {
            peer_uses_32bit_ack_numbers_ = true;
        }
        if (advance_from_first >= 0) {
            const bool newer_sequence = !last_peer_window_sequence_.has_value()
                || floor.distance_from(*last_peer_window_sequence_) > 0;
            const bool same_sequence = last_peer_window_sequence_.has_value()
                && *last_peer_window_sequence_ == floor;
            const bool accept_window = newer_sequence
                || (same_sequence
                    && (!has_ack_number
                        || !last_peer_window_ack_number_.has_value()
                        || is_newer_peer_ack_number(ack_number,
                            *last_peer_window_ack_number_,
                            peer_uses_32bit_ack_numbers_)));
            if (accept_window) {
                result.peer_available_receive_buffer_packets =
                    ack.available_receive_buffer_packets;
                last_peer_window_sequence_ = floor;
                if (has_ack_number) {
                    last_peer_window_ack_number_ = ack_number;
                }
            }
        }
        rtt_.observe_peer_estimate(ack.round_trip_time_microseconds,
            ack.round_trip_time_variance_microseconds, has_received_data_,
            request.now_microseconds);
        if (has_ack_number) {
            result.emit_ackack = true;
            result.acknowledgement_number = ack_number;
            result.actions.push({
                .kind = ReliabilityActionKind::acknowledgement_of_ack,
                .acknowledgement_number = ack_number,
            });
        }
    }
    return result;
}

StreamEnqueueResult ReliabilitySession::queue_stream(
    std::span<const std::byte> bytes, PacketTimestamp timestamp,
    std::uint64_t enqueue_microseconds,
    std::size_t input_framing_per_packet) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_error_ != Error::none)
        return {.error = experimental_error_};
#endif
    const auto initial_position = send_buffer_.next_sequence_position();
    auto result = send_buffer_.enqueue_stream(bytes,
        next_message_number_, timestamp, peer_socket_id_,
        enqueue_microseconds);
    if (result) {
        if (live_rate_controller_.has_value()) {
            const auto packets =
                send_buffer_.next_sequence_position() - initial_position;
            live_rate_controller_->observe_input(result.bytes_accepted,
                enqueue_microseconds, packets * input_framing_per_packet);
        }
        next_message_number_ =
            (next_message_number_ + 1U) & 0x03ff'ffffU;
        if (next_message_number_ == 0U) {
            next_message_number_ = 1U;
        }
    }
    return result;
}

std::optional<OutboundPacket> ReliabilitySession::next_paced_data_packet(
    PacketPacer& pacer, std::uint64_t now_microseconds,
    std::size_t new_packet_wire_overhead, bool defer_pacing_commit,
    bool allow_retransmission) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_controller_) {
        if (poll_experimental_controller(now_microseconds) != Error::none)
            return std::nullopt;
        pacer.set_rate(experimental_rate_);
        pacer.set_congestion_window(experimental_window_);
    } else
#endif
        if (live_rate_controller_.has_value()) {
        pacer.set_rate(live_rate_controller_->pacing_rate_bytes_per_second());
        pacer.clear_congestion_window();
    } else if (file_rate_controller_.has_value()) {
        pacer.set_rate(file_rate_controller_
                ->pacing_rate_bytes_per_second());
        pacer.set_congestion_window(
            file_rate_controller_->congestion_window_packets());
    } else {
        pacer.clear_congestion_window();
    }
    const bool retransmission =
        allow_retransmission && send_buffer_.has_pending_retransmission();
    const std::size_t flow_count =
        retransmission ? 0U : send_buffer_.new_packet_flow_count();
    if (!pacer.query(now_microseconds, flow_count).ready) {
        return std::nullopt;
    }
    auto packet = send_buffer_.next_packet(
        defer_pacing_commit, allow_retransmission, now_microseconds);
    if (packet.has_value()) {
        if (live_rate_controller_.has_value()) {
            live_rate_controller_->observe_payload(packet->canonical_group
                    ? packet->plaintext_size
                    : packet->payload.size());
        }
        const std::size_t wire_overhead =
            retransmission || packet->canonical_group
            ? 0U
            : new_packet_wire_overhead;
        if (!defer_pacing_commit) {
            if (packet->header.retransmitted) {
                note_retransmission_sent(
                    packet->header.sequence, now_microseconds);
            }
            pacer.on_packet_sent(
                packet_header_size + packet->payload.size() + wire_overhead,
                now_microseconds);
        }
    }
    return packet;
}

void ReliabilitySession::configure_live(const NegotiatedLiveOptions& options,
    std::uint64_t handshake_arrival_microseconds,
    PacketTimestamp peer_handshake_timestamp,
    LiveRateController::Configuration rate_configuration) noexcept
{
    file_rate_controller_.reset();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    experimental_controller_.reset();
    experimental_error_ = Error::none;
    experimental_rate_ = 0;
    experimental_window_ = 0;
#endif
    reliability_mode_ = ReliabilityMode::live;
    live_options_ = options;
    periodic_nak_enabled_ = options.local_periodic_nak || options.periodic_nak;
    if (options.receive_tsbpd) {
        enable_tsbpd(handshake_arrival_microseconds, peer_handshake_timestamp,
            static_cast<std::uint32_t>(options.receive_delay_milliseconds) * 1'000U);
    } else {
        tsbpd_clock_.reset();
    }
    live_rate_controller_.emplace(rate_configuration);
    if (options.sender_too_late_packet_drop) {
        constexpr std::uint32_t minimum_drop_threshold_microseconds = 1'020'000;
        const auto negotiated = static_cast<std::uint32_t>(
            options.peer_receive_delay_milliseconds) * 1'000U + 20'000U;
        sender_drop_threshold_microseconds_ = std::max(
            negotiated, minimum_drop_threshold_microseconds);
    } else {
        sender_drop_threshold_microseconds_ = 0;
    }
}

void ReliabilitySession::configure_file(bool message_api,
    FileRateController::Configuration rate_configuration,
    bool negotiated_retransmit_flag) noexcept
{
    live_rate_controller_.reset();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    experimental_controller_.reset();
    experimental_error_ = Error::none;
    experimental_rate_ = 0;
    experimental_window_ = 0;
#endif
    reliability_mode_ = ReliabilityMode::file;
    file_rate_controller_.emplace(
        send_buffer_.first_sequence(), rate_configuration);
    tsbpd_clock_.reset();
    live_options_ = {};
    // Retransmission marking is negotiated independently of Live delivery.
    // File receivers also need it to distinguish reordering from recovery.
    live_options_.retransmit_flag = negotiated_retransmit_flag;
    sender_drop_threshold_microseconds_ = 0;
    periodic_nak_enabled_ = false;
    message_api_ = message_api;
}

Error ReliabilitySession::apply_dynamic_options(const SocketOptions& options) noexcept
{
    // Sender-local ARQ-first FEC and tail loss probe. Both default to off;
    // SocketOptions::set already restricted the probe to fec_policy =
    // arqfirst. A disabled probe clears its clock so nothing stays due.
    fec_policy_ = options.fec_policy();
    tail_probe_enabled_ =
        options.sender_tail_probe() && fec_policy_ == FecPolicy::arqfirst;
    if (!tail_probe_enabled_) {
        tail_probe_ = {};
    }
    const auto maximum_reorder_tolerance = options.get(
        SocketOption::maximum_reorder_tolerance_packets);
    if (!maximum_reorder_tolerance) {
        return maximum_reorder_tolerance.error;
    }
    const auto configured_reorder_tolerance =
        static_cast<std::uint32_t>(
            maximum_reorder_tolerance.value);
    if (options.reorder_tolerance_revision()
            != reorder_tolerance_revision_
        || configured_reorder_tolerance
            != maximum_reorder_tolerance_packets_) {
        set_maximum_reorder_tolerance(
            configured_reorder_tolerance);
        reorder_tolerance_revision_ =
            options.reorder_tolerance_revision();
    }

    if (file_rate_controller_.has_value()) {
        const auto maximum = options.get(
            SocketOption::maximum_bandwidth_bytes_per_second);
        file_rate_controller_->set_maximum_bandwidth(
            maximum.value > 0
            ? static_cast<std::uint64_t>(maximum.value)
            : 0U);
        return Error::none;
    }
    bool has_live_calculator = live_rate_controller_.has_value();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    has_live_calculator =
        has_live_calculator || experimental_controller_ != nullptr;
#endif
    if (!has_live_calculator) {
        return Error::invalid_state;
    }
    const auto input = options.get(SocketOption::input_bandwidth_bytes_per_second);
    const auto minimum_input = options.get(
        SocketOption::minimum_input_bandwidth_bytes_per_second);
    const auto maximum = options.get(SocketOption::maximum_bandwidth_bytes_per_second);
    const auto overhead = options.get(SocketOption::overhead_bandwidth_percent);
    const auto drop_delay = options.get(SocketOption::sender_drop_delay_milliseconds);
    if (live_rate_controller_) {
        live_rate_controller_->set_input_bandwidth(
            static_cast<std::uint64_t>(input.value));
        live_rate_controller_->set_minimum_input_bandwidth(
            static_cast<std::uint64_t>(minimum_input.value));
        live_rate_controller_->set_maximum_bandwidth(maximum.value);
        live_rate_controller_->set_overhead_percent(
            static_cast<std::uint32_t>(overhead.value));
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_controller_) {
        const auto cap = maximum.value > 0
            ? static_cast<std::uint64_t>(maximum.value)
            : (std::numeric_limits<std::uint64_t>::max)();
        experimental_error_ = experimental_controller_->set_limits(
            {cap, experimental_window_ceiling_});
        experimental_rate_ = std::min(experimental_rate_, cap);
    }
#endif
    const auto drift_tracer = options.get(
        SocketOption::drift_tracer);
    drift_tracer_enabled_ = drift_tracer.value != 0;

    if (!live_options_.sender_too_late_packet_drop || drop_delay.value < 0) {
        sender_drop_threshold_microseconds_ = 0;
    } else {
        constexpr std::uint32_t minimum_drop_threshold_microseconds = 1'020'000;
        const auto configured = (static_cast<std::uint64_t>(
            live_options_.peer_receive_delay_milliseconds)
            + static_cast<std::uint64_t>(drop_delay.value)) * 1'000ULL + 20'000ULL;
        sender_drop_threshold_microseconds_ = static_cast<std::uint32_t>(
            std::min<std::uint64_t>(std::max<std::uint64_t>(configured,
                minimum_drop_threshold_microseconds),
                std::numeric_limits<std::uint32_t>::max()));
    }
    return Error::none;
}

void ReliabilitySession::set_maximum_reorder_tolerance(
    std::uint32_t packets) noexcept
{
    maximum_reorder_tolerance_packets_ = packets;
    reorder_tolerance_packets_ = std::min(
        reorder_tolerance_packets_, packets);
}

void ReliabilitySession::note_reordered_packet(
    std::size_t distance_packets,
    std::uint32_t remaining_ttl) noexcept
{
    reorder_distance_packets_ = std::max(
        reorder_distance_packets_, distance_packets);

    bool increased_tolerance = false;
    if (distance_packets > reorder_tolerance_packets_) {
        reorder_tolerance_packets_ =
            static_cast<std::uint32_t>(
                std::min<std::size_t>(
                    distance_packets,
                    maximum_reorder_tolerance_packets_));
        increased_tolerance = true;
    }
    if (reorder_tolerance_packets_ == 0U) {
        return;
    }

    consecutive_ordered_packets_ = 0;
    if (increased_tolerance) {
        consecutive_early_reorders_ = 0;
        return;
    }
    if (remaining_ttl <= 2U) {
        return;
    }
    ++consecutive_early_reorders_;
    if (consecutive_early_reorders_ < 10U) {
        return;
    }

    consecutive_early_reorders_ = 0;
    --reorder_tolerance_packets_;
    if (reorder_distance_packets_ != 0U) {
        --reorder_distance_packets_;
    }
}

void ReliabilitySession::note_ordered_packet() noexcept
{
    ++consecutive_ordered_packets_;
    if (consecutive_ordered_packets_ < 50U) {
        return;
    }
    consecutive_ordered_packets_ = 0;
    if (reorder_tolerance_packets_ == 0U) {
        return;
    }
    --reorder_tolerance_packets_;
    if (reorder_distance_packets_ != 0U) {
        --reorder_distance_packets_;
    }
}

void ReliabilitySession::rearm_loss_report(
    std::span<const std::byte> payload) noexcept
{
    while (!payload.empty()) {
        const auto decoded = decode_loss_range(payload);
        if (!decoded) {
            return;
        }
        receive_loss_list_.rearm_report(decoded.range);
        filter_loss_list_.rearm_report(decoded.range);
        payload = payload.subspan(decoded.bytes_consumed);
    }
}

bool ReliabilitySession::add_unsettled_receive_losses(SequenceRange range,
    std::uint32_t initial_ttl, std::size_t& added_packets,
    std::size_t* inspected) noexcept
{
    // A physical gap can contain sources already reconstructed by a filter,
    // delivered to the application, or deliberately dropped. Only unresolved
    // slots inside the current receive window may become retransmission work.
    const auto floor = receive_buffer_.first_stored_sequence();
    const auto capacity = static_cast<std::int32_t>(receive_buffer_.capacity());
    // Classification is monotonic within a receive window: receiving, repairing
    // or dropping a source only settles it. A repeated physical horizon cannot
    // reveal new holes in that prefix. Frontier movement retires the prefix in
    // ReceiveBuffer itself, including pops, partial streams and large discards.
    const auto begin = std::max(range.first.distance_from(floor),
        static_cast<std::int32_t>(receive_buffer_.classified_loss_prefix_));
    const auto end = std::min(range.last.distance_from(floor), capacity - 1);
    receive_loss_list_.remove_through(floor.advanced(SequenceNumber::mask));
    filter_loss_ranges_.clear();
    bool in_range = false;
    std::size_t count = 0;
    for (auto offset = begin; offset <= end; ++offset) {
        if (inspected != nullptr)
            ++*inspected;
        const auto sequence =
            floor.advanced(static_cast<std::uint32_t>(offset));
        const bool missing = !receive_buffer_.is_settled(sequence)
            && !receive_loss_list_.contains(sequence);
        if (missing && !in_range)
            filter_loss_ranges_.push_back({sequence, sequence});
        else if (missing)
            filter_loss_ranges_.back().last = sequence;
        in_range = missing;
        count += missing ? 1U : 0U;
    }
    // Forward gaps normally append. A beyond-window observation can have
    // recorded later losses already; insert into that list without resetting
    // the TTL or retry cadence of any existing loss.
    if (!receive_loss_list_.add_all(filter_loss_ranges_, initial_ttl)) {
        if (!receive_loss_list_.insert_sorted_batch(
                filter_loss_ranges_, initial_ttl))
            return false;
    }
    added_packets += count;
    if (end >= begin)
        receive_buffer_.classified_loss_prefix_ =
            static_cast<std::size_t>(end) + 1;
    return true;
}

void ReliabilitySession::append_pending_loss_report(ReliabilityActions& actions,
    bool action_slot_available, std::uint64_t now_microseconds) noexcept
{
    if (!action_slot_available
        || actions.size == actions.values.size()) {
        return;
    }
    ReceiveLossList* losses = nullptr;
    switch (packet_filter_policy_.effective_arq_level()) {
    case PacketFilterArqLevel::always:
        losses = &receive_loss_list_;
        break;
    case PacketFilterArqLevel::on_request:
        losses = &filter_loss_list_;
        break;
    case PacketFilterArqLevel::never:
        return;
    }
    if (losses == nullptr || !losses->has_pending_report()) {
        return;
    }
    const std::size_t range_count = losses->take_pending_reports(
        actions.available_loss_range_storage(), now_microseconds);
    if (range_count != 0U) {
        actions.commit_loss_report(range_count);
    }
}

void ReliabilitySession::compact_file_retired_prefix(bool force_live) noexcept
{
    // A peer cannot ACK an expired, never-transmitted tail until later DATA
    // establishes its send horizon. Free the slots for that DATA and retain
    // the named contiguous range for recovery if the DROPREQ is lost.
    const bool file_message_mode =
        reliability_mode_ == ReliabilityMode::file && message_api_;
    // Once pressure starts Live compaction, keep reclaiming the contiguous
    // prefix until it is acknowledged, even after the first slot opens.
    const bool standard_live_mode = reliability_mode_ == ReliabilityMode::live
        && !is_sensor_profile_
        && (force_live || send_buffer_.available() == 0U
            || file_retired_prefix_.has_value());
    if ((!file_message_mode && !standard_live_mode)
        || !send_buffer_.has_retained_drop())
        return;
    std::uint32_t message_number = 0;
    const auto prefix = send_buffer_.retired_prefix(&message_number);
    if (!prefix)
        return;
    if (file_retired_prefix_) {
        const auto& previous = file_retired_prefix_->sequences;
        const auto distance = prefix->last.distance_from(previous.first);
        if (previous.last.next() != prefix->first || distance < 0
            || distance >= maximum_peer_drop_distance)
            return;
        file_retired_prefix_->sequences.last = prefix->last;
    } else {
        file_retired_prefix_ = DropRequest {message_number, *prefix};
    }
    if (standard_live_mode) {
        if (const auto gap = send_buffer_.last_retired_group_gap())
            compacted_group_gap_ = gap;
    }
    send_buffer_.release_retired_prefix();
    // Keep the last actual peer window and its ACK number for ordered updates.
}

void ReliabilitySession::compact_sensor_retired_prefix() noexcept
{
    if (is_sensor_profile_ && send_buffer_.available() == 0U) {
        if (const auto prefix = send_buffer_.retired_prefix()) {
            const auto first = sensor_retired_prefix_.has_value()
                ? sensor_retired_prefix_->first
                : prefix->first;
            // No local compaction may span an ambiguous sequence epoch.
            if ((!sensor_retired_prefix_.has_value()
                    || sensor_retired_prefix_->last.next() == prefix->first)
                && prefix->last.distance_from(first)
                    < maximum_peer_drop_distance) {
                if (!sensor_retired_prefix_.has_value())
                    sensor_prefix_repeat_cursor_ = first;
                sensor_retired_prefix_ = SequenceRange {first, prefix->last};
                send_buffer_.release_retired_prefix();
                prune_peer_window_sequence();
            }
        }
    }
}

void ReliabilitySession::prune_peer_window_sequence() noexcept
{
    if (last_peer_window_sequence_.has_value()
        && send_buffer_.first_sequence().distance_from(
               *last_peer_window_sequence_)
            > 0) {
        last_peer_window_sequence_.reset();
    }
}

void ReliabilitySession::append_pending_drop_requests(
    ReliabilityActions& actions) noexcept
{
    while (actions.size < actions.values.size()
        && sensor_prefix_repeat_remaining_ != 0U
        && sensor_retired_prefix_.has_value()) {
        actions.push({.kind = ReliabilityActionKind::drop_request,
            .drop = {0U,
                {sensor_prefix_repeat_cursor_, sensor_prefix_repeat_cursor_}}});
        --sensor_prefix_repeat_remaining_;
        sensor_prefix_repeat_cursor_ =
            sensor_prefix_repeat_cursor_ == sensor_retired_prefix_->last
            ? sensor_retired_prefix_->first
            : sensor_prefix_repeat_cursor_.next();
    }
    // ACKed sequence-only replies consume an inspection just like an emitted
    // reply. A discarded backlog must not monopolize a service invocation.
    std::size_t budget = actions.values.size() - actions.size;
    while (actions.size < actions.values.size() && budget != 0U) {
        --budget;
        const auto dropped = send_buffer_.next_pending_drop_request();
        if (!dropped.has_value()) {
            break;
        }
        auto sequences = dropped->sequences;
        if (dropped->first_message_number == 0U) {
            if (sequences.last.distance_from(peer_acknowledged_sequence_) < 0)
                continue;
            if (sequences.first.distance_from(peer_acknowledged_sequence_) < 0)
                sequences.first = peer_acknowledged_sequence_;
        }
        if (dropped->first_message_number == 0U && file_retired_prefix_
            && sequences.first.distance_from(
                   file_retired_prefix_->sequences.first)
                >= 0
            && sequences.last.distance_from(
                   file_retired_prefix_->sequences.last)
                <= 0) {
            actions.push({.kind = ReliabilityActionKind::drop_request,
                .drop = *file_retired_prefix_});
            continue;
        }
        actions.push({
            .kind = ReliabilityActionKind::drop_request,
            .drop =
                {
                    .message_number =
                        is_sensor_profile_ ? 0U : dropped->first_message_number,
                    .sequences = sequences,
                },
        });
    }
}

void ReliabilitySession::update_loss_timer(
    std::uint64_t now_microseconds) noexcept
{
    bool losses_outstanding = false;
    switch (packet_filter_policy_.effective_arq_level()) {
    case PacketFilterArqLevel::always:
        losses_outstanding = !receive_loss_list_.empty();
        break;
    case PacketFilterArqLevel::on_request:
        losses_outstanding = !filter_loss_list_.empty();
        break;
    case PacketFilterArqLevel::never:
        break;
    }
    timer_scheduler_.set_loss_state(
        losses_outstanding && periodic_nak_enabled_,
        now_microseconds,
        rtt_.nak_interval_microseconds(),
        true);
}

SequenceNumber ReliabilitySession::limit_member_ack(
    SequenceNumber next) const noexcept
{
    if (member_receive_horizon_.has_value()) {
        const SequenceNumber boundary = member_receive_horizon_->next();
        if (next.distance_from(boundary) > 0) {
            return boundary;
        }
    }
    return next;
}

void ReliabilitySession::record_full_acknowledgement_window(
    std::uint32_t acknowledgement_number, std::uint32_t advertised_window,
    bool explicit_window, std::uint64_t now_microseconds,
    SequenceNumber acknowledged_sequence) noexcept
{
    last_advertised_receive_window_packets_ = advertised_window;
    last_advertised_window_explicit_ = explicit_window;
    last_full_acknowledgement_number_ = acknowledgement_number;
    last_full_acknowledgement_microseconds_ = now_microseconds;
    if (advertised_window == 0U) {
        unconfirmed_zero_window_ = true;
        ++zero_window_generation_;
    }
    acknowledgement_tracker_.record(acknowledgement_number, now_microseconds,
        advertised_window, zero_window_generation_,
        acknowledged_sequence.value());
}

bool ReliabilitySession::peer_window_may_be_spent() const noexcept
{
    if (!confirmed_full_acknowledgement_.has_value()
        || last_advertised_window_explicit_
        || confirmed_full_acknowledgement_->acknowledgement_number
            == last_full_acknowledgement_number_
        || current_advertised_receive_window() == 0U) {
        return false;
    }
    const auto progress =
        limit_member_ack(receive_buffer_.next_ack_sequence())
            .distance_from(
                confirmed_full_acknowledgement_->acknowledged_sequence);
    return progress >= 0
        && static_cast<std::uint32_t>(progress)
        >= confirmed_full_acknowledgement_->advertised_window;
}

std::uint64_t ReliabilitySession::spent_window_retry_deadline() const noexcept
{
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    if (!peer_window_may_be_spent()) {
        return maximum;
    }
    // As in libsrt 1.5.7, leave the ACKACK time to arrive before repeating.
    const std::uint64_t wait =
        static_cast<std::uint64_t>(rtt_.smoothed_microseconds())
        + 4ULL * rtt_.variation_microseconds();
    return last_full_acknowledgement_microseconds_
        + std::min(wait, maximum - last_full_acknowledgement_microseconds_);
}

ReliabilityAction ReliabilitySession::make_acknowledgement(
    std::uint64_t now_microseconds, AcknowledgementKind kind,
    std::optional<std::uint32_t> explicit_available_packets) noexcept
{
    Acknowledgement acknowledgement;
    acknowledgement.kind = kind;
    acknowledgement.next_sequence =
        limit_member_ack(receive_buffer_.next_ack_sequence());
    if (kind == AcknowledgementKind::lite) {
        return {
            .kind = ReliabilityActionKind::acknowledgement,
            .acknowledgement = acknowledgement,
        };
    }
    acknowledgement.round_trip_time_microseconds = rtt_.smoothed_microseconds();
    acknowledgement.round_trip_time_variance_microseconds = rtt_.variation_microseconds();
    acknowledgement.available_receive_buffer_packets =
        explicit_available_packets.value_or(
            current_advertised_receive_window());
    if (kind == AcknowledgementKind::full) {
        const auto rates = arrival_rate_estimator_.rates();
        if (rates.valid) {
            acknowledgement.receive_rate_packets_per_second =
                rates.packets_per_second;
            acknowledgement.receive_rate_bytes_per_second =
                rates.bytes_per_second;
            acknowledgement.estimated_link_capacity_packets_per_second =
                rates.link_capacity_packets_per_second;
            acknowledgement.has_rate_metrics = true;
        }
        acknowledgement.acknowledgement_number =
            acknowledgement_numbers_.take();
        record_full_acknowledgement_window(
            acknowledgement.acknowledgement_number,
            acknowledgement.available_receive_buffer_packets,
            explicit_available_packets.has_value(), now_microseconds,
            acknowledgement.next_sequence);
    }
    return {
        .kind = ReliabilityActionKind::acknowledgement,
        .acknowledgement = acknowledgement,
    };
}

ReliabilityAction
ReliabilitySession::make_staged_receive_acknowledgement(
    SequenceNumber next_sequence,
    std::size_t available_receive_buffer_packets,
    std::uint64_t now_microseconds) noexcept
{
    const auto advertised = static_cast<std::uint32_t>(
        std::min<std::size_t>(available_receive_buffer_packets,
            std::numeric_limits<std::uint32_t>::max()));
    auto action = make_acknowledgement(
        now_microseconds, AcknowledgementKind::full, advertised);
    // Staging is an explicit receipt proof from the owning transport.
    if (member_receive_horizon_.has_value()
        && next_sequence.distance_from(member_receive_horizon_->next()) > 0) {
        member_receive_horizon_ = next_sequence.advanced(SequenceNumber::mask);
    }
    action.acknowledgement.next_sequence = next_sequence;
    return action;
}

SequenceNumber
ReliabilitySession::receive_acknowledgement_sequence() const noexcept
{
    return limit_member_ack(receive_buffer_.next_ack_sequence());
}

ReliabilityAction ReliabilitySession::make_group_commit_acknowledgement(
    SequenceNumber committed_receive_floor,
    std::uint64_t now_microseconds) noexcept
{
    (void)discard_received_before(committed_receive_floor, now_microseconds);
    if (member_receive_horizon_.has_value()
        && committed_receive_floor.distance_from(
               member_receive_horizon_->next())
            > 0) {
        member_receive_horizon_ =
            committed_receive_floor.advanced(SequenceNumber::mask);
    }
    SequenceNumber advertised_floor =
        limit_member_ack(receive_buffer_.next_ack_sequence());
    if (advertised_floor.distance_from(committed_receive_floor) < 0) {
        advertised_floor = committed_receive_floor;
    }
    Acknowledgement acknowledgement;
    acknowledgement.kind = AcknowledgementKind::full;
    acknowledgement.next_sequence = advertised_floor;
    acknowledgement.round_trip_time_microseconds = rtt_.smoothed_microseconds();
    acknowledgement.round_trip_time_variance_microseconds =
        rtt_.variation_microseconds();
    acknowledgement.available_receive_buffer_packets =
        current_advertised_receive_window();
    const auto rates = arrival_rate_estimator_.rates();
    if (rates.valid) {
        acknowledgement.receive_rate_packets_per_second =
            rates.packets_per_second;
        acknowledgement.receive_rate_bytes_per_second = rates.bytes_per_second;
        acknowledgement.estimated_link_capacity_packets_per_second =
            rates.link_capacity_packets_per_second;
        acknowledgement.has_rate_metrics = true;
    }
    acknowledgement.acknowledgement_number = acknowledgement_numbers_.take();
    record_full_acknowledgement_window(acknowledgement.acknowledgement_number,
        acknowledgement.available_receive_buffer_packets, false,
        now_microseconds, advertised_floor);
    return {
        .kind = ReliabilityActionKind::acknowledgement,
        .acknowledgement = acknowledgement,
    };
}

ROBOTWEAX_SRT_NOINLINE void
ReliabilitySession::receive_negative_acknowledgement(
    std::span<const std::byte> payload, std::uint64_t now_microseconds,
    ReliabilityProcessResult& result) noexcept
{
    const auto fail = [&](Error error) noexcept {
        result = {};
        result.error = error;
    };
    if (payload.empty()) {
        fail(Error::invalid_control_payload);
        return;
    }
    if (is_sensor_profile_) {
        // The sensor contract never replays source DATA. Validate the
        // control payload, then ignore even a delayed or nonconforming
        // peer NAK; retirement is driven by the sender's TTL timer.
        while (!payload.empty()) {
            const auto loss = decode_loss_range(payload);
            if (!loss) {
                fail(loss.error);
                return;
            }
            payload = payload.subspan(loss.bytes_consumed);
        }
        return;
    }
    std::array<SequenceRange, maximum_loss_words_per_packet> stale_ranges {};
    std::size_t stale_range_count = 0;
    std::array<SequenceRange, maximum_loss_words_per_packet> current_ranges {};
    std::size_t current_range_count = 0;

    // A canonical group original can be lost on the wire, and reported,
    // before the group tells this member that it was submitted. Honor the
    // report below the oldest such original and leave the rest to the
    // receiver's next report, instead of failing the whole packet. An
    // unsubmitted original is never repaired.
    const auto unsubmitted = send_buffer_.first_unsubmitted_group_original();
    const auto first = send_buffer_.first_sequence();
    bool current_sorted = true;
    std::int32_t previous_current_first = 0;
    // Validate and classify the complete report first. No retransmission
    // or DROPREQ state changes until every range is known to be safe.
    auto validation_payload = payload;
    while (!validation_payload.empty()) {
        const auto loss = decode_loss_range(validation_payload);
        if (!loss) {
            fail(loss.error);
            return;
        }
        auto slices = split_nak_range(send_buffer_, loss.range);
        if (!slices) {
            fail(slices.error);
            return;
        }
        if (slices.current.has_value() && unsubmitted.has_value()
            && slices.current->first.distance_from(*unsubmitted) >= 0) {
            slices.current.reset();
        } else if (slices.current.has_value() && unsubmitted.has_value()
            && slices.current->last.distance_from(*unsubmitted) >= 0) {
            slices.current->last = unsubmitted->advanced(SequenceNumber::mask);
        }
        if (slices.current.has_value()) {
            if (current_range_count == current_ranges.size()) {
                fail(Error::buffer_too_small);
                return;
            }
            const std::int32_t dist =
                slices.current->first.distance_from(first);
            if (current_range_count != 0U && dist < previous_current_first) {
                current_sorted = false;
            }
            previous_current_first = dist;
            current_ranges[current_range_count++] = *slices.current;
        }
        if (slices.stale.has_value()) {
            auto stale = *slices.stale;
            // A delayed NAK can arrive after the cumulative ACK released
            // this source. Sending DROPREQ then would delete data still
            // waiting in the peer's TSBPD buffer. Only abandoned sources
            // not yet cumulatively acknowledged need a repeated DROPREQ.
            if (stale.last.distance_from(peer_acknowledged_sequence_) >= 0) {
                if (stale.first.distance_from(peer_acknowledged_sequence_) < 0)
                    stale.first = peer_acknowledged_sequence_;
                if (stale_range_count == stale_ranges.size()) {
                    fail(Error::buffer_too_small);
                    return;
                }
                stale_ranges[stale_range_count++] = stale;
            }
        }
        validation_payload = validation_payload.subspan(loss.bytes_consumed);
    }
    // Normalize relative to the send window, not raw wire values: the
    // window may cross sequence rollover. Duplicate/overlapping ranges
    // must not multiply slot scans or congestion-loss accounting.
    auto current = std::span {current_ranges}.first(current_range_count);
    if (!current_sorted) {
        std::sort(current.begin(), current.end(),
            [first](const auto& a, const auto& b) {
                return a.first.distance_from(first)
                    < b.first.distance_from(first);
            });
    }
    std::size_t unique_count = 0;
    for (const auto range : current) {
        if (unique_count != 0U
            && range.first.distance_from(first)
                <= current_ranges[unique_count - 1U].last.distance_from(first)
                    + 1) {
            auto& previous = current_ranges[unique_count - 1U];
            if (range.last.distance_from(first)
                > previous.last.distance_from(first))
                previous.last = range.last;
        } else {
            current_ranges[unique_count++] = range;
        }
    }
    current = current.first(unique_count);
    for (const auto range : current) {
        const auto error = send_buffer_.validate_retransmission_range(range);
        if (error != Error::none) {
            fail(error);
            return;
        }
    }
    if (pending_nak_count_ == 0U) {
        if (current.size() > pending_nak_capacity) {
            fail(Error::buffer_too_small);
            return;
        }
        if (!send_buffer_.queue_range_drop_requests(
                std::span {stale_ranges}.first(stale_range_count))) {
            fail(Error::buffer_too_small);
            return;
        }
        pending_nak_cursor_ = first;
        std::copy(current.begin(), current.end(), pending_naks_.begin());
        pending_nak_count_ = current.size();
    } else {
        // Preview the union transactionally. Storage is bounded independently
        // of the peer's expanded sequence count. Old ACKed work is discarded.
        std::array<SequenceRange,
            pending_nak_capacity + maximum_loss_words_per_packet + 1U>
            merged {};
        std::size_t merged_count = 0;
        for (std::size_t i = 0; i < pending_nak_count_; ++i) {
            auto range = pending_naks_[i];
            if (range.last.distance_from(first) < 0)
                continue;
            if (range.first.distance_from(first) < 0)
                range.first = first;
            merged[merged_count++] = range;
        }
        for (const auto range : current)
            merged[merged_count++] = range;
        std::sort(merged.begin(), merged.begin() + merged_count,
            [first](const auto& a, const auto& b) {
                return a.first.distance_from(first)
                    < b.first.distance_from(first);
            });
        std::size_t kept = 0;
        for (std::size_t i = 0; i < merged_count; ++i) {
            const auto range = merged[i];
            if (kept != 0U
                && range.first.distance_from(first)
                    <= merged[kept - 1U].last.distance_from(first) + 1) {
                if (range.last.distance_from(first)
                    > merged[kept - 1U].last.distance_from(first))
                    merged[kept - 1U].last = range.last;
            } else
                merged[kept++] = range;
        }
        if (kept > pending_nak_capacity) {
            fail(Error::buffer_too_small);
            return;
        }
        if (!send_buffer_.queue_range_drop_requests(
                std::span {stale_ranges}.first(stale_range_count))) {
            fail(Error::buffer_too_small);
            return;
        }
        std::copy_n(merged.begin(), kept, pending_naks_.begin());
        pending_nak_count_ = kept;
    }

    std::size_t lost_packets = 0;
    std::optional<SequenceNumber> first_lost;
    for (const auto range : current) {
        if (!first_lost.has_value())
            first_lost = range.first;
        lost_packets +=
            static_cast<std::size_t>(range.last.distance_from(range.first))
            + 1U;
    }
    auto expanded = service_pending_naks(now_microseconds);
    result.sender_loss_packets = expanded.sender_loss_packets;
    result.sender_loss_bytes = expanded.sender_loss_bytes;
    result.actions = expanded.actions;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_feedback(extensions::ControllerEventKind::loss,
            now_microseconds, 0,
            static_cast<std::uint32_t>(
                std::min<std::size_t>(lost_packets, UINT32_MAX)))
        != Error::none) {
        fail(experimental_error_);
        return;
    }
#endif
    if (file_rate_controller_ && first_lost) {
        if (const auto submitted = send_buffer_.highest_submitted_sequence())
            file_rate_controller_->on_loss(*first_lost, *submitted,
                lost_packets, send_buffer_.packets_in_flight(), 0,
                rtt_.smoothed_microseconds());
    }
}

ReliabilityProcessResult ReliabilitySession::receive(
    const PacketView& packet,
    std::uint64_t now_microseconds,
    ReliabilityReceiveContext context) noexcept
{
    ReliabilityProcessResult result;
    const auto fail = [&](Error error) noexcept {
        result = {};
        result.error = error;
    };
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_error_ != Error::none) {
        result.error = experimental_error_;
        return result;
    }
#endif
    if (packet.kind == PacketKind::data) {
        const auto filter_disposition =
            packet_filter_policy_.inspect(packet);
        if (filter_disposition
            == PacketFilterReceiveDisposition::
                invalid_filter_control) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        if (filter_disposition
            == PacketFilterReceiveDisposition::
                consume_filter_control) {
            if (is_sensor_profile_) {
                const auto expired =
                    expire_sensor_receive_gaps(now_microseconds);
                if (!expired) {
                    result = expired;
                    return result;
                }
                result.receiver_drop_packets = expired.receiver_drop_packets;
                for (std::size_t index = 0U; index < expired.actions.size;
                    ++index) {
                    result.actions.push(expired.actions.values[index]);
                }
            }
            result.receiver_filter_control_packet = true;
            return result;
        }
        if (packet.payload.empty()
            || packet.payload.size() > maximum_data_payload_size) {
            result.error = Error::invalid_payload_size;
            return result;
        }
        if (is_sensor_profile_) {
            const auto expired = expire_sensor_receive_gaps(now_microseconds);
            if (!expired) {
                result = expired;
                return result;
            }
            result.receiver_drop_packets = expired.receiver_drop_packets;
            for (std::size_t index = 0U; index < expired.actions.size;
                ++index) {
                result.actions.push(expired.actions.values[index]);
            }
        }
        if (is_sensor_profile_
            && (packet.data.boundary != MessageBoundary::solo
                || (packet.data.retransmitted && !context.filter_supplied))) {
            fail(Error::invalid_control_payload);
            return result;
        }
        const std::uint32_t initial_loss_ttl =
            live_options_.retransmit_flag
            ? reorder_tolerance_packets_
            : 0U;
        // DATA beyond a bounded DROPREQ remainder proves the peer advanced
        // that far: apply the remainder first so the window and the loss
        // bookkeeping skip the abandoned sequences instead of reporting them.
        if (!context.filter_supplied && peer_drop_remainder_.has_value()) {
            const auto pending = peer_drop_remainder_->sequences;
            const bool inside_remainder =
                packet.data.sequence.distance_from(pending.first) >= 0
                && packet.data.sequence.distance_from(pending.last) <= 0;
            if (inside_remainder
                && pending.last.distance_from(
                       receive_buffer_.first_stored_sequence())
                    >= maximum_peer_drop_remainder_horizon()) {
                // Wire DATA inside a wide unverified remainder refutes an
                // unbounded skip far beyond the receive window, whereas a
                // narrow remainder keeps trimming around overtaken packets.
                peer_drop_remainder_.reset();
            }
        }
        if (!context.filter_supplied && peer_drop_remainder_.has_value()) {
            if (const Error skip_error = apply_peer_drop_remainder(
                    packet.data.sequence.advanced(SequenceNumber::mask),
                    now_microseconds, result);
                skip_error != Error::none) {
                fail(skip_error);
                return result;
            }
            // An abandoned sequence that arrives anyway needs no drop.
            if (peer_drop_remainder_.has_value()
                && peer_drop_remainder_->sequences.first
                    == packet.data.sequence) {
                if (peer_drop_remainder_->sequences.last
                    == packet.data.sequence) {
                    peer_drop_remainder_.reset();
                } else {
                    peer_drop_remainder_->sequences.first =
                        packet.data.sequence.next();
                    if (packet.data.message_number
                            != peer_drop_remainder_->message_number
                        || packet.data.boundary == MessageBoundary::last
                        || packet.data.boundary == MessageBoundary::solo)
                        peer_drop_remainder_->message_number = 0U;
                }
            }
        }
        if (!context.filter_supplied
            && packet.data.sequence.distance_from(peer_send_horizon_) > 0) {
            peer_send_horizon_ = packet.data.sequence;
        }
        const std::int32_t physical_distance =
            context.filter_supplied
            ? 0
            : packet.data.sequence.distance_from(
                highest_received_sequence_);
        if (!context.filter_supplied) {
            arrival_rate_estimator_.observe(
                packet.payload.size(), now_microseconds);
            const auto probe_position =
                packet.data.sequence.value() & 0x0fU;
            if (probe_position == 0U) {
                probe_first_sequence_ =
                    packet.data.sequence;
                probe_first_arrival_microseconds_ =
                    now_microseconds;
            } else if (probe_position == 1U
                && probe_first_sequence_.has_value()
                && packet.data.sequence
                    == probe_first_sequence_->next()
                && !packet.data.retransmitted) {
                arrival_rate_estimator_
                    .observe_probe_pair(
                        probe_first_arrival_microseconds_,
                        now_microseconds);
                probe_first_sequence_.reset();
            }
            if (packet.data.retransmitted
                && probe_first_sequence_.has_value()
                && packet.data.sequence
                    == *probe_first_sequence_) {
                probe_first_sequence_.reset();
            }
        }
        const SequenceNumber next_ack_before =
            receive_buffer_.next_ack_sequence();
        const auto inserted = receive_buffer_.insert(packet);
        if (!inserted) {
            fail(inserted.error);
            return result;
        }
        if (inserted.status == ReceiveStatus::beyond_window
            && !context.filter_supplied
            && packet_filter_policy_.effective_arq_level()
                == PacketFilterArqLevel::always) {
            // A fresh physical DATA horizon proves missing sources even when
            // this packet cannot fit. Request only the current bounded window;
            // a retired sender can answer with DROPREQ without false ACKs.
            const auto first = highest_received_sequence_.next().distance_from(
                                   receive_buffer_.first_stored_sequence())
                    > 0
                ? highest_received_sequence_.next()
                : receive_buffer_.first_stored_sequence();
            const auto last = receive_buffer_.first_stored_sequence().advanced(
                static_cast<std::uint32_t>(receive_buffer_.capacity() - 1U));
            std::size_t added_packets = 0;
            if (last.distance_from(first) >= 0
                && !add_unsettled_receive_losses(
                    {first, last}, 0U, added_packets)) {
                fail(Error::buffer_too_small);
                return result;
            }
        }
        if (is_sensor_profile_ && inserted.has_gap) {
            const std::uint64_t maximum =
                std::numeric_limits<std::uint64_t>::max();
            const std::uint64_t deadline =
                now_microseconds > maximum - sensor_repair_deadline_microseconds
                ? maximum
                : now_microseconds + sensor_repair_deadline_microseconds;
            receive_buffer_.mark_gap(inserted.gap_before_packet, deadline);
        }
        result.receiver_packet_accepted_unique =
            inserted.status == ReceiveStatus::accepted_in_order
            || inserted.status
                == ReceiveStatus::accepted_out_of_order;
        if (member_receive_horizon_.has_value()
            && (result.receiver_packet_accepted_unique
                || inserted.status == ReceiveStatus::duplicate
                || inserted.status == ReceiveStatus::older_than_window)
            && packet.data.sequence.distance_from(*member_receive_horizon_)
                > 0) {
            member_receive_horizon_ = packet.data.sequence;
        }
        if (context.discard_payload && result.receiver_packet_accepted_unique
            && message_api_) {
            receive_buffer_.discard_message_payload(packet.data.sequence);
        } else if (context.discard_payload
            && result.receiver_packet_accepted_unique) {
            const SequenceRange discarded {
                .first = packet.data.sequence,
                .last = packet.data.sequence,
            };
            const Error dropped = receive_buffer_.drop_range(discarded);
            if (dropped != Error::none) {
                fail(dropped);
                return result;
            }
        }
        result.receiver_member_copy_behind_group =
            member_receive_horizon_.has_value()
            && inserted.status == ReceiveStatus::older_than_window;
        result.receiver_packet_belated =
            inserted.status == ReceiveStatus::older_than_window
            || (inserted.status == ReceiveStatus::duplicate
                && packet.data.sequence.distance_from(
                    next_ack_before) < 0);
        // Clock recovery needs physical, forward-progressing observations.
        // Retransmissions, duplicates, late originals, and FEC reconstructions
        // carry valid source timestamps but biased arrival times.
        if (!context.filter_supplied
            && result.receiver_packet_accepted_unique
            && !packet.data.retransmitted
            && physical_distance > 0) {
            observe_tsbpd_drift(
                packet.data.timestamp, now_microseconds);
        }
        if (result.receiver_packet_belated
            && tsbpd_clock_.has_value()) {
            // A packet that was not stored must not move the clock: its
            // timestamp is only projected for the statistics.
            const std::uint64_t delivery =
                tsbpd_clock_->control_delivery_time(packet.data.timestamp);
            if (now_microseconds > delivery) {
                result.receiver_belated_delay_microseconds =
                    now_microseconds - delivery;
            }
        }

        ReceiveLossRemoval recovered_loss;
        if (result.receiver_packet_accepted_unique
            || inserted.status == ReceiveStatus::duplicate) {
            if (!filter_loss_list_.empty()) {
                const auto removed_filter =
                    filter_loss_list_.remove(packet.data.sequence);
                if (removed_filter.capacity_exhausted) {
                    fail(Error::buffer_too_small);
                    return result;
                }
            }
            if (!receive_loss_list_.empty()) {
                recovered_loss =
                    receive_loss_list_.remove(packet.data.sequence);
                if (recovered_loss.capacity_exhausted) {
                    fail(Error::buffer_too_small);
                    return result;
                }
            }
        }
        if (!context.filter_supplied && physical_distance > 0
            && (result.receiver_packet_accepted_unique
                || inserted.status == ReceiveStatus::duplicate
                || inserted.status == ReceiveStatus::older_than_window)) {
            if (physical_distance > 1) {
                const SequenceRange gap {highest_received_sequence_.next(),
                    packet.data.sequence.advanced(SequenceNumber::mask)};
                if (!add_unsettled_receive_losses(
                        gap, initial_loss_ttl, result.receiver_loss_packets)) {
                    fail(Error::buffer_too_small);
                    return result;
                }
            }
            // A late original of a reconstructed source is still a physical
            // observation, even when its payload is now a duplicate/retired.
            highest_received_sequence_ = packet.data.sequence;
        }
        const bool reordered =
            !context.filter_supplied
            && physical_distance < 0
            && live_options_.retransmit_flag
            && !packet.data.retransmitted;
        if (reordered) {
            result.receiver_reorder_distance_packets =
                static_cast<std::size_t>(
                    -static_cast<std::int64_t>(
                        physical_distance));
            note_reordered_packet(
                result.receiver_reorder_distance_packets,
                recovered_loss.remaining_ttl);
        }

        has_received_data_ = true;
        timer_scheduler_.on_data_received(now_microseconds);
        if (!context.filter_supplied && result.receiver_packet_accepted_unique
            && receive_loss_list_.has_fresh()) {
            receive_loss_list_.age_fresh();
        }
        if (!context.defer_feedback) {
            append_pending_loss_report(result.actions,
                result.actions.size + 1U < result.actions.values.size(),
                now_microseconds);
        }
        if (result.receiver_packet_accepted_unique
            && live_options_.retransmit_flag
            && !reordered) {
            note_ordered_packet();
        }
        update_loss_timer(now_microseconds);
        // Live and file mode use the control scheduler's 10 ms full-ACK
        // and packet-counted lite-ACK cadence. Unconfigured sessions retain
        // immediate acknowledgements for their synchronous flow.
        if (!context.defer_feedback
            && reliability_mode_ == ReliabilityMode::unconfigured) {
            result.actions.push(
                make_acknowledgement(now_microseconds));
        }
        return result;
    }

    if (!has_valid_control_payload_shape(packet.payload)) {
        result.error = Error::invalid_control_payload;
        return result;
    }

    switch (packet.control.type) {
    case ControlType::acknowledgement: {
        const auto decoded = decode_acknowledgement(packet);
        if (!decoded) {
            result.error = decoded.error;
            return result;
        }
        const auto first_before = send_buffer_.first_sequence();
        const auto first_position_before = send_buffer_.next_sequence_position()
            - send_buffer_.sequence_span();
        const auto buffered_before = send_buffer_.size();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
        const auto bytes_before = experimental_controller_
            ? send_buffer_.buffered_payload_bytes()
            : 0U;
#endif
        const auto in_flight_before = send_buffer_.packets_in_flight();
        const auto error = send_buffer_.acknowledge_submitted_before(
            decoded.acknowledgement.next_sequence);
        if (error != Error::none) {
            result.error = error;
            return result;
        }
        // The peer's number, except when the ACK ran ahead of a canonical
        // group original whose submission is still unreported: then it is
        // the prefix that was retired, and everything below treats the ACK
        // as covering exactly that.
        const SequenceNumber acknowledged =
            decoded.acknowledgement.next_sequence.distance_from(first_before)
                < 0
            ? decoded.acknowledgement.next_sequence
            : send_buffer_.first_sequence();
        const auto acknowledgement_progress =
            acknowledged.distance_from(first_before);
        // A peer ACK can be behind the reclaimed local head. Map the
        // validated (possibly submission-clamped) ACK into the member epoch.
        if (acknowledgement_progress >= 0) {
            validated_peer_ack_position_ =
                std::max(validated_peer_ack_position_,
                    first_position_before
                        + static_cast<std::uint32_t>(acknowledgement_progress));
        } else {
            const auto lag =
                static_cast<std::uint32_t>(-acknowledgement_progress);
            if (lag <= first_position_before) {
                validated_peer_ack_position_ = std::max(
                    validated_peer_ack_position_, first_position_before - lag);
            }
        }
        const bool acknowledgement_is_current = acknowledgement_progress >= 0;
        // A Full ACK can reopen a zero receive window while the peer is still
        // inside a locally retired File prefix. Order those updates by the
        // real cumulative peer ACK, independently of local ring reclamation.
        const bool current_file_window = file_retired_prefix_
            && acknowledged.distance_from(peer_acknowledged_sequence_) >= 0;
        if (acknowledged.distance_from(peer_acknowledged_sequence_) > 0) {
            peer_acknowledged_sequence_ = acknowledged;
        }
        if (file_retired_prefix_
            && acknowledged.distance_from(file_retired_prefix_->sequences.last)
                > 0)
            file_retired_prefix_.reset();
        if (compacted_group_gap_
            && acknowledged.distance_from(*compacted_group_gap_) > 0)
            compacted_group_gap_.reset();
        if (sensor_retired_prefix_.has_value()) {
            const auto boundary = acknowledged;
            if (boundary.distance_from(sensor_retired_prefix_->last) > 0) {
                sensor_retired_prefix_.reset();
                sensor_prefix_repeat_remaining_ = 0U;
            } else if (boundary.distance_from(sensor_retired_prefix_->first)
                > 0) {
                sensor_retired_prefix_->first = boundary;
                if (sensor_prefix_repeat_cursor_.distance_from(boundary) < 0)
                    sensor_prefix_repeat_cursor_ = boundary;
            }
        }
        if (is_sensor_profile_ && !send_buffer_.has_retained_drop()
            && !sensor_retired_prefix_.has_value()) {
            next_sensor_retirement_repeat_microseconds_ = 0U;
        }
        diagnostics::trace_ack(now_microseconds, acknowledged.value(),
            acknowledgement_progress, first_before.value(),
            send_buffer_.first_sequence().value(), buffered_before,
            send_buffer_.size(), in_flight_before,
            send_buffer_.packets_in_flight());
        // Ordinary Live blind recovery (for peers without periodic NAKs)
        // requires ACK progress to restart RTO. Keep filter-controlled recovery
        // and FileCC unchanged: a repeated ACK may cover a pending FEC gap.
        const bool live_blind_recovery =
            reliability_mode_ == ReliabilityMode::live
            && packet_filter_policy_.effective_arq_level()
                == PacketFilterArqLevel::always;
        if (acknowledgement_progress > 0
            || (acknowledgement_is_current && !live_blind_recovery)) {
            sender_retransmission_timer_.on_acknowledgement_received(
                now_microseconds, send_buffer_.packets_in_flight() != 0U);
        }
        if (decoded.acknowledgement.kind != AcknowledgementKind::lite) {
            const bool has_ack_number =
                decoded.acknowledgement.kind == AcknowledgementKind::full
                || decoded.acknowledgement.acknowledgement_number != 0U;
            const std::uint32_t ack_number =
                decoded.acknowledgement.acknowledgement_number;
            if (has_ack_number && ack_number >= 0x8000'0000U) {
                peer_uses_32bit_ack_numbers_ = true;
            }
            if (acknowledgement_is_current || current_file_window) {
                const bool newer_sequence =
                    !last_peer_window_sequence_.has_value()
                    || acknowledged.distance_from(*last_peer_window_sequence_)
                        > 0;
                const bool same_sequence =
                    last_peer_window_sequence_.has_value()
                    && *last_peer_window_sequence_ == acknowledged;
                const bool accept_window = newer_sequence
                    || (same_sequence
                        && (!has_ack_number
                            || !last_peer_window_ack_number_.has_value()
                            || is_newer_peer_ack_number(ack_number,
                                *last_peer_window_ack_number_,
                                peer_uses_32bit_ack_numbers_)));
                if (accept_window) {
                    result.peer_available_receive_buffer_packets =
                        decoded.acknowledgement
                            .available_receive_buffer_packets;
                    last_peer_window_sequence_ = acknowledged;
                    if (has_ack_number) {
                        last_peer_window_ack_number_ = ack_number;
                    }
                }
            }
            rtt_.observe_peer_estimate(
                decoded.acknowledgement.round_trip_time_microseconds,
                decoded.acknowledgement.round_trip_time_variance_microseconds,
                has_received_data_, now_microseconds);
            if (file_rate_controller_.has_value()) {
                file_rate_controller_->on_ack(acknowledged, now_microseconds,
                    decoded.acknowledgement.receive_rate_packets_per_second,
                    decoded.acknowledgement
                        .estimated_link_capacity_packets_per_second,
                    decoded.acknowledgement.round_trip_time_microseconds);
            }
            // The Internet Draft reserves ACKACK for Full ACKs and requires
            // Small ACKs to carry a zero type-specific field. Haivision's
            // deployed implementation numbers its 16-byte ACKs, however, and
            // expects those packets to participate in the ACK/ACKACK exchange.
            // A non-zero number therefore identifies that compatible legacy
            // variant without weakening standard Small-ACK emission.
            if (has_ack_number) {
                result.actions.push({
                    .kind = ReliabilityActionKind::acknowledgement_of_ack,
                    .acknowledgement_number = ack_number,
                });
            }
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
        if (experimental_feedback(
                extensions::ControllerEventKind::acknowledgement,
                now_microseconds,
                experimental_controller_
                    ? bytes_before - send_buffer_.buffered_payload_bytes()
                    : 0U)
            != Error::none) {
            fail(experimental_error_);
            return result;
        }
#endif
        break;
    }
    case ControlType::negative_acknowledgement: {
        receive_negative_acknowledgement(
            packet.payload, now_microseconds, result);
        if (!result)
            return result;
        break;
    }
    case ControlType::acknowledgement_of_ack: {
        if (!is_zero_word_payload(packet.payload)) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        const std::uint32_t acknowledgement_number =
            decode_ackack_number(packet);
        const auto confirmed = acknowledgement_tracker_.peek_confirmed(
            acknowledgement_number, now_microseconds);
        if (confirmed.has_value() && unconfirmed_zero_window_
            && confirmed->zero_window_generation == zero_window_generation_
            && confirmed->advertised_receive_window_packets > 0U) {
            unconfirmed_zero_window_ = false;
        }
        // Full-ACK numbers only grow, so a later number is the newer ACK.
        if (confirmed.has_value()
            && (!confirmed_full_acknowledgement_.has_value()
                || static_cast<std::int32_t>(acknowledgement_number
                       - confirmed_full_acknowledgement_
                           ->acknowledgement_number)
                    > 0)) {
            confirmed_full_acknowledgement_ = {
                .acknowledgement_number = acknowledgement_number,
                .advertised_window =
                    confirmed->advertised_receive_window_packets,
                .acknowledged_sequence =
                    SequenceNumber {confirmed->acknowledged_sequence},
            };
        }
        // Number 0 is never emitted here, so the tracker yields no sample;
        // a peer echoing it is still a well-formed ACKACK.
        const auto sample = acknowledgement_tracker_.acknowledge(
            acknowledgement_number, now_microseconds);
        if (sample.has_value()) {
            rtt_.observe(*sample, now_microseconds);
            update_loss_timer(now_microseconds);
        }
        break;
    }
    case ControlType::drop_request: {
        const auto decoded = decode_drop_request(packet);
        if (!decoded) {
            result.error = decoded.error;
            return result;
        }
        if (is_sensor_profile_
            && decoded.request.sequences.first
                != decoded.request.sequences.last) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        // Keep every endpoint and the inclusive span within a quarter of the
        // sequence space. A peer may abandon more than our storage window
        // (queued TTL expiry or a group skip), but not an ambiguous epoch.
        const auto span = decoded.request.sequences.last.distance_from(
            decoded.request.sequences.first);
        const auto boundary = receive_buffer_.next_ack_sequence();
        const auto first_distance =
            decoded.request.sequences.first.distance_from(boundary);
        const auto last_distance =
            decoded.request.sequences.last.distance_from(boundary);
        if (span < 0 || span >= maximum_peer_drop_distance
            || first_distance < -maximum_peer_drop_distance
            || first_distance > maximum_peer_drop_distance
            || last_distance < -maximum_peer_drop_distance
            || last_distance > maximum_peer_drop_distance) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        if (reliability_mode_ == ReliabilityMode::file && !message_api_) {
            // Lossless File byte streams have no message boundaries: dropping
            // unreceived in-window bytes would either silently corrupt the
            // stream or stall reads forever in NAK retries, whereas stale,
            // out-of-window, or already-received ranges are harmless.
            const SequenceNumber floor =
                receive_buffer_.first_stored_sequence();
            const auto window =
                static_cast<std::int32_t>(receive_buffer_.capacity());
            const std::int32_t first_offset =
                decoded.request.sequences.first.distance_from(floor);
            const std::int32_t last_offset =
                decoded.request.sequences.last.distance_from(floor);
            if (last_offset < 0 || first_offset >= window) {
                return result;
            }
            const auto begin_offset = static_cast<std::uint32_t>(
                std::max<std::int32_t>(first_offset, 0));
            const auto end_offset = static_cast<std::uint32_t>(
                std::min<std::int32_t>(last_offset, window - 1));
            for (std::uint32_t offset = begin_offset; offset <= end_offset;
                ++offset) {
                if (!receive_buffer_.contains_data(floor.advanced(offset))) {
                    result.error = Error::unrecoverable_peer_drop;
                    return result;
                }
            }
            return result;
        }
        // DROPREQ can overtake an original datagram. Keep that datagram's
        // receive window open until the control packet's TSBPD deadline, but
        // retain the peer's range so a final gap can advance without needing
        // a later complete message to provide a local playout deadline.
        const bool defer_drop = live_options_.receive_tsbpd
            && live_options_.too_late_packet_drop && tsbpd_clock_.has_value();
        const std::uint64_t control_deadline = defer_drop
            ? tsbpd_clock_->control_delivery_time(packet.control.timestamp)
            : 0U;
        const std::uint64_t maximum_grace =
            static_cast<std::uint64_t>(live_options_.receive_delay_milliseconds)
            * 1'000U;
        const std::uint64_t latest_deadline = now_microseconds
                > std::numeric_limits<std::uint64_t>::max() - maximum_grace
            ? std::numeric_limits<std::uint64_t>::max()
            : now_microseconds + maximum_grace;
        const std::uint64_t deadline =
            std::min(control_deadline, latest_deadline);
        // A DROPREQ is not authenticated and the peer may abandon sequences
        // it never put on the wire. Apply it only up to the highest DATA
        // sequence observed on the wire (the peer's send horizon); the rest
        // becomes a pending skip that is applied as soon as later DATA proves
        // the peer advanced that far.
        // Advancing the acknowledgement or the receive window past observed
        // data would ACK sequences the peer never sent (a reference sender
        // breaks the connection on that) and would discard every genuine
        // packet below the forged range as a duplicate.
        const SequenceRange requested = decoded.request.sequences;
        std::optional<SequenceRange> effective;
        std::optional<SequenceRange> remainder;
        if (requested.last.distance_from(peer_send_horizon_) <= 0) {
            effective = requested;
        } else if (requested.first.distance_from(peer_send_horizon_) <= 0) {
            effective = SequenceRange {
                .first = requested.first,
                .last = peer_send_horizon_,
            };
            remainder = SequenceRange {
                .first = peer_send_horizon_.next(),
                .last = requested.last,
            };
        } else {
            remainder = requested;
        }
        if (effective.has_value()) {
            const Error error = apply_peer_drop_range(*effective,
                decoded.request.message_number, defer_drop, deadline,
                now_microseconds, result);
            if (error != Error::none) {
                fail(error);
                return result;
            }
        }
        if (remainder.has_value()
            && remainder->first.distance_from(
                   receive_buffer_.first_stored_sequence())
                < maximum_peer_drop_remainder_horizon()) {
            // The message number names the request's first sequence. Once
            // the observed part has been applied it has served its purpose.
            remember_peer_drop_remainder(*remainder, deadline,
                effective.has_value() ? 0U : decoded.request.message_number);
        }
        update_loss_timer(now_microseconds);
        if (is_sensor_profile_) {
            // Re-ACK duplicate DROPREQs as well. This closes the retirement
            // cycle when the previous cumulative ACK was the lost packet.
            result.actions.push(make_acknowledgement(
                now_microseconds, AcknowledgementKind::lite));
        }
        break;
    }
    case ControlType::keepalive:
        if (!is_zero_word_payload(packet.payload)) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        observe_tsbpd_drift(packet.control.timestamp, now_microseconds, false);
        return result;
    case ControlType::congestion_warning:
    case ControlType::shutdown:
    case ControlType::peer_error:
        if (!is_zero_word_payload(packet.payload)) {
            result.error = Error::invalid_control_payload;
            return result;
        }
        break;
    default:
        result.error = Error::unsupported;
        return result;
    }
    // Control traffic can suppress keepalives for an entire timestamp wrap.
    // Its local arrival maintains the DATA epoch without sampling clock drift.
    if (tsbpd_clock_)
        tsbpd_clock_->observe_idle_arrival(now_microseconds);
    return result;
}

void ReliabilitySession::observe_tsbpd_drift(PacketTimestamp timestamp,
    std::uint64_t arrival_microseconds, bool advance_epoch) noexcept
{
    if (!tsbpd_clock_.has_value()) {
        return;
    }
    if (!drift_tracer_enabled_) {
        // Without the tracer a control still has to keep the idle epoch
        // moving, or the first DATA after a long silence unwraps wrongly.
        if (!advance_epoch)
            tsbpd_clock_->observe_idle_arrival(arrival_microseconds);
        return;
    }
    const auto drift = tsbpd_clock_->observe_arrival(
        timestamp, arrival_microseconds, advance_epoch);
    if (drift.window_complete
        && drift.correction_microseconds != 0) {
        ++drift_correction_count_;
        total_drift_correction_microseconds_ +=
            drift.correction_microseconds;
    }
}

ReliabilityActions ReliabilitySession::drop_too_late_sender(
    std::uint64_t now_microseconds,
    std::uint32_t threshold_microseconds) noexcept
{
    ReliabilityActions actions;
    if (threshold_microseconds == 0U
        || now_microseconds <= threshold_microseconds) {
        return actions;
    }
    const std::uint64_t first_pos_before =
        send_buffer_.next_sequence_position() - send_buffer_.sequence_span();
    const auto dropped = send_buffer_.drop_messages_older_than(
        now_microseconds - threshold_microseconds, now_microseconds);
    if (dropped) {
        const std::uint64_t first_pos_after =
            send_buffer_.next_sequence_position()
            - send_buffer_.sequence_span();
        record_sender_dropped_range(first_pos_before, first_pos_after);
        prune_peer_window_sequence();
        actions.push({
            .kind = ReliabilityActionKind::drop_request,
            .drop = {
                .message_number = dropped.first_message_number,
                .sequences = dropped.sequences,
            },
            .sender_drop_reason =
                SenderDropReason::too_late_packet_drop,
            .dropped_packets = dropped.packets,
            .dropped_bytes = dropped.bytes,
        });
    }
    if (send_buffer_.packets_in_flight() == 0U) {
        sender_retransmission_timer_.on_no_packets_in_flight();
    }
    return actions;
}

ReliabilityActions ReliabilitySession::drop_too_late_sender(
    std::uint64_t now_microseconds) noexcept
{
    return drop_too_late_sender(now_microseconds,
        sender_drop_threshold_microseconds_);
}

ReliabilityActions ReliabilitySession::drop_expired_sender_message(
    std::uint64_t now_microseconds) noexcept
{
    ReliabilityActions actions;
    const SequenceNumber first_seq_before = send_buffer_.first_sequence();
    const std::uint64_t first_pos_before =
        send_buffer_.next_sequence_position() - send_buffer_.sequence_span();
    const auto dropped =
        send_buffer_.drop_expired_message(now_microseconds);
    if (dropped) {
        const auto offset =
            dropped.sequences.first.distance_from(first_seq_before);
        if (offset >= 0 && dropped.packets != 0U) {
            const std::uint64_t drop_start =
                first_pos_before + static_cast<std::uint64_t>(offset);
            record_sender_dropped_range(drop_start,
                drop_start + static_cast<std::uint64_t>(dropped.packets));
        }
        const bool sensor_profile = is_sensor_profile_;
        actions.push({
            .kind = ReliabilityActionKind::drop_request,
            .drop =
                {
                    .message_number =
                        sensor_profile ? 0U : dropped.first_message_number,
                    .sequences = dropped.sequences,
                },
            .sender_drop_reason = SenderDropReason::message_ttl,
            .dropped_packets = dropped.packets,
            .dropped_bytes = dropped.bytes,
        });
        if (sensor_profile
            && next_sensor_retirement_repeat_microseconds_ == 0U) {
            next_sensor_retirement_repeat_microseconds_ = now_microseconds
                + sensor_retirement_repeat_interval_microseconds;
        }
    }
    compact_file_retired_prefix();
    compact_sensor_retired_prefix();
    if (send_buffer_.packets_in_flight() == 0U) {
        sender_retransmission_timer_.on_no_packets_in_flight();
    }
    return actions;
}

std::optional<std::uint64_t>
ReliabilitySession::next_sender_retirement_deadline() const noexcept
{
    std::optional<std::uint64_t> deadline =
        send_buffer_.next_expiration_microseconds();
    if (deadline.has_value()
        && *deadline < (std::numeric_limits<std::uint64_t>::max)()) {
        *deadline += 1U;
    }
    if (is_sensor_profile_
        && (send_buffer_.has_retained_drop()
            || sensor_retired_prefix_.has_value())
        && next_sensor_retirement_repeat_microseconds_ != 0U
        && (!deadline.has_value()
            || next_sensor_retirement_repeat_microseconds_ < *deadline)) {
        deadline = next_sensor_retirement_repeat_microseconds_;
    }
    return deadline;
}

ReliabilityActions ReliabilitySession::take_pending_drop_requests() noexcept
{
    ReliabilityActions actions;
    append_pending_drop_requests(actions);
    return actions;
}

void ReliabilitySession::enable_tsbpd(
    std::uint64_t handshake_arrival_microseconds,
    PacketTimestamp handshake_timestamp,
    std::uint32_t delay_microseconds) noexcept
{
    tsbpd_clock_.emplace(handshake_arrival_microseconds,
        handshake_timestamp, delay_microseconds);
}

void ReliabilitySession::observe_idle_control_arrival(
    std::uint64_t now_microseconds) noexcept
{
    if (tsbpd_clock_.has_value()) {
        tsbpd_clock_->observe_idle_arrival(now_microseconds);
    }
}

namespace {
struct StreamDueContext {
    TsbpdClock* clock;
    std::uint64_t now_microseconds;
};
bool stream_packet_due(PacketTimestamp timestamp, void* context) noexcept
{
    auto& due = *static_cast<StreamDueContext*>(context);
    return due.clock->ready(timestamp, due.now_microseconds);
}
} // namespace

bool ReliabilitySession::stream_ready_at(
    std::uint64_t now_microseconds) noexcept
{
    const auto timestamp = receive_buffer_.next_message_timestamp();
    if (!timestamp.has_value()) {
        return false;
    }
    return !tsbpd_clock_.has_value()
        || tsbpd_clock_->ready(*timestamp, now_microseconds);
}

ReceivedMessageResult ReliabilitySession::pop_stream_at(
    std::span<std::byte> destination, std::uint64_t now_microseconds) noexcept
{
    if (!tsbpd_clock_.has_value()) {
        return receive_buffer_.pop_stream(destination);
    }
    StreamDueContext context {
        .clock = &*tsbpd_clock_,
        .now_microseconds = now_microseconds,
    };
    auto result =
        receive_buffer_.pop_stream(destination, stream_packet_due, &context);
    if (result) {
        result.delivery_time_microseconds =
            tsbpd_clock_->delivery_time(result.timestamp);
    }
    return result;
}

ReceivedMessageResult ReliabilitySession::pop_message_at(
    std::span<std::byte> destination, std::uint64_t now_microseconds,
    ShortMessageBuffer short_buffer) noexcept
{
    std::optional<std::uint64_t> delivery;
    if (tsbpd_clock_.has_value()) {
        const auto timestamp = receive_buffer_.next_message_timestamp();
        if (!timestamp.has_value()) {
            return {.error = Error::would_block};
        }
        // This clock read is the timed pop's linearization point. A group
        // member may change the shared clock after it; preserve the deadline
        // that actually authorized this message rather than reading it again.
        delivery = tsbpd_clock_->delivery_time(*timestamp);
        if (now_microseconds < *delivery) {
            return {.error = Error::would_block};
        }
    }
    auto result = is_sensor_profile_
        ? receive_buffer_.pop_message_unordered(destination, short_buffer)
        : receive_buffer_.pop_message(destination, short_buffer);
    if (result) {
        result.delivery_time_microseconds = delivery;
    }
    return result;
}

Error ReliabilitySession::discard_received_before(
    SequenceNumber next_sequence,
    std::uint64_t now_microseconds) noexcept
{
    const SequenceNumber first =
        receive_buffer_.first_stored_sequence();
    const std::int32_t distance =
        next_sequence.distance_from(first);
    if (distance <= 0) {
        return Error::none;
    }
    const Error error =
        receive_buffer_.discard_before(next_sequence);
    if (error != Error::none) {
        return error;
    }
    const SequenceNumber last = next_sequence.advanced(
        SequenceNumber::mask);
    pending_peer_drops_.prune_before(next_sequence);
    if (peer_drop_remainder_.has_value()) {
        if (peer_drop_remainder_->sequences.last.distance_from(next_sequence)
            < 0) {
            peer_drop_remainder_.reset();
        } else if (peer_drop_remainder_->sequences.first.distance_from(
                       next_sequence)
            < 0) {
            peer_drop_remainder_->sequences.first = next_sequence;
            peer_drop_remainder_->message_number = 0U;
        }
    }
    receive_loss_list_.remove_through(last);
    filter_loss_list_.remove_through(last);
    if (last.distance_from(highest_received_sequence_) > 0) {
        highest_received_sequence_ = last;
    }
    if (last.distance_from(peer_send_horizon_) > 0) {
        peer_send_horizon_ = last;
    }
    timer_scheduler_.on_receive_buffer_released(
        now_microseconds);
    update_loss_timer(now_microseconds);
    return Error::none;
}

bool ReliabilitySession::message_ready_at(
    std::uint64_t now_microseconds) noexcept
{
    const auto message = receive_buffer_.first_complete_message();
    if (!message.has_value()
        || (!is_sensor_profile_
            && message->first_sequence
                != receive_buffer_.first_stored_sequence())) {
        return false;
    }
    if (!tsbpd_clock_.has_value()) {
        return true;
    }
    return tsbpd_clock_->ready(message->timestamp, now_microseconds);
}

std::optional<std::uint64_t>
ReliabilitySession::next_receive_delivery_time() noexcept
{
    if (!tsbpd_clock_.has_value()) {
        return std::nullopt;
    }
    auto next_delivery = pending_peer_drops_.next_deadline();
    const auto message = first_deliverable_unit();
    if (!message.has_value()) {
        return next_delivery;
    }
    if (message->first_sequence != receive_buffer_.first_stored_sequence()
        && !live_options_.too_late_packet_drop) {
        return next_delivery;
    }
    const auto message_delivery =
        tsbpd_clock_->delivery_time(message->timestamp);
    return std::min(message_delivery, next_delivery.value_or(message_delivery));
}

std::optional<BufferedMessageInfo>
ReliabilitySession::first_deliverable_unit() const noexcept
{
    // The message API delivers and drops whole messages; the stream API
    // delivers bytes packet by packet, so a loss inside a chunk must not hold
    // the chunk's later packets back or drop them along with the gap.
    return message_api_ ? receive_buffer_.first_complete_message()
                        : receive_buffer_.first_buffered_packet();
}

Error ReliabilitySession::apply_peer_drop_range(SequenceRange range,
    std::uint32_t message_number, bool defer_drop, std::uint64_t deadline,
    std::uint64_t now_microseconds, ReliabilityProcessResult& result) noexcept
{
    const bool existing = defer_drop && pending_peer_drops_.contains(range);
    const bool inside_window =
        range.last.distance_from(receive_buffer_.first_stored_sequence()) >= 0;
    // Refuse a new grace entry before advancing the timestamp clock or
    // ACK/loss state. Duplicates keep their original deadline even when
    // the preallocated queue is full. Timer expiry makes room for retry.
    if (defer_drop && !existing && inside_window
        && pending_peer_drops_.full()) {
        return Error::would_block;
    }
    if (defer_drop && now_microseconds < deadline && inside_window) {
        if (!existing) {
            if (!pending_peer_drops_.insert_pending(
                    {range, deadline, message_number}))
                return Error::would_block;
        }
        if (receive_buffer_.acknowledge_peer_drop_range(range)) {
            result.actions.push(make_acknowledgement(now_microseconds));
        }
    } else {
        std::size_t newly_dropped = 0U;
        const auto ack_before = receive_buffer_.next_ack_sequence();
        const Error error = receive_buffer_.drop_range_impl(range,
            message_number, &newly_dropped,
            message_api_ ? ReceiveBuffer::DropPreservation::complete_messages
                         : ReceiveBuffer::DropPreservation::received_packets);
        if (error != Error::none) {
            return error;
        }
        result.receiver_drop_packets += newly_dropped;
        if (receive_buffer_.next_ack_sequence() != ack_before)
            timer_scheduler_.on_receive_buffer_released(now_microseconds,
                reliability_mode_ == ReliabilityMode::file && message_api_);
    }
    // Retire losses in the applied range, including any identified prefix.
    if (!receive_loss_list_.remove_range(range)
        || !filter_loss_list_.remove_range(range)) {
        return Error::buffer_too_small;
    }
    if (member_receive_horizon_.has_value()
        && range.last.distance_from(*member_receive_horizon_) > 0) {
        member_receive_horizon_ = range.last;
    }
    // Both immediately effective requests and observed remainders retire
    // this contiguous prefix from future DATA gap detection.
    if (range.last.distance_from(highest_received_sequence_) > 0
        && range.first.distance_from(highest_received_sequence_.next()) <= 0) {
        highest_received_sequence_ = range.last;
    }
    return Error::none;
}

std::int32_t
ReliabilitySession::maximum_peer_drop_remainder_horizon() const noexcept
{
    return static_cast<std::int32_t>(std::min<std::size_t>(
        std::max<std::size_t>(receive_buffer_.capacity() * 4U, 64U),
        static_cast<std::size_t>(maximum_peer_drop_distance)));
}

void ReliabilitySession::remember_peer_drop_remainder(SequenceRange remainder,
    std::uint64_t deadline, std::uint32_t message_number) noexcept
{
    if (peer_drop_remainder_.has_value()) {
        auto& pending = peer_drop_remainder_->sequences;
        const bool overlaps_or_adjacent =
            remainder.first.distance_from(pending.last.next()) <= 0
            && remainder.last.next().distance_from(pending.first) >= 0;
        if (overlaps_or_adjacent) {
            if (remainder.first.distance_from(pending.first) < 0) {
                pending.first = remainder.first;
                peer_drop_remainder_->message_number = message_number;
            } else if (remainder.first == pending.first
                && message_number != 0U) {
                peer_drop_remainder_->message_number = message_number;
            }
            if (remainder.last.distance_from(pending.last) > 0) {
                pending.last = remainder.last;
            }
            peer_drop_remainder_->deadline_microseconds = deadline;
            return;
        }
    }
    // Unrelated ranges: the newest request describes the peer's current
    // send position. An older, disjoint remainder is recovered through the
    // ordinary NAK -> DROPREQ exchange instead.
    peer_drop_remainder_ =
        PendingPeerDrop {remainder, deadline, message_number};
}

Error ReliabilitySession::apply_peer_drop_remainder(SequenceNumber observed,
    std::uint64_t now_microseconds, ReliabilityProcessResult& result) noexcept
{
    if (!peer_drop_remainder_.has_value()) {
        return Error::none;
    }
    const SequenceRange pending = peer_drop_remainder_->sequences;
    if (pending.first.distance_from(observed) > 0) {
        return Error::none;
    }
    const std::uint64_t deadline = peer_drop_remainder_->deadline_microseconds;
    const SequenceRange effective {
        .first = pending.first,
        .last =
            pending.last.distance_from(observed) <= 0 ? pending.last : observed,
    };
    const bool defer_drop = live_options_.receive_tsbpd
        && live_options_.too_late_packet_drop && tsbpd_clock_.has_value();
    const Error error =
        apply_peer_drop_range(effective, peer_drop_remainder_->message_number,
            defer_drop, deadline, now_microseconds, result);
    if (error != Error::none) {
        return error;
    }
    // Commit consumption only after the skip succeeds. Backpressure must
    // leave the complete remainder available for a later DATA retry.
    if (pending.last.distance_from(effective.last) > 0) {
        peer_drop_remainder_->sequences.first = effective.last.next();
        peer_drop_remainder_->message_number = 0U;
    } else {
        peer_drop_remainder_.reset();
    }
    return Error::none;
}

ReliabilityProcessResult ReliabilitySession::drop_too_late_receiver(
    std::uint64_t now_microseconds) noexcept
{
    return drop_too_late_receiver_impl(now_microseconds, nullptr, nullptr);
}

ReliabilityProcessResult ReliabilitySession::drop_too_late_receiver_impl(
    std::uint64_t now_microseconds, std::size_t* ranges_inspected,
    std::size_t* timestamp_slots_inspected) noexcept
{
    ReliabilityProcessResult result;
    if (!tsbpd_clock_.has_value() || !live_options_.receive_tsbpd
        || !live_options_.too_late_packet_drop) {
        return result;
    }

    bool peer_released = false;
    // Queue admission and deadline lookup do not walk or shift survivors.
    // Limit both deadline retirement and stale-entry inspection per call.
    // Due entries are selected first so unrelated future grace cannot starve them.
    constexpr std::size_t maximum_ranges = 64;
    receive_buffer_.defer_drop_timestamp_refresh_ = true;
    for (std::size_t work = 0;
        work < maximum_ranges && !pending_peer_drops_.empty(); ++work) {
        if (ranges_inspected != nullptr)
            ++*ranges_inspected;
        auto index = pending_peer_drops_.first_due();
        if (now_microseconds
            < pending_peer_drops_.at(index).deadline_microseconds) {
            index = pending_peer_drops_.next_to_inspect();
            if (index == detail::PeerDropQueue::none)
                continue;
            if (pending_peer_drops_.at(index).sequences.last.distance_from(
                    receive_buffer_.first_stored_sequence())
                >= 0)
                continue;
        }
        auto pending = pending_peer_drops_.at(index);
        if (pending.sequences.last.distance_from(
                receive_buffer_.first_stored_sequence())
            < 0) {
            pending_peer_drops_.erase(index);
            continue;
        }
        std::size_t newly_dropped = 0U;
        const Error error = receive_buffer_.drop_range_impl(pending.sequences,
            pending.message_number, &newly_dropped,
            message_api_ ? ReceiveBuffer::DropPreservation::complete_messages
                         : ReceiveBuffer::DropPreservation::received_packets);
        if (error != Error::none) {
            result.error = error;
            break;
        }
        if (!receive_loss_list_.remove_range(pending.sequences)
            || !filter_loss_list_.remove_range(pending.sequences)) {
            result.error = Error::buffer_too_small;
            break;
        }
        result.receiver_drop_packets += newly_dropped;
        peer_released |= newly_dropped != 0U;
        pending_peer_drops_.erase(index);
    }
    receive_buffer_.defer_drop_timestamp_refresh_ = false;
    if (receive_buffer_.drop_timestamp_refresh_pending_) {
        receive_buffer_.refresh_buffered_timestamp_bounds(
            timestamp_slots_inspected);
        receive_buffer_.drop_timestamp_refresh_pending_ = false;
    }
    if (result.error != Error::none) {
        return result;
    }

    const auto message = first_deliverable_unit();
    if (!message.has_value()
        || message->first_sequence == receive_buffer_.first_stored_sequence()
        || !tsbpd_clock_->ready(message->timestamp, now_microseconds)) {
        if (peer_released) {
            timer_scheduler_.on_receive_buffer_released(now_microseconds);
            update_loss_timer(now_microseconds);
            result.actions.push(make_acknowledgement(now_microseconds));
        }
        return result;
    }

    const SequenceNumber first = receive_buffer_.first_stored_sequence();
    const SequenceNumber last =
        message->first_sequence.advanced(SequenceNumber::mask);
    std::size_t newly_dropped = 0U;
    const Error error = receive_buffer_.drop_range(
        {.first = first, .last = last}, 0, &newly_dropped);
    if (error != Error::none) {
        result.error = error;
        return result;
    }
    result.receiver_drop_packets += newly_dropped;
    receive_loss_list_.remove_through(last);
    filter_loss_list_.remove_through(last);
    timer_scheduler_.on_receive_buffer_released(now_microseconds);
    update_loss_timer(now_microseconds);
    result.actions.push(make_acknowledgement(now_microseconds));
    return result;
}

ReliabilityProcessResult ReliabilitySession::expire_sensor_receive_gaps(
    std::uint64_t now_microseconds) noexcept
{
    ReliabilityProcessResult result;
    if (!is_sensor_profile_) {
        return result;
    }

    auto cursor = receive_buffer_.first_stored_sequence();
    auto remaining = receive_buffer_.capacity();
    while (const auto sequence = receive_buffer_.next_expired_gap(
               now_microseconds, cursor, remaining)) {
        std::size_t dropped = 0U;
        const Error error = receive_buffer_.drop_range(
            {.first = *sequence, .last = *sequence}, 0U, &dropped);
        if (error != Error::none) {
            result.error = error;
            return result;
        }
        result.receiver_drop_packets += dropped;
        (void)receive_loss_list_.remove(*sequence);
        (void)filter_loss_list_.remove(*sequence);
    }
    if (result.receiver_drop_packets == 0U) {
        return result;
    }

    timer_scheduler_.on_receive_buffer_released(now_microseconds);
    update_loss_timer(now_microseconds);
    result.actions.push(
        make_acknowledgement(now_microseconds, AcknowledgementKind::lite));
    return result;
}

std::optional<std::uint64_t>
ReliabilitySession::next_sensor_receive_gap_deadline() const noexcept
{
    return is_sensor_profile_ ? receive_buffer_.next_gap_deadline()
                              : std::nullopt;
}

ReliabilityProcessResult
ReliabilitySession::report_filter_losses(
    std::span<const SequenceRange> losses,
    std::uint64_t now_microseconds) noexcept
{
    ReliabilityProcessResult result;
    if (losses.empty()
        || packet_filter_policy_.effective_arq_level()
            != PacketFilterArqLevel::on_request) {
        return result;
    }

    // Validate the complete batch before changing any loss state. Bound the
    // scratch clear/scan to reported receive-window offsets. Stale bitmap
    // values outside these bounds are never read on this call.
    const SequenceNumber floor = receive_buffer_.first_stored_sequence();
    const auto capacity = receive_buffer_.capacity();
    std::size_t scan_begin = capacity;
    std::size_t scan_end = 0U;
    for (const auto& loss : losses) {
        if (loss.last.distance_from(loss.first) < 0) {
            return {.error = Error::invalid_control_payload};
        }
        const auto first = loss.first.distance_from(floor);
        const auto last = loss.last.distance_from(floor);
        if (last < 0 || first >= static_cast<std::int32_t>(capacity)) {
            continue;
        }
        scan_begin =
            std::min(scan_begin, static_cast<std::size_t>(std::max(first, 0)));
        scan_end = std::max(scan_end,
            static_cast<std::size_t>(
                std::min(last, static_cast<std::int32_t>(capacity - 1U)))
                + 1U);
    }
    if (scan_begin < scan_end) {
        std::fill(filter_loss_bitmap_.begin()
                + static_cast<std::ptrdiff_t>(scan_begin),
            filter_loss_bitmap_.begin() + static_cast<std::ptrdiff_t>(scan_end),
            std::uint8_t {0});
    }
    for (const auto& loss : losses) {
        const auto first = loss.first.distance_from(floor);
        const auto last = loss.last.distance_from(floor);
        if (last < 0 || first >= static_cast<std::int32_t>(capacity)) {
            continue;
        }
        const auto begin = static_cast<std::size_t>(std::max(first, 0));
        const auto end = static_cast<std::size_t>(
            std::min(last, static_cast<std::int32_t>(capacity - 1U)));
        for (std::size_t offset = begin; offset <= end; ++offset) {
            filter_loss_bitmap_[offset] = 1U;
        }
    }
    filter_loss_list_.remove_through(floor.advanced(SequenceNumber::mask));
    filter_loss_ranges_.clear();
    bool in_range = false;
    for (std::size_t offset = scan_begin; offset < scan_end; ++offset) {
        const auto sequence =
            floor.advanced(static_cast<std::uint32_t>(offset));
        const bool missing = filter_loss_bitmap_[offset] != 0U
            && !receive_buffer_.is_settled(sequence)
            && !filter_loss_list_.contains(sequence);
        if (missing && !in_range) {
            filter_loss_ranges_.push_back({sequence, sequence});
        } else if (missing) {
            filter_loss_ranges_.back().last = sequence;
        }
        in_range = missing;
        if (missing) {
            ++result.receiver_filter_loss_packets;
        }
    }
    if (!filter_loss_list_.insert_sorted_batch(filter_loss_ranges_, 0U)) {
        return {.error = Error::buffer_too_small};
    }
    append_pending_loss_report(result.actions, true, now_microseconds);
    update_loss_timer(now_microseconds);
    return result;
}

ReliabilityProcessResult ReliabilitySession::service_pending_naks(
    std::uint64_t now_microseconds) noexcept
{
    ReliabilityProcessResult result;
    const auto floor = send_buffer_.first_sequence();
    std::size_t kept = 0;
    for (std::size_t i = 0; i < pending_nak_count_; ++i) {
        auto range = pending_naks_[i];
        if (range.last.distance_from(floor) < 0)
            continue;
        if (range.first.distance_from(floor) < 0)
            range.first = floor;
        pending_naks_[kept++] = range;
    }
    pending_nak_count_ = kept;
    const SequenceNumber removed_sentinel =
        floor.advanced(SequenceNumber::mask);
    const std::uint64_t minimum_repeat = efficient_retransmission_
            && (peer_periodic_nak_ || live_options_.peer_periodic_nak
                || live_options_.periodic_nak)
        ? rtt_.smoothed_microseconds()
        : 0U;
    std::size_t alive = pending_nak_count_;
    const auto compact_removed = [&]() noexcept {
        if (alive == pending_nak_count_) {
            return;
        }
        std::size_t write = 0;
        for (std::size_t i = 0; i < pending_nak_count_; ++i) {
            if (pending_naks_[i].last.distance_from(floor) >= 0) {
                pending_naks_[write++] = pending_naks_[i];
            }
        }
        pending_nak_count_ = write;
    };
    std::size_t index = 0;
    if (alive != 0U && pending_nak_cursor_.distance_from(floor) >= 0) {
        const auto cursor_offset = pending_nak_cursor_.distance_from(floor);
        std::size_t low = 0;
        std::size_t high = pending_nak_count_;
        while (low < high) {
            const std::size_t mid = low + (high - low) / 2U;
            if (pending_naks_[mid].last.distance_from(floor) < cursor_offset) {
                low = mid + 1U;
            } else {
                high = mid;
            }
        }
        index = low == pending_nak_count_ ? 0U : low;
    }
    std::size_t budget = 256;
    while (budget != 0U && alive != 0U) {
        while (pending_naks_[index].last.distance_from(floor) < 0) {
            index = index + 1U == pending_nak_count_ ? 0U : index + 1U;
        }
        auto range = pending_naks_[index];
        auto begin = range.first;
        if (pending_nak_cursor_.distance_from(range.first) > 0
            && range.last.distance_from(pending_nak_cursor_) >= 0)
            begin = pending_nak_cursor_;
        const auto count = std::min(budget,
            static_cast<std::size_t>(range.last.distance_from(begin)) + 1U);
        const auto end = begin.advanced(static_cast<std::uint32_t>(count - 1U));
        std::size_t packets = 0, bytes = 0;
        const auto error = send_buffer_.request_retransmission(
            {begin, end}, &packets, &bytes, now_microseconds, minimum_repeat);
        if (error != Error::none) {
            compact_removed();
            result.error = error;
            return result;
        }
        result.sender_loss_packets += packets;
        result.sender_loss_bytes += bytes;
        budget -= count;
        pending_nak_cursor_ = end.next();
        // Keep both unprocessed pieces when a new report extends a partially
        // serviced range backwards. This must not starve its remaining tail.
        if (begin != range.first) {
            const SequenceNumber trimmed_last =
                begin.advanced(SequenceNumber::mask);
            pending_naks_[index].last = trimmed_last;
            if (end != range.last) {
                if (pending_nak_count_ == pending_naks_.size()) {
                    compact_removed();
                    for (index = 0; index < pending_nak_count_; ++index) {
                        if (pending_naks_[index].last == trimmed_last) {
                            break;
                        }
                    }
                }
                for (auto i = pending_nak_count_; i > index + 1U; --i)
                    pending_naks_[i] = pending_naks_[i - 1U];
                pending_naks_[index + 1U] = {end.next(), range.last};
                ++pending_nak_count_;
                ++alive;
            } else {
                index = index + 1U == pending_nak_count_ ? 0U : index + 1U;
            }
        } else if (end != range.last) {
            pending_naks_[index].first = end.next();
        } else {
            pending_naks_[index].last = removed_sentinel;
            --alive;
            index = index + 1U == pending_nak_count_ ? 0U : index + 1U;
        }
    }
    compact_removed();
    append_pending_drop_requests(result.actions);
    return result;
}

ReliabilityActions ReliabilitySession::poll_timers(
    std::uint64_t now_microseconds) noexcept
{
    ReliabilityActions actions;
    if (is_sensor_profile_
        && (send_buffer_.has_retained_drop()
            || sensor_retired_prefix_.has_value())
        && next_sensor_retirement_repeat_microseconds_ != 0U
        && now_microseconds >= next_sensor_retirement_repeat_microseconds_) {
        if (sensor_retired_prefix_.has_value()) {
            // Bound each timer's extra feedback to 32 controls, emitted in
            // the ordinary four-action batches and runtime send budget.
            sensor_prefix_repeat_remaining_ = std::min<std::size_t>(32U,
                static_cast<std::size_t>(
                    sensor_retired_prefix_->last.distance_from(
                        sensor_retired_prefix_->first))
                    + 1U);
        }
        (void)send_buffer_.queue_retained_drop_requests();
        next_sensor_retirement_repeat_microseconds_ =
            now_microseconds + sensor_retirement_repeat_interval_microseconds;
    }
    const auto due = timer_scheduler_.poll(
        now_microseconds, should_retry_full_acknowledgement(now_microseconds));
    const std::size_t reserved_for_timers =
        std::min(due.size, actions.values.size());
    append_pending_loss_report(actions,
        actions.size + reserved_for_timers < actions.values.size(),
        now_microseconds);
    for (std::size_t index = 0; index < due.size; ++index) {
        if (actions.size == actions.values.size()) {
            break;
        }
        switch (due.values[index]) {
        case TimerActionKind::full_acknowledgement:
            actions.push(make_acknowledgement(now_microseconds));
            break;
        case TimerActionKind::lite_acknowledgement:
            actions.push(make_acknowledgement(
                now_microseconds, AcknowledgementKind::lite));
            break;
        case TimerActionKind::periodic_loss_report: {
            // The scheduler already owns the 20 ms polling floor. A second
            // per-range floor would delay new gaps on low-RTT connections.
            const std::uint64_t retry_interval =
                static_cast<std::uint64_t>(rtt_.smoothed_microseconds())
                + 4ULL * rtt_.variation_microseconds();
            switch (
                packet_filter_policy_
                    .effective_arq_level()) {
            case PacketFilterArqLevel::always:
                receive_loss_list_.mark_periodic_reports(
                    now_microseconds, retry_interval);
                break;
            case PacketFilterArqLevel::on_request:
                filter_loss_list_.mark_periodic_reports(
                    now_microseconds, retry_interval);
                break;
            case PacketFilterArqLevel::never:
                break;
            }
            const std::size_t later_timers =
                due.size - index - 1U;
            const std::size_t available =
                actions.values.size() - actions.size;
            append_pending_loss_report(
                actions, available > later_timers, now_microseconds);
            break;
        }
        case TimerActionKind::keepalive:
            actions.push({.kind = ReliabilityActionKind::keepalive});
            break;
        }
    }
    return actions;
}

ReliabilityActions ReliabilitySession::flush_acknowledgement(
    std::uint64_t now_microseconds) noexcept
{
    ReliabilityActions actions;
    if (has_received_data_
        && timer_scheduler_.flush_full_acknowledgement(now_microseconds)) {
        actions.push(make_acknowledgement(now_microseconds));
    }
    return actions;
}

void ReliabilitySession::note_data_packet_sent(
    std::uint64_t now_microseconds, bool retransmitted) noexcept
{
    timer_scheduler_.on_packet_sent(now_microseconds);
    sender_retransmission_timer_.on_data_packet_sent(now_microseconds);
    if (tail_probe_enabled_ && !retransmitted) {
        // Rule 4: a submitted original starts a new idle period. The first
        // due time is idle_since + probe_interval(srtt at idle_since).
        tail_probe_.idle = now_microseconds;
        tail_probe_.due = now_microseconds
            + parity::probe_interval(rtt_.smoothed_microseconds());
        tail_probe_.entries = 0;
        tail_probe_.fired = 0;
    }
}

bool ReliabilitySession::poll_tail_probe(
    std::uint64_t now_microseconds) noexcept
{
    if (!tail_probe_enabled_ || !tail_probe_.due.has_value()
        || now_microseconds < *tail_probe_.due) {
        return false;
    }
    // Rule 1: armed only while the deadline test withholds parity. Rule 2:
    // fires only while the send buffer still holds unacknowledged packets.
    const bool armed = parity_withheld(now_microseconds);
    const bool fire = armed && send_buffer_.packets_in_flight() != 0U
        && send_buffer_.request_retransmission_of_last_sent();
    // Rules 4 and 5: exactly one entry per due time, fired or suppressed; the
    // chain continues from this evaluation time with the current estimate
    // and ends after probe_limit entries. Only a new original resets it.
    ++tail_probe_.entries;
    if (fire) {
        ++tail_probe_.fired;
        ++tail_probes_fired_total_;
    }
    tail_probe_.due = tail_probe_.entries < parity::probe_limit
        ? std::optional<std::uint64_t> {now_microseconds
              + parity::probe_interval(rtt_.smoothed_microseconds())}
        : std::nullopt;
    return fire;
}

bool ReliabilitySession::poll_sender_retransmission_timeout(
    std::uint64_t now_microseconds) noexcept
{
    // fec-sensor-v1 is a deliberate no-ARQ delivery contract. Disarming the
    // RTO here prevents the generic flight-tail fallback from reintroducing
    // retransmissions behind the packet-filter policy.
    if (is_sensor_profile_) {
        sender_retransmission_timer_.on_no_packets_in_flight();
        return false;
    }
    // A Live peer advertising periodic reports owns loss detection. An
    // absent ACK alone must not select DATA for retransmission. The negotiated
    // shared flag also covers callers using the bidirectional session API.
    if (reliability_mode_ == ReliabilityMode::live
        && (peer_periodic_nak_ || live_options_.peer_periodic_nak
            || live_options_.periodic_nak)) {
        return false;
    }
    if (send_buffer_.packets_in_flight() == 0U) {
        sender_retransmission_timer_.on_no_packets_in_flight();
        return false;
    }

    if (!sender_retransmission_timer_.poll(
            now_microseconds,
            rtt_.smoothed_microseconds(),
            rtt_.variation_microseconds())) {
        return false;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (experimental_feedback(
            extensions::ControllerEventKind::timeout, now_microseconds)
        != Error::none)
        return false;
#endif

    // FileCC preserves a pending NAK selection; otherwise its timeout
    // recovery retries the unacknowledged flight, including its final packet.
    // Live peers without periodic reports retain their full-flight fallback.
    if (reliability_mode_ != ReliabilityMode::file
        || !send_buffer_.has_pending_retransmission()) {
        (void)send_buffer_.request_retransmission_of_all_sent();
    }
    if (file_rate_controller_.has_value()) {
        file_rate_controller_->on_timeout(
            0, rtt_.smoothed_microseconds());
    }
    return true;
}

ControlEncodeResult encode_reliability_action(
    const ReliabilityAction& action,
    std::span<const SequenceRange> loss_ranges,
    PacketTimestamp timestamp,
    std::uint32_t destination_socket_id,
    std::span<std::byte> destination) noexcept
{
    if (destination.size() < packet_header_size) {
        return {.error = Error::buffer_too_small};
    }
    MutablePacketView packet;
    packet.kind = PacketKind::control;
    packet.control.timestamp = timestamp;
    packet.control.destination_socket_id = destination_socket_id;

    std::size_t payload_size = 0;
    switch (action.kind) {
    case ReliabilityActionKind::acknowledgement: {
        if (action.acknowledgement.kind == AcknowledgementKind::full
            && action.acknowledgement.acknowledgement_number == 0U) {
            return {.error = Error::invalid_control_payload};
        }
        packet.control.type = ControlType::acknowledgement;
        packet.control.type_specific =
            action.acknowledgement.kind == AcknowledgementKind::full
            ? action.acknowledgement.acknowledgement_number
            : 0U;
        const auto encoded = encode_acknowledgement_payload(
            action.acknowledgement, destination.subspan(packet_header_size));
        if (!encoded) {
            return encoded;
        }
        payload_size = encoded.bytes_written;
        break;
    }
    case ReliabilityActionKind::acknowledgement_of_ack:
        // Echoes the peer's number verbatim, including a wrapped 0.
        packet.control.type = ControlType::acknowledgement_of_ack;
        packet.control.type_specific = action.acknowledgement_number;
        break;
    case ReliabilityActionKind::loss_report: {
        packet.control.type = ControlType::negative_acknowledgement;
        if (loss_ranges.empty()) {
            return {.error = Error::invalid_control_payload};
        }
        const auto encoded = encode_loss_ranges(
            loss_ranges,
            destination.subspan(packet_header_size));
        if (!encoded) {
            return encoded;
        }
        payload_size = encoded.bytes_written;
        break;
    }
    case ReliabilityActionKind::drop_request: {
        packet.control.type = ControlType::drop_request;
        packet.control.type_specific = action.drop.message_number;
        const auto encoded = encode_drop_request_payload(
            action.drop, destination.subspan(packet_header_size));
        if (!encoded) {
            return encoded;
        }
        payload_size = encoded.bytes_written;
        break;
    }
    case ReliabilityActionKind::keepalive:
        packet.control.type = ControlType::keepalive;
        break;
    case ReliabilityActionKind::shutdown:
        packet.control.type = ControlType::shutdown;
        break;
    }

    const auto header = encode_packet(packet, destination);
    if (!header) {
        return {.error = header.error};
    }
    return {.bytes_written = std::max(
                header.bytes_written, packet_header_size + payload_size)};
}

ControlEncodeResult encode_reliability_action(
    const ReliabilityAction& action,
    PacketTimestamp timestamp,
    std::uint32_t destination_socket_id,
    std::span<std::byte> destination) noexcept
{
    const std::array<SequenceRange, 1> single_loss{
        action.loss};
    const std::span<const SequenceRange> loss_ranges =
        action.kind == ReliabilityActionKind::loss_report
        ? std::span<const SequenceRange>{single_loss}
        : std::span<const SequenceRange>{};
    return encode_reliability_action(
        action, loss_ranges, timestamp,
        destination_socket_id, destination);
}

} // namespace robotweax::srt
