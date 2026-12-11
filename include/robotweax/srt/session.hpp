#pragma once

#include "robotweax/srt/control.hpp"
#include "robotweax/srt/detail/peer_drop_queue.hpp"
#include "robotweax/srt/file.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/live.hpp"
#include "robotweax/srt/parity_policy.hpp"
#include "robotweax/srt/receive_buffer.hpp"
#include "robotweax/srt/rtt.hpp"
#include "robotweax/srt/send_buffer.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "robotweax/srt/timing.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>
#include <vector>

namespace robotweax::srt {

class CryptoSession;

// Sorted, disjoint, coalesced half-open unwrapped 64-bit position intervals
// [start, end) with hard bounded capacity (MAX_ACK_TRACKING_INTERVALS = 256).
// Zero heap allocations; inserting a non-coalesceable 257th interval returns
// false without discarding any existing interval.
class CoalescedPositionIntervals {
public:
    static constexpr std::size_t max_intervals = 256U;

    struct Interval {
        std::uint64_t start = 0;
        std::uint64_t end = 0;

        [[nodiscard]] constexpr bool operator==(
            const Interval&) const noexcept = default;
    };

    [[nodiscard]] bool insert(std::uint64_t start, std::uint64_t end) noexcept
    {
        if (start >= end) {
            return true;
        }
        std::size_t first = 0;
        while (first < size_ && intervals_[first].end < start) {
            ++first;
        }
        std::size_t last = first;
        while (last < size_ && intervals_[last].start <= end) {
            ++last;
        }
        if (first < last) {
            const std::uint64_t merged_start =
                std::min(start, intervals_[first].start);
            const std::uint64_t merged_end =
                std::max(end, intervals_[last - 1U].end);
            intervals_[first] = {merged_start, merged_end};
            const std::size_t removed = last - first - 1U;
            if (removed != 0U) {
                for (std::size_t idx = last; idx < size_; ++idx) {
                    intervals_[idx - removed] = intervals_[idx];
                }
                size_ -= removed;
            }
            return true;
        }
        if (size_ >= max_intervals) {
            return false;
        }
        for (std::size_t idx = size_; idx > first; --idx) {
            intervals_[idx] = intervals_[idx - 1U];
        }
        intervals_[first] = {start, end};
        ++size_;
        return true;
    }

    // Insert every non-empty sub-interval of [range_start, range_end) that does
    // not overlap `excluded`. Returns false without discarding existing entries
    // if capacity would be exceeded.
    [[nodiscard]] bool insert_difference(std::uint64_t range_start,
        std::uint64_t range_end,
        const CoalescedPositionIntervals& excluded) noexcept
    {
        if (range_start >= range_end) {
            return true;
        }
        std::uint64_t cursor = range_start;
        for (std::size_t index = 0; index < excluded.size_; ++index) {
            const auto& drop = excluded.intervals_[index];
            if (drop.end <= cursor) {
                continue;
            }
            if (drop.start >= range_end) {
                break;
            }
            if (drop.start > cursor) {
                if (!insert(cursor, drop.start)) {
                    return false;
                }
            }
            cursor = std::max(cursor, std::min(drop.end, range_end));
            if (cursor >= range_end) {
                break;
            }
        }
        if (cursor < range_end) {
            return insert(cursor, range_end);
        }
        return true;
    }

    void prune_before(std::uint64_t position) noexcept
    {
        std::size_t drop_count = 0;
        while (drop_count < size_ && intervals_[drop_count].end <= position) {
            ++drop_count;
        }
        if (drop_count != 0U) {
            for (std::size_t idx = drop_count; idx < size_; ++idx) {
                intervals_[idx - drop_count] = intervals_[idx];
            }
            size_ -= drop_count;
        }
        if (size_ != 0U && intervals_[0].start < position) {
            intervals_[0].start = position;
        }
    }

    [[nodiscard]] std::uint64_t interval_end_containing(
        std::uint64_t position) const noexcept
    {
        std::size_t low = 0;
        std::size_t high = size_;
        while (low < high) {
            const std::size_t mid = low + (high - low) / 2U;
            if (intervals_[mid].end <= position) {
                low = mid + 1U;
            } else {
                high = mid;
            }
        }
        if (low < size_ && intervals_[low].start <= position
            && position < intervals_[low].end) {
            return intervals_[low].end;
        }
        return position;
    }

    [[nodiscard]] bool contains(std::uint64_t position) const noexcept
    {
        return interval_end_containing(position) > position;
    }

    [[nodiscard]] std::uint64_t max_end() const noexcept
    {
        return size_ == 0U ? 0U : intervals_[size_ - 1U].end;
    }

    [[nodiscard]] std::size_t size() const noexcept
    {
        return size_;
    }

    [[nodiscard]] bool empty() const noexcept
    {
        return size_ == 0U;
    }

    [[nodiscard]] std::span<const Interval> entries() const noexcept
    {
        return std::span {intervals_}.first(size_);
    }

    void clear() noexcept
    {
        size_ = 0;
    }

private:
    std::array<Interval, max_intervals> intervals_ {};
    std::size_t size_ = 0;
};

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
namespace extensions {
class ControllerInstance;
struct ControllerDescriptor;
enum class ControllerEventKind : std::uint8_t;
struct SessionControllerDeleter {
    void operator()(ControllerInstance*) const noexcept;
};
}
#endif

namespace detail {
struct SessionTestAccess;
}

enum class ReliabilityActionKind : std::uint8_t {
    acknowledgement,
    acknowledgement_of_ack,
    loss_report,
    drop_request,
    keepalive,
    shutdown,
};

enum class SenderDropReason : std::uint8_t {
    none,
    message_ttl,
    too_late_packet_drop,
};

struct ReliabilityAction {
    ReliabilityActionKind kind = ReliabilityActionKind::acknowledgement;
    Acknowledgement acknowledgement{};
    std::uint32_t acknowledgement_number = 0;
    SequenceRange loss{};
    std::size_t loss_range_offset = 0;
    std::size_t loss_range_count = 0;
    DropRequest drop{};
    SenderDropReason sender_drop_reason =
        SenderDropReason::none;
    std::size_t dropped_packets = 0;
    std::size_t dropped_bytes = 0;
};

// A range needs at most two 32-bit loss-list words. Limiting a batch by the
// worst case guarantees that every encoded NAK fits one maximum-sized SRT
// payload while keeping the per-packet action result allocation-free.
inline constexpr std::size_t maximum_loss_ranges_per_report =
    maximum_data_payload_size / (2U * sizeof(std::uint32_t));

struct ReliabilityActions {
    struct UninitializedStorage { };
    static constexpr std::size_t value_capacity = 4;

    struct ActionStorage {
        union Slot {
            UninitializedStorage uninitialized;
            ReliabilityAction value;

            Slot() noexcept
                : uninitialized()
            {
            }
            ~Slot() = default;
        };

        std::array<Slot, value_capacity> slots;

        ActionStorage() noexcept = default;
        ~ActionStorage() = default;

        [[nodiscard]] static constexpr std::size_t size() noexcept
        {
            return value_capacity;
        }
        [[nodiscard]] ReliabilityAction& operator[](std::size_t index) noexcept
        {
            return slots[index].value;
        }
        [[nodiscard]] const ReliabilityAction& operator[](
            std::size_t index) const noexcept
        {
            return slots[index].value;
        }
    };

    // Only the first `size` actions and `loss_range_storage_size` loss ranges
    // hold valid values. Per-slot unions keep the enclosing array alive while
    // leaving unused action slots unwritten, and `loss_range_storage_` is
    // activated lazily on the first loss report so ordinary receives and timer
    // polls never zero unused loss-range storage.
    ActionStorage values;
    std::size_t size = 0;
    std::size_t loss_range_storage_size = 0;

    ReliabilityActions() noexcept
        : loss_range_storage_uninitialized_()
    {
    }
    ReliabilityActions(const ReliabilityActions& other) noexcept
        : size(other.size)
        , loss_range_storage_size(other.loss_range_storage_size)
        , loss_range_storage_uninitialized_()
    {
        copy_values(other);
        copy_loss_ranges(other);
    }
    ReliabilityActions(ReliabilityActions&& other) noexcept
        : ReliabilityActions(static_cast<const ReliabilityActions&>(other))
    {
    }
    ReliabilityActions& operator=(const ReliabilityActions& other) noexcept
    {
        if (this != &other) {
            size = other.size;
            loss_range_storage_size = other.loss_range_storage_size;
            copy_values(other);
            copy_loss_ranges(other);
        }
        return *this;
    }
    ReliabilityActions& operator=(ReliabilityActions&& other) noexcept
    {
        return *this = static_cast<const ReliabilityActions&>(other);
    }
    ~ReliabilityActions() = default;

    void push(ReliabilityAction action) noexcept
    {
        if (size < value_capacity) {
            std::construct_at(&values.slots[size++].value, action);
        }
    }

    [[nodiscard]] std::span<SequenceRange>
    available_loss_range_storage() noexcept
    {
        if (!loss_range_storage_active_) {
            std::construct_at(&loss_range_storage_);
            loss_range_storage_active_ = true;
        }
        return std::span {loss_range_storage_}.subspan(loss_range_storage_size);
    }

    void commit_loss_report(std::size_t range_count) noexcept
    {
        const std::size_t available =
            maximum_loss_ranges_per_report - loss_range_storage_size;
        if (!loss_range_storage_active_ || size == value_capacity
            || range_count == 0U || range_count > available) {
            return;
        }
        const std::size_t offset = loss_range_storage_size;
        loss_range_storage_size += range_count;
        push({
            .kind = ReliabilityActionKind::loss_report,
            .loss = loss_range_storage_[offset],
            .loss_range_offset = offset,
            .loss_range_count = range_count,
        });
    }

    [[nodiscard]] std::span<const SequenceRange> loss_ranges(
        const ReliabilityAction& action) const noexcept
    {
        if (action.loss_range_count == 0U) {
            return action.kind == ReliabilityActionKind::loss_report
                ? std::span<const SequenceRange> {&action.loss, 1U}
                : std::span<const SequenceRange> {};
        }
        if (!loss_range_storage_active_
            || action.loss_range_offset > loss_range_storage_size
            || action.loss_range_count
                > loss_range_storage_size - action.loss_range_offset) {
            return {};
        }
        return std::span {loss_range_storage_}.subspan(
            action.loss_range_offset, action.loss_range_count);
    }

private:
    void copy_values(const ReliabilityActions& other) noexcept
    {
        const std::size_t count = std::min(size, value_capacity);
        for (std::size_t index = 0; index < count; ++index) {
            std::construct_at(&values.slots[index].value, other.values[index]);
        }
    }

    void copy_loss_ranges(const ReliabilityActions& other) noexcept
    {
        const std::size_t count =
            std::min(loss_range_storage_size, maximum_loss_ranges_per_report);
        if (count == 0U || !other.loss_range_storage_active_) {
            loss_range_storage_size = 0U;
            return;
        }
        if (!loss_range_storage_active_) {
            std::construct_at(&loss_range_storage_);
            loss_range_storage_active_ = true;
        }
        for (std::size_t index = 0; index < count; ++index) {
            loss_range_storage_[index] = other.loss_range_storage_[index];
        }
    }

    union {
        UninitializedStorage loss_range_storage_uninitialized_;
        std::array<SequenceRange, maximum_loss_ranges_per_report>
            loss_range_storage_;
    };
    bool loss_range_storage_active_ = false;
};

static_assert(std::is_trivially_copyable_v<ReliabilityAction>);
static_assert(std::is_trivially_destructible_v<ReliabilityAction>);
static_assert(std::is_trivially_copyable_v<SequenceRange>);
static_assert(std::is_trivially_destructible_v<SequenceRange>);

struct ReliabilityProcessResult {
    Error error = Error::none;
    ReliabilityActions actions{};
    std::optional<std::uint32_t> peer_available_receive_buffer_packets =
        std::nullopt;
    std::size_t sender_loss_packets = 0;
    std::size_t sender_loss_bytes = 0;
    std::size_t receiver_loss_packets = 0;
    std::size_t receiver_filter_loss_packets = 0;
    std::size_t receiver_drop_packets = 0;
    std::size_t receiver_reorder_distance_packets = 0;
    std::uint64_t receiver_belated_delay_microseconds = 0;
    bool receiver_packet_accepted_unique = false;
    bool receiver_packet_belated = false;
    // A group member's first copy of a sequence that the group has already
    // taken from another member: behind this member's window, not a duplicate
    // of anything it held itself.
    bool receiver_member_copy_behind_group = false;
    bool receiver_filter_control_packet = false;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

struct GroupFloorAckRequest {
    Acknowledgement acknowledgement {};
    SequenceNumber group_next_sequence {};
    std::uint64_t now_microseconds = 0;
    bool caller_committed = false;
    CryptoSession* crypto = nullptr;
};

struct GroupFloorAckResult {
    Error error = Error::none;
    bool committed_now = false;
    bool emit_ackack = false;
    bool crypto_ceiling_failed = false;
    std::uint32_t acknowledgement_number = 0;
    std::uint64_t floor_position = 0;
    SequenceNumber floor_sequence {};
    std::optional<std::uint32_t> peer_available_receive_buffer_packets;
    ReliabilityActions actions {};

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

struct ReliabilityReceiveContext {
    // A filter-supplied packet was not observed on the wire. It must repair
    // receive-buffer/loss state without changing physical arrival tracking.
    bool filter_supplied = false;
    // A source packet and its FEC reconstruction are applied as one logical
    // receive batch. Feedback is emitted by the final packet in that batch.
    bool defer_feedback = false;
    // The payload could not be decrypted (optional encryption without the
    // peer's key). The sequence counts as received for loss detection and
    // acknowledgement, but the payload is discarded and never delivered, so
    // the sender neither retransmits it nor stalls on flow control.
    bool discard_payload = false;
};

/**
 * Stateful reliability engine with construction-time bounded storage. Returned
 * packet/action spans borrow this instance and are invalidated by subsequent
 * mutating operations. One instance is not internally synchronized.
 */
class ReliabilitySession {
public:
    struct Configuration {
        SequenceNumber local_initial_sequence{};
        SequenceNumber peer_initial_sequence{};
        std::uint32_t peer_socket_id = 0;
        std::size_t send_capacity_packets =
            default_srt_buffer_capacity_packets;
        std::size_t receive_capacity_packets =
            default_srt_buffer_capacity_packets;
        std::size_t maximum_payload_size = maximum_data_payload_size;
        std::uint64_t start_microseconds = 0;
        // Group delivery may retire a prefix received on another path. Keep
        // this member's wire ACK bounded by DATA or a validated peer drop,
        // starting at its wire ISN even if the delivery cursor was rebased.
        std::optional<SequenceNumber> member_receive_initial_sequence;
        // maximum_payload_size includes the prefix when NPD is enabled.
        bool npd_enabled = false;
    };

    explicit ReliabilitySession(Configuration configuration);
    [[nodiscard]] std::uint64_t npd_deleted_units() const noexcept
    {
        return npd_deleted_units_;
    }

    void configure_keepalive_interval(std::uint64_t microseconds) noexcept
    {
        timer_scheduler_.set_keepalive_interval(microseconds);
    }

    void set_peer_socket_id(std::uint32_t socket_id) noexcept { peer_socket_id_ = socket_id; }
    [[nodiscard]] Error queue_message(std::span<const std::byte> message,
        PacketTimestamp timestamp, bool in_order = true,
        std::uint64_t enqueue_microseconds = 0,
        std::uint64_t expiration_microseconds = 0,
        std::size_t input_framing_per_packet = 0) noexcept;
    [[nodiscard]] Error queue_group_message(std::span<const std::byte> message,
        SequenceNumber first_sequence, std::uint32_t message_number,
        PacketTimestamp timestamp, bool in_order = true,
        std::uint64_t enqueue_microseconds = 0,
        std::uint64_t expiration_microseconds = 0,
        std::size_t input_framing_per_packet = 0) noexcept;
    [[nodiscard]] Error skip_group_sequences(
        SequenceNumber next_sequence) noexcept;
    // Single-datagram Live messages whose canonical body is already encoded
    // by an external group transport. Owner serializes preflight through
    // import. These do not become ordinary paced originals in this session.
    [[nodiscard]] Error preflight_group_original(const DataHeader& header,
        std::size_t plaintext_size, CryptoMode mode) const noexcept;
    [[nodiscard]] Error import_group_original(const DataHeader& header,
        std::span<const std::byte> wire_payload, std::size_t plaintext_size,
        CryptoMode mode, std::uint64_t enqueue_microseconds = 0,
        std::uint64_t expiration_microseconds = 0,
        GroupOriginalDelivery delivery =
            GroupOriginalDelivery::multicast) noexcept;
    [[nodiscard]] SendBuffer::GroupRecovery group_recovery(
        SequenceNumber next, bool apply) noexcept
    {
        if (compacted_group_gap_)
            return {.error = Error::invalid_state};
        return apply ? send_buffer_.recover_group_prefix(next)
                     : send_buffer_.group_recovery(next);
    }
    bool note_group_unicast_submitted(
        SendBuffer::GroupOriginalSubmission token, std::uint64_t now) noexcept
    {
        if (!send_buffer_.note_group_unicast_submitted(token, now))
            return false;
        note_data_packet_sent(now, false);
        return true;
    }
    bool expire_unsubmitted_group_original(
        SendBuffer::GroupOriginalSubmission original,
        std::uint64_t now_microseconds) noexcept
    {
        return send_buffer_.expire_unsubmitted_group_original(
            original, now_microseconds);
    }

    bool note_group_original_submitted(
        SendBuffer::GroupOriginalSubmission submission,
        std::uint64_t now_microseconds) noexcept
    {
        if (!send_buffer_.note_group_original_submitted(
                submission, now_microseconds))
            return false;
        note_data_packet_sent(now_microseconds, false);
        return true;
    }
    // Retire a member's entire buffered prefix only after the group retires it
    // through another path. The boundary must cover the member's send cursor.
    [[nodiscard]] Error retire_group_prefix(
        SequenceNumber confirmed_sequence) noexcept;
    [[nodiscard]] StreamEnqueueResult queue_stream(
        std::span<const std::byte> bytes, PacketTimestamp timestamp,
        std::uint64_t enqueue_microseconds = 0,
        std::size_t input_framing_per_packet = 0) noexcept;
    [[nodiscard]] std::optional<OutboundPacket> next_data_packet(
        std::uint64_t now_microseconds = 0) noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
        if (experimental_error_ != Error::none)
            return std::nullopt;
#endif
        auto packet = send_buffer_.next_packet(false, true, now_microseconds);
        if (packet.has_value() && packet->header.retransmitted) {
            note_retransmission_sent(packet->header.sequence, now_microseconds);
        }
        return packet;
    }
    // Selects the next never-sent packet with its submission deferred to
    // note_packet_submitted, bypassing the pacer and flow window. Used by a
    // dispatch member whose originals leave on another member's path.
    [[nodiscard]] std::optional<OutboundPacket> next_unpaced_new_packet(
        std::uint64_t now_microseconds) noexcept
    {
        return send_buffer_.next_packet(true, false, now_microseconds);
    }
    void configure_efficient_retransmission(
        bool enabled, bool peer_periodic_nak = false) noexcept
    {
        efficient_retransmission_ = enabled;
        peer_periodic_nak_ = peer_periodic_nak;
    }
    [[nodiscard]] std::optional<OutboundPacket>
    peek_retransmission_packet() noexcept
    {
        return send_buffer_.peek_retransmission_packet();
    }
    void requeue_prepared_retransmission(SequenceNumber sequence) noexcept
    {
        send_buffer_.requeue_prepared_retransmission(sequence);
    }
    void note_retransmission_sent(
        SequenceNumber sequence, std::uint64_t now_microseconds) noexcept
    {
        send_buffer_.note_retransmission_sent(sequence, now_microseconds);
    }
    // A transport that defers the pacing commit calls pacer.on_packet_sent
    // after successful submission, note_packet_submitted for DATA, and
    // note_retransmission_sent for repeated DATA. A selected retransmission
    // stays outstanding until that commit.
    [[nodiscard]] std::optional<OutboundPacket> next_paced_data_packet(
        PacketPacer& pacer, std::uint64_t now_microseconds,
        std::size_t new_packet_wire_overhead = 0U,
        bool defer_pacing_commit = false,
        bool allow_retransmission = true) noexcept;
    [[nodiscard]] std::span<std::byte> mutable_datagram_storage(
        SequenceNumber sequence) noexcept
    {
        return send_buffer_.mutable_datagram_storage(sequence);
    }
    [[nodiscard]] Error preserve_encrypted_payload(
        SequenceNumber sequence,
        EncryptionKey key,
        std::span<const std::byte> ciphertext) noexcept
    {
        return send_buffer_.preserve_encrypted_payload(
            sequence, key, ciphertext);
    }
    [[nodiscard]] Error preserve_protected_payload(SequenceNumber sequence,
        EncryptionKey key, CryptoMode mode,
        std::span<const std::byte> protected_payload) noexcept
    {
        return send_buffer_.preserve_protected_payload(
            sequence, key, mode, protected_payload);
    }
    void configure_live(const NegotiatedLiveOptions& options,
        std::uint64_t handshake_arrival_microseconds,
        PacketTimestamp peer_handshake_timestamp,
        LiveRateController::Configuration rate_configuration = {}) noexcept;
    void configure_file(bool message_api,
        FileRateController::Configuration rate_configuration = {},
        bool negotiated_retransmit_flag = false) noexcept;
    void configure_packet_filter(
        const PacketFilterConfiguration& configuration,
        bool reconstruction_available = false) noexcept
    {
        packet_filter_policy_ = PacketFilterPolicy{
            configuration, reconstruction_available};
        is_sensor_profile_ = packet_filter_policy_.sensor_profile();
    }
    [[nodiscard]] const PacketFilterPolicy&
    packet_filter_policy() const noexcept
    {
        return packet_filter_policy_;
    }
    void set_message_api(bool enabled) noexcept
    {
        message_api_ = enabled;
    }
    [[nodiscard]] Error apply_dynamic_options(
        const SocketOptions& options) noexcept;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    [[nodiscard]] Error configure_experimental_controller(
        CongestionController controller, std::uint64_t maximum_rate,
        std::uint32_t maximum_window, std::uint64_t now) noexcept;
    [[nodiscard]] Error configure_experimental_controller(
        const extensions::ControllerDescriptor& descriptor,
        std::uint64_t maximum_rate, std::uint32_t maximum_window,
        std::uint64_t now) noexcept;
    [[nodiscard]] Error poll_experimental_controller(
        std::uint64_t now) noexcept;
    [[nodiscard]] bool has_experimental_controller() const noexcept
    {
        return static_cast<bool>(experimental_controller_);
    }
    [[nodiscard]] Error experimental_controller_error() const noexcept
    {
        return experimental_error_;
    }
    [[nodiscard]] std::uint32_t experimental_window_packets() const noexcept
    {
        return experimental_window_;
    }
#endif
    [[nodiscard]] std::uint64_t live_pacing_rate_bytes_per_second() const noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
        if (experimental_controller_)
            return experimental_rate_;
#endif
        return live_rate_controller_.has_value()
            ? live_rate_controller_->pacing_rate_bytes_per_second() : 0U;
    }
    [[nodiscard]] std::uint64_t file_pacing_rate_bytes_per_second() const noexcept
    {
        return file_rate_controller_.has_value()
            ? file_rate_controller_->pacing_rate_bytes_per_second()
            : 0U;
    }
    [[nodiscard]] std::size_t file_congestion_window_packets() const noexcept
    {
        return file_rate_controller_.has_value()
            ? file_rate_controller_->congestion_window_packets()
            : 0U;
    }
    [[nodiscard]] bool file_slow_start() const noexcept
    {
        return file_rate_controller_.has_value()
            && file_rate_controller_->slow_start();
    }
    [[nodiscard]] double packet_sending_period_microseconds() const noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
        if (experimental_controller_)
            return experimental_rate_ == 0
                ? 0.0
                : static_cast<double>(
                      send_buffer_.maximum_payload_size() + packet_header_size)
                    * 1'000'000.0 / static_cast<double>(experimental_rate_);
#endif
        if (file_rate_controller_.has_value()) {
            return file_rate_controller_
                ->packet_sending_period_microseconds();
        }
        return live_rate_controller_.has_value()
            ? static_cast<double>(
                live_rate_controller_->packet_interval_microseconds())
            : 0.0;
    }
    [[nodiscard]] ArrivalRates arrival_rates() const noexcept
    {
        return arrival_rate_estimator_.rates();
    }
    [[nodiscard]] std::uint32_t next_message_number() const noexcept
    {
        return next_message_number_;
    }
    [[nodiscard]] bool has_pending_send_work() noexcept
    {
        return sensor_prefix_repeat_remaining_ != 0U
            || send_buffer_.has_pending_drop_request()
            || send_buffer_.has_pending_retransmission()
            || send_buffer_.peek_new_packet().has_value()
            || send_buffer_.size() > send_buffer_.packets_in_flight();
    }
    [[nodiscard]] bool has_pending_retransmission() noexcept
    {
        return send_buffer_.has_pending_retransmission();
    }
    [[nodiscard]] ReliabilityProcessResult receive(
        const PacketView& packet,
        std::uint64_t now_microseconds,
        ReliabilityReceiveContext context = {}) noexcept;
    [[nodiscard]] ReliabilityProcessResult
    report_filter_losses(
        std::span<const SequenceRange> losses,
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] ReceivedMessageResult pop_message(
        std::span<std::byte> destination) noexcept
    {
        return is_sensor_profile_
            ? receive_buffer_.pop_message_unordered(destination)
            : receive_buffer_.pop_message(destination);
    }
    [[nodiscard]] ReceivedMessageResult pop_stream(
        std::span<std::byte> destination) noexcept
    {
        return receive_buffer_.pop_stream(destination);
    }
    // Stream read that honours TSBPD: bytes of a packet are handed out only
    // once its delivery time has come.
    [[nodiscard]] ReceivedMessageResult pop_stream_at(
        std::span<std::byte> destination,
        std::uint64_t now_microseconds) noexcept;
    void enable_tsbpd(std::uint64_t handshake_arrival_microseconds,
        PacketTimestamp handshake_timestamp,
        std::uint32_t delay_microseconds) noexcept;
    void observe_idle_control_arrival(std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] ReceivedMessageResult pop_message_at(
        std::span<std::byte> destination, std::uint64_t now_microseconds,
        ShortMessageBuffer short_buffer =
            ShortMessageBuffer::retain_message) noexcept;
    [[nodiscard]] std::optional<TsbpdClock>
    receive_clock_snapshot() const noexcept
    {
        return tsbpd_clock_;
    }
    [[nodiscard]] Error discard_received_before(
        SequenceNumber next_sequence,
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool message_ready_at(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] std::optional<std::uint64_t>
    next_receive_delivery_time() noexcept;
    // First complete message (message API) or first buffered packet (stream
    // API): the unit receiver delivery and too-late drops operate on.
    [[nodiscard]] std::optional<BufferedMessageInfo>
    first_deliverable_unit() const noexcept;
    // Retire at most 64 deferred ranges per invocation; remaining due work
    // retains its original deadline so the runtime schedules another turn.
    [[nodiscard]] ReliabilityProcessResult
    drop_too_late_receiver(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] ReliabilityProcessResult expire_sensor_receive_gaps(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] std::optional<std::uint64_t>
    next_sensor_receive_gap_deadline() const noexcept;
    [[nodiscard]] bool data_ready_at(
        std::uint64_t now_microseconds) noexcept
    {
        return message_api_ ? message_ready_at(now_microseconds)
                            : stream_ready_at(now_microseconds);
    }
    [[nodiscard]] bool stream_ready_at(std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> message_delivery_time(
        PacketTimestamp timestamp) noexcept
    {
        return tsbpd_clock_.has_value()
            ? std::optional<std::uint64_t>{
                tsbpd_clock_->delivery_time(timestamp)}
            : std::nullopt;
    }
    // Expand at most 256 pending NAK positions per service turn. Repeated
    // ranges merge without resetting the round-robin expansion cursor.
    [[nodiscard]] ReliabilityProcessResult service_pending_naks(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] ReliabilityActions poll_timers(
        std::uint64_t now_microseconds) noexcept;
    // Emit the pending full acknowledgement immediately, out of the 10 ms
    // cadence. Used on graceful close so a peer that just sent its final
    // packets still receives the cumulative ACK and can drain its send buffer,
    // which the cadence alone would delay until after this side has torn down.
    [[nodiscard]] ReliabilityActions flush_acknowledgement(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool idle_for_receive_wait() const noexcept
    {
        return send_buffer_.size() == 0U && receive_buffer_.occupied() == 0U
            && pending_peer_drops_.empty() && receive_loss_list_.empty()
            && filter_loss_list_.empty();
    }
    [[nodiscard]] std::uint64_t next_control_deadline(
        std::uint64_t now) const noexcept
    {
        if (pending_nak_count_ != 0U) {
            return now;
        }
        const auto deadline =
            timer_scheduler_.next_deadline(now, should_retry_window_reopen());
        if (!peer_window_may_be_spent()) {
            return deadline;
        }
        // The repeat leaves on the ACK timer, not before its own wait ended.
        return std::min(deadline,
            std::max(spent_window_retry_deadline(),
                timer_scheduler_.next_deadline(now, true)));
    }
    [[nodiscard]] bool poll_sender_retransmission_timeout(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] ReliabilityActions drop_too_late_sender(
        std::uint64_t now_microseconds,
        std::uint32_t threshold_microseconds) noexcept;
    [[nodiscard]] ReliabilityActions drop_too_late_sender(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] ReliabilityActions drop_expired_sender_message(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] ReliabilityActions take_pending_drop_requests() noexcept;
    [[nodiscard]] std::optional<std::uint64_t>
    next_sender_retirement_deadline() const noexcept;
    [[nodiscard]] bool has_pending_drop_requests() noexcept
    {
        return sensor_prefix_repeat_remaining_ != 0U
            || send_buffer_.has_pending_drop_request();
    }
    void note_receive_buffer_released(
        std::uint64_t now_microseconds) noexcept
    {
        // Always advertise released capacity at the next full-ACK deadline.
        // Only a previously closed window needs that deadline pulled forward.
        timer_scheduler_.on_receive_buffer_released(
            now_microseconds, last_advertised_receive_window_packets_ == 0U);
    }
    // Returns true when releasing receive space armed a previously idle ACK
    // timer or expedited a zero-window reopen (so the channel must be woken).
    [[nodiscard]] bool note_receive_buffer_released_needs_wakeup(
        std::uint64_t now_microseconds) noexcept
    {
        const bool expedite = last_advertised_receive_window_packets_ == 0U;
        const bool wake = expedite || !timer_scheduler_.acknowledgement_dirty();
        timer_scheduler_.on_receive_buffer_released(now_microseconds, expedite);
        return wake;
    }
    void rearm_loss_report(std::span<const std::byte> payload) noexcept;
    void note_packet_sent(std::uint64_t now_microseconds) noexcept
    {
        timer_scheduler_.on_packet_sent(now_microseconds);
    }
    void note_packet_submitted(SequenceNumber sequence) noexcept
    {
        send_buffer_.note_packet_submitted(sequence);
    }

    // `retransmitted` marks a repeated DATA packet (NAK-driven or tail loss
    // probe). Only a submitted non-retransmitted original resets the tail
    // probe idle reference; ACK, NAK, retransmission and probe submissions
    // leave it alone.
    void note_data_packet_sent(
        std::uint64_t now_microseconds, bool retransmitted = false) noexcept;

    // ARQ-first FEC and the tail loss probe (sender side, both off by
    // default). The policy inputs come from this session's RTT estimator and
    // the negotiated peer receive delay; the runtime evaluates
    // parity::decide(parity::Mode::deadline_only, ...) with them before it
    // submits a ready repair packet.
    [[nodiscard]] FecPolicy fec_policy() const noexcept
    {
        return fec_policy_;
    }
    [[nodiscard]] bool tail_probe_enabled() const noexcept
    {
        return tail_probe_enabled_;
    }
    [[nodiscard]] parity::Inputs parity_inputs(
        std::uint64_t now_microseconds) const noexcept
    {
        return {
            .now_us = now_microseconds,
            .rtt_known = rtt_.has_sample(),
            .srtt_us = rtt_.smoothed_microseconds(),
            .rttvar_us = rtt_.variation_microseconds(),
            .last_nak_us = std::nullopt,
            .last_burst_us = std::nullopt,
        };
    }
    [[nodiscard]] parity::Constants parity_constants() const noexcept
    {
        parity::Constants constants;
        constants.latency_us =
            static_cast<std::uint64_t>(
                live_options_.peer_receive_delay_milliseconds)
            * 1'000ULL;
        return constants;
    }
    // True while fec_policy is arqfirst and the deadline test withholds
    // parity at `now`; this is the tail probe's arming condition (rule 1).
    [[nodiscard]] bool parity_withheld(
        std::uint64_t now_microseconds) const noexcept
    {
        return fec_policy_ == FecPolicy::arqfirst
            && parity::decide(parity::Mode::deadline_only,
                   parity_inputs(now_microseconds), parity_constants())
            == parity::Level::none;
    }
    // Sender tick for the tail loss probe. At a due time it writes one
    // entry and fires only while parity is withheld and packets are in
    // flight, through SendBuffer::request_retransmission_of_last_sent(); the
    // probe then leaves via the ordinary retransmission drain. Returns true
    // when a probe was queued. No other path may call that primitive.
    [[nodiscard]] bool poll_tail_probe(std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] std::optional<std::uint64_t>
    next_tail_probe_due() const noexcept
    {
        return tail_probe_enabled_ ? tail_probe_.due : std::nullopt;
    }
    [[nodiscard]] std::optional<std::uint64_t>
    tail_probe_idle_since() const noexcept
    {
        return tail_probe_.idle;
    }
    // Due entries and fired probes of the current idle period, and the
    // total number of probes this session has queued.
    [[nodiscard]] unsigned tail_probe_due_entries() const noexcept
    {
        return tail_probe_.entries;
    }
    [[nodiscard]] unsigned tail_probes_fired() const noexcept
    {
        return tail_probe_.fired;
    }
    [[nodiscard]] std::uint64_t tail_probes_fired_total() const noexcept
    {
        return tail_probes_fired_total_;
    }
    // Produce a full ACK for bytes that an owning transport layer has already
    // copied into bounded staging storage but cannot yet publish to the
    // receive buffer. Sharing the regular ACK number/tracker keeps ACKACK and
    // RTT handling coherent with ordinary receive acknowledgements.
    [[nodiscard]] ReliabilityAction
    make_staged_receive_acknowledgement(
        SequenceNumber next_sequence,
        std::size_t available_receive_buffer_packets,
        std::uint64_t now_microseconds) noexcept;
    // Synchronize a GROUP_BOUND listener member's receive buffer and member
    // receive horizon to committed_receive_floor and produce a tracker-
    // consistent Full ACK carrying that exact floor (or the current monotonic
    // receive ACK frontier if post-commit DATA already advanced past it).
    [[nodiscard]] ReliabilityAction make_group_commit_acknowledgement(
        SequenceNumber committed_receive_floor,
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] SequenceNumber
    receive_acknowledgement_sequence() const noexcept;

    [[nodiscard]] const SendBuffer& send_buffer() const noexcept { return send_buffer_; }
    [[nodiscard]] SequenceNumber initial_send_sequence() const noexcept
    {
        return initial_send_sequence_;
    }
    // Exclusive peer ACK position relative to the member's initial sequence.
    // Only validated ACK packets move it.
    [[nodiscard]] std::uint64_t validated_peer_ack_position() const noexcept
    {
        return validated_peer_ack_position_;
    }
    // Enable GROUP_BOUND (0x04) per-member interval tracking for authenticated
    // peer ACKs and local sender drops.
    void enable_group_ack_tracking() noexcept
    {
        group_ack_tracking_enabled_ = true;
    }
    [[nodiscard]] bool group_ack_tracking_enabled() const noexcept
    {
        return group_ack_tracking_enabled_;
    }
    // Member-local GROUP_BOUND Full ACK synchronization (A1-A3 / B1-B2)
    // enforcing commit-before-ACKACK and prospective crypto ceiling checks.
    [[nodiscard]] GroupFloorAckResult acknowledge_group_floor(
        const GroupFloorAckRequest& request) noexcept;
    // Unified monotonic peer-ACK update helper (called identically by first-
    // commit A1-A3 and post-commit B1-B2).
    void record_authenticated_peer_ack(std::uint64_t floor_position) noexcept;
    void record_sender_dropped_range(
        std::uint64_t start_position, std::uint64_t end_position) noexcept;
    void prune_group_ack_tracking_before(std::uint64_t local_position) noexcept;
    [[nodiscard]] bool authenticated_peer_ack_known() const noexcept
    {
        return authenticated_peer_ack_known_;
    }
    [[nodiscard]] std::uint64_t
    authenticated_peer_ack_watermark() const noexcept
    {
        return authenticated_peer_ack_watermark_;
    }
    [[nodiscard]] const CoalescedPositionIntervals&
    clean_ack_ranges() const noexcept
    {
        return clean_ack_ranges_;
    }
    [[nodiscard]] const CoalescedPositionIntervals&
    sender_dropped_ranges() const noexcept
    {
        return sender_dropped_ranges_;
    }
    [[nodiscard]] bool ack_interval_overflow() const noexcept
    {
        return ack_interval_overflow_;
    }
    [[nodiscard]] std::uint64_t ack_interval_overflow_events() const noexcept
    {
        return ack_interval_overflow_events_;
    }
    [[nodiscard]] const ReceiveBuffer& receive_buffer() const noexcept { return receive_buffer_; }
    [[nodiscard]] const RttEstimator& rtt() const noexcept { return rtt_; }
    [[nodiscard]] const NegotiatedLiveOptions& live_options() const noexcept
    {
        return live_options_;
    }
    [[nodiscard]] std::uint64_t drift_correction_count() const noexcept
    {
        return drift_correction_count_;
    }
    [[nodiscard]] std::int64_t total_drift_correction_microseconds() const noexcept
    {
        return total_drift_correction_microseconds_;
    }
    [[nodiscard]] std::size_t reorder_distance_packets() const noexcept
    {
        return reorder_distance_packets_;
    }
    [[nodiscard]] std::uint32_t reorder_tolerance_packets() const noexcept
    {
        return reorder_tolerance_packets_;
    }

private:
    friend struct detail::SessionTestAccess;
    [[nodiscard]] ReliabilityProcessResult drop_too_late_receiver_impl(
        std::uint64_t now_microseconds, std::size_t* ranges_inspected,
        std::size_t* timestamp_slots_inspected) noexcept;
    using PendingPeerDrop = detail::PendingPeerDrop;
    [[nodiscard]] std::int32_t
    maximum_peer_drop_remainder_horizon() const noexcept;
    [[nodiscard]] Error apply_peer_drop_range(SequenceRange range,
        std::uint32_t message_number, bool defer_drop, std::uint64_t deadline,
        std::uint64_t now_microseconds,
        ReliabilityProcessResult& result) noexcept;
    void remember_peer_drop_remainder(SequenceRange remainder,
        std::uint64_t deadline, std::uint32_t message_number) noexcept;
    [[nodiscard]] Error apply_peer_drop_remainder(SequenceNumber observed,
        std::uint64_t now_microseconds,
        ReliabilityProcessResult& result) noexcept;

    friend class compat::ConnectionRuntime;
    [[nodiscard]] std::uint32_t
    current_advertised_receive_window() const noexcept
    {
        const std::size_t available = is_sensor_profile_
            ? receive_buffer_.window_available()
            : receive_buffer_.available();
        return static_cast<std::uint32_t>(std::min<std::size_t>(
            available, (std::numeric_limits<std::uint32_t>::max)()));
    }
    [[nodiscard]] bool should_retry_window_reopen() const noexcept
    {
        return !last_advertised_window_explicit_ && unconfirmed_zero_window_
            && current_advertised_receive_window() > 0U;
    }
    // The peer subtracts lite-ACK progress from the window of the last Full
    // ACK it received. Once that progress reaches the last window it is known
    // to hold, it may be unable to send until a newer Full ACK arrives, and
    // nothing else would make this side send one. libsrt 1.5.7 repeats a Full
    // ACK until its ACKACK arrives; this is the same repeat, limited to the
    // case that can stall.
    [[nodiscard]] bool peer_window_may_be_spent() const noexcept;
    [[nodiscard]] std::uint64_t spent_window_retry_deadline() const noexcept;
    [[nodiscard]] bool should_retry_full_acknowledgement(
        std::uint64_t now_microseconds) const noexcept
    {
        return should_retry_window_reopen()
            || now_microseconds >= spent_window_retry_deadline();
    }
    void record_full_acknowledgement_window(
        std::uint32_t acknowledgement_number, std::uint32_t advertised_window,
        bool explicit_window, std::uint64_t now_microseconds,
        SequenceNumber acknowledged_sequence) noexcept;
    [[nodiscard]] SequenceNumber limit_member_ack(
        SequenceNumber next) const noexcept;
    [[nodiscard]] ReliabilityAction make_acknowledgement(
        std::uint64_t now_microseconds,
        AcknowledgementKind kind = AcknowledgementKind::full,
        std::optional<std::uint32_t> explicit_available_packets =
            std::nullopt) noexcept;
    void set_maximum_reorder_tolerance(
        std::uint32_t packets) noexcept;
    void note_reordered_packet(
        std::size_t distance_packets,
        std::uint32_t remaining_ttl) noexcept;
    void note_ordered_packet() noexcept;
    [[nodiscard]] bool add_unsettled_receive_losses(SequenceRange range,
        std::uint32_t initial_ttl, std::size_t& added_packets,
        std::size_t* inspected = nullptr) noexcept;
    // A channel can recheck an isolated, immediately reportable gap once
    // before leaving its current nonblocking receive slice.
    [[nodiscard]] bool opens_single_immediate_gap(
        SequenceNumber seq) const noexcept
    {
        return seq.distance_from(highest_received_sequence_) == 2
            && receive_loss_list_.empty()
            && packet_filter_policy_.effective_arq_level()
            == PacketFilterArqLevel::always
            && (!live_options_.retransmit_flag
                || reorder_tolerance_packets_ == 0U);
    }
    void receive_negative_acknowledgement(std::span<const std::byte> payload,
        std::uint64_t now_microseconds,
        ReliabilityProcessResult& result) noexcept;
    void append_pending_loss_report(ReliabilityActions& actions,
        bool action_slot_available, std::uint64_t now_microseconds) noexcept;
    void append_pending_drop_requests(ReliabilityActions& actions) noexcept;
    void compact_file_retired_prefix(bool force_live = false) noexcept;
    void compact_sensor_retired_prefix() noexcept;
    void prune_peer_window_sequence() noexcept;
    void update_loss_timer(
        std::uint64_t now_microseconds) noexcept;
    void observe_tsbpd_drift(PacketTimestamp timestamp,
        std::uint64_t arrival_microseconds, bool advance_epoch = true) noexcept;

    SendBuffer send_buffer_;
    SequenceNumber initial_send_sequence_;
    // ACK floor for pending drop requests, including local epoch adjustments.
    SequenceNumber peer_acknowledged_sequence_;
    std::uint64_t validated_peer_ack_position_ = 0;
    bool group_ack_tracking_enabled_ = false;
    bool authenticated_peer_ack_known_ = false;
    std::uint64_t authenticated_peer_ack_watermark_ = 0;
    CoalescedPositionIntervals sender_dropped_ranges_ {};
    CoalescedPositionIntervals clean_ack_ranges_ {};
    bool ack_interval_overflow_ = false;
    std::uint64_t ack_interval_overflow_events_ = 0;
    std::optional<SequenceNumber> last_peer_window_sequence_;
    std::optional<std::uint32_t> last_peer_window_ack_number_;
    bool peer_uses_32bit_ack_numbers_ = false;
    ReceiveBuffer receive_buffer_;
    // Construction-sized balanced identity index with subtree deadlines.
    detail::PeerDropQueue pending_peer_drops_;
    // Part of a peer DROPREQ beyond the highest observed DATA sequence; it
    // is applied once later DATA proves the peer advanced that far.
    std::optional<PendingPeerDrop> peer_drop_remainder_;
    ReceiveLossList receive_loss_list_;
    ReceiveLossList filter_loss_list_;
    // Scratch space for receive-window clipping and deduplication of physical
    // and filter loss reports. Allocated at construction, never on the packet path.
    std::vector<std::uint8_t> filter_loss_bitmap_;
    std::vector<SequenceRange> filter_loss_ranges_;
    // Bounded Full-ACK history. Sustained high ACK rates or long RTTs can
    // still evict records; File mode retains prompt per-packet Full ACKs.
    AcknowledgementTracker acknowledgement_tracker_ {512};
    std::uint32_t last_advertised_receive_window_packets_ = 0;
    std::uint64_t zero_window_generation_ = 0;
    bool unconfirmed_zero_window_ = false;
    bool last_advertised_window_explicit_ = false;
    // Newest Full ACK that an ACKACK confirmed, and the newest one sent.
    struct ConfirmedFullAcknowledgement {
        std::uint32_t acknowledgement_number = 0;
        std::uint32_t advertised_window = 0;
        SequenceNumber acknowledged_sequence {};
    };
    std::optional<ConfirmedFullAcknowledgement> confirmed_full_acknowledgement_;
    std::uint32_t last_full_acknowledgement_number_ = 0;
    std::uint64_t last_full_acknowledgement_microseconds_ = 0;
    RttEstimator rtt_;
    ControlTimerScheduler timer_scheduler_;
    SenderRetransmissionTimer sender_retransmission_timer_;
    static constexpr std::size_t pending_nak_capacity =
        maximum_loss_words_per_packet * 2U;
    std::array<SequenceRange, pending_nak_capacity + 1U> pending_naks_ {};
    std::size_t pending_nak_count_ = 0;
    SequenceNumber pending_nak_cursor_ {};

    ArrivalRateEstimator arrival_rate_estimator_;
    std::optional<TsbpdClock> tsbpd_clock_;
    // Reliability policy belongs to the transport profile, independently of
    // which built-in or extension implementation calculates its sending rate.
    enum class ReliabilityMode : std::uint8_t { unconfigured, live, file };
    ReliabilityMode reliability_mode_ = ReliabilityMode::unconfigured;
    bool is_sensor_profile_ = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    std::unique_ptr<extensions::ControllerInstance,
        extensions::SessionControllerDeleter>
        experimental_controller_;
    Error experimental_error_ = Error::none;
    std::uint64_t experimental_rate_ = 0;
    std::uint32_t experimental_window_ = 0;
    std::uint32_t experimental_window_ceiling_ = 0;
    [[nodiscard]] Error experimental_feedback(
        extensions::ControllerEventKind kind, std::uint64_t now,
        std::uint64_t acknowledged_bytes = 0,
        std::uint32_t lost_packets = 0) noexcept;
#endif
    std::optional<LiveRateController> live_rate_controller_;
    std::optional<FileRateController> file_rate_controller_;
    SequenceNumber highest_received_sequence_{};
    std::optional<SequenceNumber> member_receive_horizon_;
    // Highest DATA sequence seen on the wire, including packets rejected
    // as beyond the receive window. Bounds how far an unauthenticated
    // DROPREQ may advance acknowledgement and window.
    SequenceNumber peer_send_horizon_ {};
    std::optional<SequenceNumber> probe_first_sequence_;
    std::uint64_t probe_first_arrival_microseconds_ = 0;
    NegotiatedLiveOptions live_options_{};
    std::uint32_t sender_drop_threshold_microseconds_ = 0;
    std::uint32_t maximum_reorder_tolerance_packets_ = 0;
    std::uint32_t reorder_tolerance_packets_ = 0;
    std::uint64_t reorder_tolerance_revision_ = 0;
    std::size_t reorder_distance_packets_ = 0;
    std::uint32_t consecutive_early_reorders_ = 0;
    std::uint32_t consecutive_ordered_packets_ = 0;
    bool periodic_nak_enabled_ = true;
    bool efficient_retransmission_ = false;
    bool peer_periodic_nak_ = false;
    bool drift_tracer_enabled_ = true;
    // Mirrors the component study's ProbeClock: idle reference (submission
    // time of the last original), next due time, and the entries and fired
    // probes of the current idle period (at most parity::probe_limit).
    struct TailProbeClock {
        std::optional<std::uint64_t> idle;
        std::optional<std::uint64_t> due;
        unsigned entries = 0;
        unsigned fired = 0;
    };
    FecPolicy fec_policy_ = FecPolicy::always;
    bool tail_probe_enabled_ = false;
    TailProbeClock tail_probe_ {};
    std::uint64_t tail_probes_fired_total_ = 0;
    PacketFilterPolicy packet_filter_policy_{};
    std::uint64_t next_sensor_retirement_repeat_microseconds_ = 0;
    std::optional<DropRequest> file_retired_prefix_;
    // The last compacted group gap blocks replay until a real peer ACK.
    std::optional<SequenceNumber> compacted_group_gap_;
    // Expired contiguous prefix detached from the payload ring. Constant
    // storage, bounded sequence distance, single-sequence wire retirements.
    std::optional<SequenceRange> sensor_retired_prefix_;
    SequenceNumber sensor_prefix_repeat_cursor_ {};
    std::size_t sensor_prefix_repeat_remaining_ = 0;
    std::uint64_t drift_correction_count_ = 0;
    std::int64_t total_drift_correction_microseconds_ = 0;
    bool npd_enabled_ = false;
    std::uint64_t npd_deleted_units_ = 0;
    std::uint32_t peer_socket_id_ = 0;
    std::uint32_t next_message_number_ = 1;
    AcknowledgementNumberGenerator acknowledgement_numbers_;
    bool has_received_data_ = false;
    bool message_api_ = true;
};

[[nodiscard]] ControlEncodeResult encode_reliability_action(
    const ReliabilityAction& action,
    PacketTimestamp timestamp,
    std::uint32_t destination_socket_id,
    std::span<std::byte> destination) noexcept;

[[nodiscard]] ControlEncodeResult encode_reliability_action(
    const ReliabilityAction& action,
    std::span<const SequenceRange> loss_ranges,
    PacketTimestamp timestamp,
    std::uint32_t destination_socket_id,
    std::span<std::byte> destination) noexcept;

} // namespace robotweax::srt
