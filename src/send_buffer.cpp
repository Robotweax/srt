#include "robotweax/srt/send_buffer.hpp"

#include "sender_drop_trace.hpp"
#include "robotweax/srt/connection_group.hpp"

#include <algorithm>
#include <bit>
#include <cassert>
#include <stdexcept>
#include <limits>
#include <memory>

namespace robotweax::srt {
namespace {
std::size_t checked_send_capacity(
    std::size_t capacity_packets, std::size_t maximum_payload_size)
{
    if (capacity_packets == 0U || capacity_packets >= SequenceNumber::half_range
        || maximum_payload_size == 0U
        || maximum_payload_size > maximum_data_payload_size) {
        throw std::invalid_argument("invalid send-buffer dimensions");
    }
    return capacity_packets;
}
} // namespace

SendBuffer& SendBuffer::operator=(const SendBuffer& other)
{
    if (this != &other) {
        SendBuffer copy(other);
        *this = std::move(copy);
    }
    return *this;
}

SendBuffer::SendBuffer(SequenceNumber initial_sequence,
    std::size_t capacity_packets, std::size_t maximum_payload_size)
    : dropped_counts_(
          checked_send_capacity(capacity_packets, maximum_payload_size) + 1U)
    , payloads_(capacity_packets)
    , slots_(capacity_packets)
    , retransmission_queue_(capacity_packets)
    , drop_request_queue_(capacity_packets)
    , first_sequence_(initial_sequence)
    , capacity_(capacity_packets)
    , maximum_payload_size_(maximum_payload_size)
{
}

bool SendBuffer::synchronize_empty(
    SequenceNumber next_sequence) noexcept
{
    if (sequence_span_ != 0U || occupied_count_ != 0U) {
        return this->next_sequence() == next_sequence;
    }
    const auto skipped = (next_sequence.value() - first_sequence_.value())
        & SequenceNumber::mask;
    if (skipped
        > std::numeric_limits<std::uint64_t>::max() - next_sequence_position_) {
        return false;
    }
    next_sequence_position_ += skipped;
    first_sequence_ = next_sequence;
    head_ = 0U;
    next_unsent_offset_ = 0U;
    buffered_plaintext_bytes_ = 0U;
    expiring_packet_count_ = 0U;
    retained_drop_count_ = 0U;
    first_buffered_enqueue_microseconds_ = 0U;
    last_buffered_enqueue_microseconds_ = 0U;
    return true;
}

Error SendBuffer::enqueue_message(
    std::span<const std::byte> message,
    std::uint32_t message_number,
    PacketTimestamp timestamp,
    std::uint32_t destination_socket_id,
    bool in_order,
    std::uint64_t enqueue_microseconds,
    std::uint64_t expiration_microseconds) noexcept
{
    if (message.empty()) {
        return Error::invalid_state;
    }
    const std::size_t packet_count = message.size() <= maximum_payload_size_
        ? 1U
        : (message.size() + maximum_payload_size_ - 1U) / maximum_payload_size_;
    if (packet_count > available()) {
        return Error::buffer_too_small;
    }

    if (packet_count
        > std::numeric_limits<std::uint64_t>::max() - next_sequence_position_) {
        return Error::invalid_state;
    }
    std::size_t consumed = 0;
    for (std::size_t packet_index = 0; packet_index < packet_count; ++packet_index) {
        const std::size_t slot_index = wrap(head_, sequence_span_);
        auto& slot = slots_[slot_index];
        std::construct_at(&slot.metadata.live);
        const std::size_t payload_size = std::min(
            maximum_payload_size_, message.size() - consumed);
        const bool first = packet_index == 0U;
        const bool last = packet_index + 1U == packet_count;
        const MessageBoundary boundary = first && last
            ? MessageBoundary::solo
            : (first ? MessageBoundary::first
                     : (last ? MessageBoundary::last : MessageBoundary::subsequent));

        ++next_sequence_position_;
        slot.header = {
            .sequence = first_sequence_.advanced(
                static_cast<std::uint32_t>(sequence_span_)),
            .message_number = message_number & 0x03ff'ffffU,
            .boundary = boundary,
            .in_order = in_order,
            .encryption_key = EncryptionKey::none,
            .retransmitted = false,
            .timestamp = timestamp,
            .destination_socket_id = destination_socket_id,
        };
        slot.payload_index =
            payloads_.acquire(message.subspan(consumed, payload_size));
        slot.payload_size = static_cast<std::uint16_t>(payload_size);
        slot.plaintext_size = static_cast<std::uint16_t>(payload_size);
        slot.protection_mode = CryptoMode::automatic;
        slot.occupied = true;
        slot.dropped = false;
        slot.sent = false;
        slot.submitted = false;
        slot.external_original = false;
        slot.unicast_pending = false;
        slot.unicast_selected = false;
        slot.multicast_pending = false;
        slot.group_abandoned = false;
        slot.group_recovery_gap = false;
        slot.has_retransmission_send_time = false;
        slot.metadata.live.last_retransmission_send_microseconds = 0;
        slot.retransmission_queued = false;
        slot.enqueue_microseconds = enqueue_microseconds;
        slot.metadata.live.expiration_microseconds = expiration_microseconds;
        consumed += payload_size;
        if (occupied_count_ == 0U) {
            first_buffered_enqueue_microseconds_ = enqueue_microseconds;
        }
        last_buffered_enqueue_microseconds_ = enqueue_microseconds;
        ++sequence_span_;
        ++occupied_count_;
        ++ordinary_unsent_count_;
        buffered_plaintext_bytes_ += payload_size;
        if (expiration_microseconds != 0U) {
            if (expiring_packet_count_ == 0U
                || expiration_microseconds
                    < earliest_expiration_microseconds_) {
                earliest_expiration_microseconds_ = expiration_microseconds;
            }
            ++expiring_packet_count_;
        }
    }
    return Error::none;
}

Error SendBuffer::preflight_group_original(SequenceNumber sequence,
    std::size_t plaintext_size, CryptoMode mode) const noexcept
{
    const auto* suite = crypto_suite_for_mode(mode);
    if ((mode != CryptoMode::automatic && suite == nullptr)
        || sequence != next_sequence() || plaintext_size == 0U
        || plaintext_size > maximum_payload_size_
        || (suite
            && plaintext_size
                > maximum_data_payload_size - suite->authentication_tag_size)
        || next_sequence_position_ == std::numeric_limits<std::uint64_t>::max()
        || ordinary_unsent_count_ != 0U)
        return Error::invalid_state;
    return available() == 0U ? Error::buffer_too_small : Error::none;
}

Error SendBuffer::import_group_original(const DataHeader& header,
    std::span<const std::byte> wire_payload, std::size_t plaintext_size,
    CryptoMode mode, std::uint64_t enqueue_microseconds,
    std::uint64_t expiration_microseconds,
    GroupOriginalDelivery delivery) noexcept
{
    if (static_cast<unsigned>(delivery)
            > static_cast<unsigned>(GroupOriginalDelivery::overlap)
        || header.retransmitted || header.message_number == 0U
        || header.message_number > 0x03ff'ffffU
        || static_cast<unsigned>(header.boundary) > 3U
        || (header.destination_socket_id & group_handle_mask) == 0U
        || (mode == CryptoMode::automatic
                ? header.encryption_key != EncryptionKey::none
                : (header.encryption_key != EncryptionKey::even
                      && header.encryption_key != EncryptionKey::odd)))
        return Error::invalid_state;
    const auto checked =
        preflight_group_original(header.sequence, plaintext_size, mode);
    if (checked != Error::none)
        return checked;
    const auto* suite = crypto_suite_for_mode(mode);
    const auto tag_size = suite ? suite->authentication_tag_size : 0U;
    if (wire_payload.size() != plaintext_size + tag_size)
        return Error::invalid_payload_size;
    auto& slot = slots_[wrap(head_, sequence_span_)];
    slot = Slot {};
    slot.header = header;
    ++next_sequence_position_;
    slot.payload_index = payloads_.acquire(wire_payload);
    slot.payload_size = static_cast<std::uint16_t>(wire_payload.size());
    slot.plaintext_size = static_cast<std::uint16_t>(plaintext_size);
    slot.protection_mode = mode;
    slot.occupied = true;
    // The group owns immutable bytes on both paths. Multicast-only slots skip
    // member selection; neither path authorizes ACKs before UDP submission.
    slot.sent = delivery == GroupOriginalDelivery::multicast;
    slot.external_original = true;
    slot.unicast_pending = delivery != GroupOriginalDelivery::multicast;
    slot.multicast_pending = delivery != GroupOriginalDelivery::unicast;
    slot.enqueue_microseconds = enqueue_microseconds;
    slot.metadata.live.expiration_microseconds = expiration_microseconds;
    if (occupied_count_ == 0U)
        first_buffered_enqueue_microseconds_ = enqueue_microseconds;
    last_buffered_enqueue_microseconds_ = enqueue_microseconds;
    ++sequence_span_;
    if (slot.unicast_pending)
        ++pending_group_unicast_count_;
    else if (next_unsent_offset_ == sequence_span_ - 1U)
        next_unsent_offset_ = sequence_span_;
    ++occupied_count_;
    packets_in_flight_ += static_cast<std::size_t>(slot.sent);
    ++external_unsubmitted_count_;
    buffered_plaintext_bytes_ += plaintext_size;
    if (expiration_microseconds != 0U) {
        if (expiring_packet_count_ == 0U
            || expiration_microseconds < earliest_expiration_microseconds_)
            earliest_expiration_microseconds_ = expiration_microseconds;
        ++expiring_packet_count_;
    }
    return Error::none;
}

StreamEnqueueResult SendBuffer::enqueue_stream(
    std::span<const std::byte> bytes,
    std::uint32_t message_number,
    PacketTimestamp timestamp,
    std::uint32_t destination_socket_id,
    std::uint64_t enqueue_microseconds) noexcept
{
    if (bytes.empty()) {
        return {.error = Error::invalid_state};
    }
    if (available() == 0U) {
        return {.error = Error::buffer_too_small};
    }
    const std::size_t maximum_accepted =
        available() * maximum_payload_size_;
    const std::size_t accepted =
        std::min(bytes.size(), maximum_accepted);
    const auto error = enqueue_message(bytes.first(accepted),
        message_number, timestamp, destination_socket_id, true,
        enqueue_microseconds);
    return {
        .error = error,
        .bytes_accepted = error == Error::none ? accepted : 0U,
    };
}

SendBuffer::Slot* SendBuffer::find(SequenceNumber sequence) noexcept
{
    const std::int32_t signed_offset = sequence.distance_from(first_sequence_);
    if (signed_offset < 0) {
        return nullptr;
    }
    const auto offset = static_cast<std::size_t>(signed_offset);
    if (offset >= sequence_span_) {
        return nullptr;
    }
    auto& slot = slots_[wrap(head_, offset)];
    return slot.occupied ? &slot : nullptr;
}

void SendBuffer::discard_slot(
    Slot& slot, bool retain_drop_marker) noexcept
{
    const bool was_dropped = slot.dropped;
    if (slot.occupied) {
        if (!slot.external_original && !slot.sent)
            --ordinary_unsent_count_;
        if (!slot.external_original && slot.sent && !slot.submitted)
            --ordinary_unsubmitted_sent_count_;
        if (slot.unicast_pending || slot.unicast_selected)
            --pending_group_unicast_count_;
        if (slot.external_original && !slot.submitted)
            --external_unsubmitted_count_;
        payloads_.release(slot.payload_index);
        if (slot.sent) {
            --packets_in_flight_;
        }
        buffered_plaintext_bytes_ -= slot.plaintext_size;
        if (slot.metadata.live.expiration_microseconds != 0U) {
            --expiring_packet_count_;
        }
        --occupied_count_;
        if (occupied_count_ == 0U) {
            first_buffered_enqueue_microseconds_ = 0U;
            last_buffered_enqueue_microseconds_ = 0U;
        }
    }
    slot.occupied = false;
    slot.dropped = retain_drop_marker;
    if (was_dropped != retain_drop_marker) {
        const auto position = static_cast<std::size_t>(&slot - slots_.data());
        for (auto index = position + 1U; index < dropped_counts_.size();
            index += index & (~index + 1U)) {
            if (retain_drop_marker)
                ++dropped_counts_[index];
            else
                --dropped_counts_[index];
        }
        if (retain_drop_marker) {
            ++retained_drop_count_;
        } else {
            --retained_drop_count_;
        }
    }
    slot.drop_request_queued = false;
    slot.sent = false;
    slot.submitted = false;
    slot.group_recovery_gap = retain_drop_marker
        && (slot.group_recovery_gap
            || (slot.external_original && !slot.group_abandoned));
    slot.external_original = false;
    slot.unicast_pending = slot.unicast_selected = false;
    slot.multicast_pending = false;
    slot.group_abandoned = retain_drop_marker && slot.group_abandoned;
    slot.retransmission_queued = false;
    slot.has_retransmission_send_time = false;
    if (retain_drop_marker) {
        if (!was_dropped) {
            std::construct_at(&slot.metadata.dropped);
        }
    } else {
        std::construct_at(&slot.metadata.live);
    }
    if (!retain_drop_marker) {
        slot.payload_size = 0;
        slot.plaintext_size = 0;
        slot.protection_mode = CryptoMode::automatic;
        slot.enqueue_microseconds = 0;
        slot.metadata.live.expiration_microseconds = 0;
    }
}

void SendBuffer::refresh_first_buffered_enqueue_time() noexcept
{
    if (occupied_count_ == 0U) {
        first_buffered_enqueue_microseconds_ = 0U;
        last_buffered_enqueue_microseconds_ = 0U;
        return;
    }
    const std::size_t offset = first_occupied_offset();
    if (offset < sequence_span_) {
        first_buffered_enqueue_microseconds_ =
            slots_[wrap(head_, offset)].enqueue_microseconds;
    }
}

void SendBuffer::refresh_buffered_enqueue_time_bounds() noexcept
{
    refresh_first_buffered_enqueue_time();
    if (occupied_count_ == 0U) {
        return;
    }
    for (std::size_t offset = sequence_span_; offset > 0U; --offset) {
        const auto& slot = slots_[wrap(head_, offset - 1U)];
        if (slot.occupied) {
            last_buffered_enqueue_microseconds_ = slot.enqueue_microseconds;
            return;
        }
    }
}

void SendBuffer::compact_drop_request_queue() noexcept
{
    const std::size_t original_head = drop_request_head_;
    std::size_t kept = 0;
    for (std::size_t index = 0; index < drop_request_size_; ++index) {
        const SequenceNumber sequence =
            drop_request_queue_[wrap(original_head, index)];
        const std::int32_t signed_offset =
            sequence.distance_from(first_sequence_);
        if (signed_offset < 0
            || static_cast<std::size_t>(signed_offset) >= sequence_span_) {
            continue;
        }
        auto& slot =
            slots_[wrap(head_, static_cast<std::size_t>(signed_offset))];
        if (slot.dropped && slot.drop_request_queued) {
            drop_request_queue_[wrap(original_head, kept)] = sequence;
            ++kept;
        }
    }
    if (kept == 0U) {
        drop_request_head_ = 0U;
    }
    drop_request_size_ = kept;
}

bool SendBuffer::queue_drop_request(SequenceNumber sequence) noexcept
{
    const std::int32_t signed_offset = sequence.distance_from(first_sequence_);
    if (signed_offset < 0
        || static_cast<std::size_t>(signed_offset) >= sequence_span_) {
        return false;
    }

    std::size_t first_offset = static_cast<std::size_t>(signed_offset);
    auto& candidate = slots_[wrap(head_, first_offset)];
    if (!candidate.dropped) {
        return false;
    }
    const auto message_offset =
        candidate.metadata.dropped.message_first.distance_from(first_sequence_);
    first_offset = static_cast<std::size_t>(std::max(message_offset, 0));

    auto& first = slots_[wrap(head_, first_offset)];
    if (first.drop_request_queued) {
        return true;
    }
    if (drop_request_size_ == capacity()) {
        compact_drop_request_queue();
        if (drop_request_size_ == capacity()) {
            return false;
        }
    }
    const std::size_t tail = wrap(drop_request_head_, drop_request_size_);
    drop_request_queue_[tail] =
        first_sequence_.advanced(static_cast<std::uint32_t>(first_offset));
    ++drop_request_size_;
    first.drop_request_queued = true;
    return true;
}

void SendBuffer::compact_retransmission_queue() noexcept
{
    // Reads and writes both walk the ring from the head. Writing from
    // physical index 0 instead would overwrite entries not yet read when
    // the head is not at 0, losing queued sequences whose slots keep
    // retransmission_queued set and can then never be re-queued.
    std::size_t kept = 0;
    for (std::size_t index = 0; index < retransmission_size_; ++index) {
        const auto sequence =
            retransmission_queue_[wrap(retransmission_head_, index)];
        const auto* slot = find(sequence);
        if (slot != nullptr && slot->retransmission_queued) {
            retransmission_queue_[wrap(retransmission_head_, kept)] = sequence;
            ++kept;
        }
    }
    retransmission_size_ = kept;
}

bool SendBuffer::queue_retransmission(
    SequenceNumber sequence, bool new_work) noexcept
{
    const std::int32_t signed_offset =
        sequence.distance_from(first_sequence_);
    if (signed_offset < 0
        || static_cast<std::size_t>(signed_offset) >= sequence_span_) {
        return false;
    }
    auto& stored = slots_[wrap(head_, static_cast<std::size_t>(signed_offset))];
    if (stored.dropped) {
        return queue_drop_request(sequence);
    }
    if (!stored.occupied) {
        return false;
    }
    auto* slot = &stored;
    if (slot->external_original && !slot->submitted)
        return false;
    if (!slot->sent || slot->retransmission_queued) {
        return true;
    }
    if (retransmission_size_ == capacity()) {
        compact_retransmission_queue();
        if (retransmission_size_ == capacity()) {
            return false;
        }
    }
    const std::size_t tail = wrap(retransmission_head_, retransmission_size_);
    retransmission_queue_[tail] = sequence;
    ++retransmission_size_;
    if (new_work)
        ++retransmission_revision_;
    slot->retransmission_queued = true;
    return true;
}

std::optional<OutboundPacket> SendBuffer::peek_new_packet() const noexcept
{
    for (auto offset = next_unsent_offset_; offset < sequence_span_; ++offset) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (slot.occupied && (!slot.sent || slot.unicast_pending)) {
            return OutboundPacket {.header = slot.header,
                .payload = payloads_.get(slot.payload_index),
                .sequence_position = sequence_position_at(offset),
                .canonical_group = slot.external_original,
                .plaintext_size = slot.plaintext_size};
        }
    }
    return std::nullopt;
}

std::optional<OutboundPacket> SendBuffer::next_packet(
    bool defer_retransmission_commit, bool allow_retransmission,
    std::uint64_t now_microseconds) noexcept
{
    while (allow_retransmission && retransmission_size_ > 0U) {
        const auto sequence = retransmission_queue_[retransmission_head_];
        retransmission_head_ = wrap(retransmission_head_, 1U);
        --retransmission_size_;
        auto* slot = find(sequence);
        if (slot == nullptr || !slot->retransmission_queued) {
            continue;
        }
        // A prepared UDP retry is still outstanding until successful wire
        // submission. Repeated NAKs must not queue another copy behind it.
        slot->retransmission_queued = defer_retransmission_commit;
        auto header = slot->header;
        header.retransmitted = true;
        return OutboundPacket {
            .header = header,
            .payload = payloads_.get(slot->payload_index),
            .sequence_position = sequence_position_of(*slot),
            .canonical_group = slot->external_original,
            .plaintext_size = slot->plaintext_size,
        };
    }

    while (next_unsent_offset_ < sequence_span_) {
        const auto offset = next_unsent_offset_;
        auto& slot = slots_[wrap(head_, offset)];
        ++next_unsent_offset_;
        if (slot.occupied && (!slot.sent || slot.unicast_pending)) {
            if (!slot.sent)
                ++packets_in_flight_;
            slot.sent = true;
            if (slot.external_original) {
                slot.unicast_pending = false;
                slot.unicast_selected = true;
            } else {
                --ordinary_unsent_count_;
                ++ordinary_unsubmitted_sent_count_;
                if (!defer_retransmission_commit)
                    record_submission(slot);
                slot.first_send_microseconds = now_microseconds;
            }
            return OutboundPacket {
                .header = slot.header,
                .payload = payloads_.get(slot.payload_index),
                .sequence_position = sequence_position_at(offset),
                .canonical_group = slot.external_original,
                .plaintext_size = slot.plaintext_size,
            };
        }
    }
    return std::nullopt;
}

std::optional<OutboundPacket> SendBuffer::peek_retransmission_packet() noexcept
{
    while (retransmission_size_ != 0U) {
        auto* slot = find(retransmission_queue_[retransmission_head_]);
        if (slot != nullptr && slot->retransmission_queued) {
            auto header = slot->header;
            header.retransmitted = true;
            return OutboundPacket {.header = header,
                .payload = payloads_.get(slot->payload_index),
                .sequence_position = sequence_position_of(*slot),
                .canonical_group = slot->external_original,
                .plaintext_size = slot->plaintext_size};
        }
        retransmission_head_ = wrap(retransmission_head_, 1U);
        --retransmission_size_;
    }
    return std::nullopt;
}

void SendBuffer::requeue_prepared_retransmission(
    SequenceNumber sequence) noexcept
{
    if (auto* slot = find(sequence); slot != nullptr) {
        slot->retransmission_queued = false;
        (void)queue_retransmission(sequence, false);
    }
}

bool SendBuffer::retains_packet(SequenceNumber sequence) const noexcept
{
    const auto offset = sequence.distance_from(first_sequence_);
    return offset >= 0 && static_cast<std::size_t>(offset) < sequence_span_
        && slots_[wrap(head_, static_cast<std::size_t>(offset))].occupied;
}

std::span<std::byte> SendBuffer::mutable_datagram_storage(
    SequenceNumber sequence) noexcept
{
    Slot* slot = find(sequence);
    if (slot == nullptr || !slot->occupied || slot->dropped) {
        return {};
    }
    return payloads_.frame_capacity(slot->payload_index);
}

Error SendBuffer::preserve_encrypted_payload(
    SequenceNumber sequence,
    EncryptionKey key,
    std::span<const std::byte> ciphertext) noexcept
{
    return preserve_protected_payload(
        sequence, key, CryptoMode::aes_ctr, ciphertext);
}

Error SendBuffer::preserve_protected_payload(SequenceNumber sequence,
    EncryptionKey key, CryptoMode mode,
    std::span<const std::byte> protected_payload) noexcept
{
    Slot* slot = find(sequence);
    const CryptoSuite* suite = crypto_suite_for_mode(mode);
    if (slot == nullptr || !slot->sent || suite == nullptr
        || (key != EncryptionKey::even && key != EncryptionKey::odd)) {
        return Error::invalid_state;
    }
    if (slot->plaintext_size
        > maximum_data_payload_size - suite->authentication_tag_size) {
        return Error::buffer_too_small;
    }
    const std::size_t expected_size =
        slot->plaintext_size + suite->authentication_tag_size;
    if (protected_payload.size() != expected_size) {
        return Error::invalid_payload_size;
    }
    if (slot->header.encryption_key != EncryptionKey::none) {
        const auto existing = payloads_.get(slot->payload_index);
        return slot->header.encryption_key == key
                && slot->protection_mode == mode
                && slot->payload_size == protected_payload.size()
                && (protected_payload.data() == existing.data()
                    || std::equal(protected_payload.begin(),
                        protected_payload.end(), existing.begin()))
            ? Error::none
            : Error::invalid_state;
    }
    payloads_.store(slot->payload_index, protected_payload);
    slot->payload_size = static_cast<std::uint16_t>(protected_payload.size());
    slot->protection_mode = mode;
    slot->header.encryption_key = key;
    return Error::none;
}

bool SendBuffer::has_pending_retransmission() noexcept
{
    // Entries whose packet was acknowledged or dropped stay in the ring
    // until they reach the head. Discard them here, as the peek path does,
    // so a burst of stale entries is walked once instead of on every query.
    while (retransmission_size_ != 0U) {
        const auto* slot = find(retransmission_queue_[retransmission_head_]);
        if (slot != nullptr && slot->retransmission_queued) {
            return true;
        }
        retransmission_head_ = wrap(retransmission_head_, 1U);
        --retransmission_size_;
    }
    return false;
}

void SendBuffer::record_submission(Slot& slot) noexcept
{
    if (!slot.submitted && !slot.external_original) {
        --ordinary_unsubmitted_sent_count_;
    }
    slot.submitted = true;
    const auto position = sequence_position_of(slot);
    if (!highest_submitted_ || position > highest_submitted_->sequence_position)
        highest_submitted_ =
            GroupOriginalSubmission {slot.header.sequence, position};
}

void SendBuffer::note_packet_submitted(SequenceNumber sequence) noexcept
{
    if (auto* slot = find(sequence);
        slot != nullptr && slot->sent && !slot->external_original) {
        record_submission(*slot);
    }
}

std::optional<SendBuffer::GroupOriginalSubmission>
SendBuffer::group_original_submission(SequenceNumber sequence) const noexcept
{
    const auto offset = sequence.distance_from(first_sequence_);
    if (offset < 0 || static_cast<std::size_t>(offset) >= sequence_span_)
        return std::nullopt;
    const auto index = static_cast<std::size_t>(offset);
    const auto& slot = slots_[wrap(head_, index)];
    if (!slot.occupied || !slot.external_original)
        return std::nullopt;
    return GroupOriginalSubmission {sequence, sequence_position_at(index)};
}

std::optional<SendBuffer::GroupOriginalSubmission>
SendBuffer::first_recoverable_group_original() const noexcept
{
    for (std::size_t offset = first_occupied_offset(); offset < sequence_span_;
        ++offset) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (slot.occupied && slot.external_original && !slot.group_abandoned) {
            return GroupOriginalSubmission {
                first_sequence_.advanced(static_cast<std::uint32_t>(offset)),
                sequence_position_at(offset)};
        }
    }
    return std::nullopt;
}

bool SendBuffer::note_group_original_submitted(
    GroupOriginalSubmission submission, std::uint64_t now_microseconds) noexcept
{
    if (auto* slot = find(submission.sequence); slot != nullptr
        && slot->external_original && !slot->group_abandoned
        && sequence_position_of(*slot) == submission.sequence_position
        && slot->multicast_pending) {
        slot->multicast_pending = false;
        record_group_submission(*slot, now_microseconds);
        return true;
    }
    return false;
}

bool SendBuffer::expire_unsubmitted_group_original(
    GroupOriginalSubmission token, std::uint64_t now) noexcept
{
    auto* slot = find(token.sequence);
    if (slot == nullptr || !slot->external_original || slot->submitted
        || !slot->multicast_pending || slot->group_abandoned
        || slot->unicast_pending || slot->unicast_selected
        || sequence_position_of(*slot) != token.sequence_position) {
        return false;
    }
    slot->group_abandoned = true;
    // Use the ordinary TTL retirement path so the sender emits a DROPREQ
    // and retains a drop marker for later loss reports.
    auto& expiration = slot->metadata.live.expiration_microseconds;
    const auto deadline = std::max<std::uint64_t>(1U, now);
    if (expiration == 0U) {
        expiration = deadline;
        ++expiring_packet_count_;
    } else {
        expiration = std::min(expiration, deadline);
    }
    earliest_expiration_microseconds_ = expiring_packet_count_ == 1U
        ? expiration
        : std::min(earliest_expiration_microseconds_, expiration);
    return true;
}

void SendBuffer::record_group_submission(
    Slot& slot, std::uint64_t now_microseconds) noexcept
{
    // The first of the two delivery paths authorizes the original and starts
    // its sender-drop clock. The other path's later report leaves both alone.
    if (slot.submitted)
        return;
    if (!slot.sent) {
        slot.sent = true;
        ++packets_in_flight_;
    }
    slot.first_send_microseconds = now_microseconds;
    record_submission(slot);
    --external_unsubmitted_count_;
}

bool SendBuffer::note_group_unicast_submitted(
    GroupOriginalSubmission token, std::uint64_t now) noexcept
{
    if (auto* slot = find(token.sequence); slot && slot->external_original
        && sequence_position_of(*slot) == token.sequence_position
        && slot->unicast_selected) {
        slot->unicast_selected = false;
        --pending_group_unicast_count_;
        record_group_submission(*slot, now);
        return true;
    }
    return false;
}

std::size_t SendBuffer::new_packet_flow_count() const noexcept
{
    if (pending_group_unicast_count_ == 0U) {
        return packets_in_flight_;
    }
    const auto next = peek_new_packet();
    return next && next->canonical_group
        ? static_cast<std::size_t>(
              next->header.sequence.distance_from(first_sequence_))
        : packets_in_flight_;
}

std::optional<OutboundPacket>
SendBuffer::first_pending_group_unicast() const noexcept
{
    if (!pending_group_unicast_count_)
        return {};
    for (std::size_t offset = 0; offset < sequence_span_; ++offset) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (slot.occupied && (slot.unicast_pending || slot.unicast_selected))
            return OutboundPacket {.header = slot.header,
                .payload = payloads_.get(slot.payload_index),
                .sequence_position = sequence_position_at(offset),
                .canonical_group = true,
                .plaintext_size = slot.plaintext_size};
    }
    return {};
}

SendBuffer::GroupRecovery SendBuffer::group_recovery(
    SequenceNumber next, std::size_t limit) const noexcept
{
    if (next != next_sequence())
        return {.error = Error::invalid_state};
    if (sequence_span_ > limit)
        return {.error = Error::buffer_too_small};
    GroupRecovery result;
    for (std::size_t offset = 0; offset < sequence_span_; ++offset) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (slot.group_abandoned && (slot.occupied || slot.dropped))
            continue;
        if (!slot.occupied || !slot.external_original)
            return {.error = Error::invalid_state};
        const auto expiration = slot.metadata.live.expiration_microseconds;
        if (expiration
            && (!result.earliest_expiration_microseconds
                || expiration < result.earliest_expiration_microseconds))
            result.earliest_expiration_microseconds = expiration;
        if (slot.unicast_pending || slot.unicast_selected)
            continue;
        if (slot.submitted)
            result.repairs +=
                static_cast<std::size_t>(!slot.retransmission_queued);
        else
            ++result.originals;
    }
    return result;
}

SendBuffer::GroupRecovery SendBuffer::recover_group_prefix(
    SequenceNumber next, std::size_t limit) noexcept
{
    const auto result = group_recovery(next, limit);
    if (result.error != Error::none)
        return result;
    for (std::size_t offset = 0; offset < sequence_span_; ++offset) {
        auto& slot = slots_[wrap(head_, offset)];
        if (!slot.occupied || slot.group_abandoned || slot.unicast_pending
            || slot.unicast_selected)
            continue;
        if (slot.submitted) {
            const auto queued = queue_retransmission(slot.header.sequence);
            assert(queued);
            (void)queued;
        } else {
            slot.unicast_pending = true;
            ++pending_group_unicast_count_;
            next_unsent_offset_ = std::min(next_unsent_offset_, offset);
        }
    }
    return result;
}

Error SendBuffer::acknowledge_submitted_before(SequenceNumber sequence) noexcept
{
    const std::int32_t signed_count = sequence.distance_from(first_sequence_);
    if (signed_count < 0) {
        return Error::none;
    }
    if (static_cast<std::size_t>(signed_count) > sequence_span_) {
        return Error::invalid_control_payload;
    }
    auto count = static_cast<std::size_t>(signed_count);
    // Steady-state fast path: when no sent slot awaits submission, every slot
    // before next_unsent_offset_ is either already submitted or a drop marker.
    if (count <= next_unsent_offset_ && ordinary_unsubmitted_sent_count_ == 0U
        && external_unsubmitted_count_ == 0U) {
        return acknowledge_before(sequence);
    }
    // Validate the whole prefix before retiring any data. Dropped messages
    // remain valid cumulative ACK progress, even if never transmitted.
    for (std::size_t index = 0; index < count; ++index) {
        const auto& slot = slots_[wrap(head_, index)];
        if (!slot.occupied || slot.submitted)
            continue;
        if (!slot.external_original)
            return Error::invalid_control_payload;
        // The group has not reported this original's UDP submission yet.
        count = index;
        break;
    }
    return acknowledge_before(
        first_sequence_.advanced(static_cast<std::uint32_t>(count)));
}

Error SendBuffer::acknowledge_before(SequenceNumber sequence) noexcept
{
    const std::int32_t signed_count = sequence.distance_from(first_sequence_);
    if (signed_count < 0) {
        return Error::none;
    }
    if (static_cast<std::size_t>(signed_count) > sequence_span_) {
        return Error::invalid_control_payload;
    }
    const auto count = static_cast<std::size_t>(signed_count);
    for (std::size_t index = 0; index < count; ++index) {
        auto& slot = slots_[wrap(head_, index)];
        discard_slot(slot);
    }
    head_ = wrap(head_, count);
    sequence_span_ -= count;
    next_unsent_offset_ -= std::min(next_unsent_offset_, count);
    first_sequence_ = sequence;
    if (count != 0U) {
        refresh_first_buffered_enqueue_time();
    }
    return Error::none;
}

std::optional<SequenceNumber>
SendBuffer::first_unsubmitted_group_original() const noexcept
{
    if (external_unsubmitted_count_ == 0U)
        return std::nullopt;
    for (std::size_t offset = 0; offset < sequence_span_; ++offset) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (slot.occupied && slot.external_original && !slot.submitted)
            return first_sequence_.advanced(static_cast<std::uint32_t>(offset));
    }
    return std::nullopt;
}

std::size_t SendBuffer::dropped_prefix(std::size_t end) const noexcept
{
    std::size_t result = 0;
    for (; end != 0U; end -= end & (~end + 1U))
        result += dropped_counts_[end];
    return result;
}

std::size_t SendBuffer::first_occupied_offset() const noexcept
{
    if (occupied_count_ == 0U || sequence_span_ == 0U) {
        return sequence_span_;
    }
    if (slots_[head_].occupied) {
        return 0U;
    }
    auto first_non_dropped_from =
        [this](std::size_t start) noexcept -> std::size_t {
        const std::size_t target_non_dropped = start - dropped_prefix(start);
        std::size_t index = 0U;
        std::size_t non_dropped = 0U;
        for (std::size_t step = std::bit_floor(capacity()); step != 0U;
            step >>= 1U) {
            const std::size_t next = index + step;
            if (next <= capacity()) {
                const std::size_t span_non_dropped =
                    step - static_cast<std::size_t>(dropped_counts_[next]);
                if (non_dropped + span_non_dropped <= target_non_dropped) {
                    index = next;
                    non_dropped += span_non_dropped;
                }
            }
        }
        return index;
    };
    std::size_t physical = first_non_dropped_from(head_);
    if (physical == capacity()) {
        physical = first_non_dropped_from(0U);
    }
    const std::size_t offset =
        physical >= head_ ? physical - head_ : physical + capacity_ - head_;
    assert(offset < sequence_span_ && slots_[physical].occupied);
    return offset;
}

Error SendBuffer::validate_retransmission_range(
    SequenceRange range) const noexcept
{
    const std::int32_t signed_count = range.last.distance_from(range.first);
    const std::int32_t first_offset =
        range.first.distance_from(first_sequence_);
    const std::int32_t last_offset = range.last.distance_from(first_sequence_);
    if (signed_count < 0 || first_offset < 0 || last_offset < first_offset
        || static_cast<std::size_t>(last_offset) >= sequence_span_) {
        return Error::invalid_control_payload;
    }

    if (external_unsubmitted_count_ != 0U) {
        // An external original bypasses member selection, but acceptance is
        // not evidence that it reached UDP. Preserve the existing fast path
        // for ordinary send buffers and fully submitted group histories.
        for (auto offset = static_cast<std::size_t>(first_offset);
            offset <= static_cast<std::size_t>(last_offset); ++offset) {
            const auto& slot = slots_[wrap(head_, offset)];
            if (slot.occupied && slot.external_original && !slot.submitted)
                return Error::invalid_control_payload;
        }
    }

    // Original DATA is emitted in order. Everything below the cursor is
    // already sent or a tombstone. Only the unsent tail needs a drop count.
    const auto begin =
        std::max(static_cast<std::size_t>(first_offset), next_unsent_offset_);
    const auto end = static_cast<std::size_t>(last_offset) + 1U;
    if (begin < end) {
        const auto physical = wrap(head_, begin);
        const auto count = end - begin;
        const auto first_count = std::min(count, capacity() - physical);
        const auto dropped = dropped_prefix(physical + first_count)
            - dropped_prefix(physical) + dropped_prefix(count - first_count);
        if (dropped != count)
            return Error::invalid_control_payload;
    }
    return Error::none;
}

Error SendBuffer::request_retransmission(SequenceRange range,
    std::size_t* newly_queued_packets, std::size_t* newly_queued_bytes,
    std::uint64_t now_microseconds,
    std::uint64_t minimum_repeat_microseconds) noexcept
{
    if (newly_queued_packets != nullptr) {
        *newly_queued_packets = 0U;
    }
    if (newly_queued_bytes != nullptr) {
        *newly_queued_bytes = 0U;
    }
    const Error validation = validate_retransmission_range(range);
    if (validation != Error::none) {
        return validation;
    }
    const auto count =
        static_cast<std::uint32_t>(range.last.distance_from(range.first)) + 1U;
    for (std::uint32_t index = 0; index < count; ++index) {
        const SequenceNumber sequence =
            range.first.advanced(index);
        const auto* slot = find(sequence);
        if (slot != nullptr && !slot->dropped
            && minimum_repeat_microseconds != 0U
            && slot->has_retransmission_send_time
            && (now_microseconds
                    < slot->metadata.live.last_retransmission_send_microseconds
                || now_microseconds
                        - slot->metadata.live
                            .last_retransmission_send_microseconds
                    < minimum_repeat_microseconds)) {
            continue;
        }
        const bool newly_queued =
            slot != nullptr && slot->sent
            && !slot->retransmission_queued;
        const std::size_t plaintext_size =
            newly_queued ? slot->plaintext_size : 0U;
        if (!queue_retransmission(sequence)) {
            return Error::invalid_control_payload;
        }
        if (newly_queued) {
            if (newly_queued_packets != nullptr) {
                ++*newly_queued_packets;
            }
            if (newly_queued_bytes != nullptr) {
                *newly_queued_bytes += plaintext_size;
            }
        }
    }
    return Error::none;
}

void SendBuffer::note_retransmission_sent(
    SequenceNumber sequence, std::uint64_t now_microseconds) noexcept
{
    auto* slot = find(sequence);
    if (slot != nullptr && slot->occupied && slot->sent) {
        slot->retransmission_queued = false;
        slot->has_retransmission_send_time = true;
        slot->metadata.live.last_retransmission_send_microseconds =
            now_microseconds;
    }
}

std::optional<std::uint64_t>
SendBuffer::oldest_outstanding_microseconds() const noexcept
{
    if (occupied_count_ == 0U || sequence_span_ == 0U)
        return std::nullopt;
    // Originals are sent in sequence order, so the first live slot is the
    // oldest. Skip leading expired-TTL tombstones, which hold no payload.
    const std::size_t offset = first_occupied_offset();
    if (offset >= sequence_span_) {
        return std::nullopt;
    }
    const auto& slot = slots_[wrap(head_, offset)];
    const bool sent = slot.sent && !(slot.external_original && !slot.submitted);
    return sent ? slot.first_send_microseconds : slot.enqueue_microseconds;
}

bool SendBuffer::request_retransmission_of_last_sent() noexcept
{
    for (std::size_t offset = sequence_span_; offset > 0U; --offset) {
        const auto& slot = slots_[wrap(head_, offset - 1U)];
        if (slot.occupied && slot.sent && !slot.dropped
            && (!slot.external_original || slot.submitted)) {
            return queue_retransmission(slot.header.sequence);
        }
    }
    return false;
}

std::size_t SendBuffer::request_retransmission_of_all_sent() noexcept
{
    std::size_t queued = 0;
    for (std::size_t offset = 0; offset < sequence_span_; ++offset) {
        auto& slot = slots_[wrap(head_, offset)];
        if (!slot.occupied || !slot.sent
            || (slot.external_original && !slot.submitted)
            || slot.retransmission_queued) {
            continue;
        }
        if (!queue_retransmission(slot.header.sequence)) {
            break;
        }
        ++queued;
    }
    return queued;
}

std::optional<SendDropResult> SendBuffer::next_pending_drop_request() noexcept
{
    while (drop_request_size_ > 0U) {
        const SequenceNumber sequence = drop_request_queue_[drop_request_head_];
        drop_request_head_ = wrap(drop_request_head_, 1U);
        --drop_request_size_;

        const std::int32_t signed_offset =
            sequence.distance_from(first_sequence_);
        if (signed_offset < 0
            || static_cast<std::size_t>(signed_offset) >= sequence_span_) {
            continue;
        }
        const std::size_t first_offset =
            static_cast<std::size_t>(signed_offset);
        auto& first = slots_[wrap(head_, first_offset)];
        if (!first.dropped || !first.drop_request_queued) {
            continue;
        }
        first.drop_request_queued = false;

        const auto final_offset = static_cast<std::size_t>(
            first.metadata.dropped.message_last.distance_from(first_sequence_));
        const auto bytes = first.metadata.dropped.remaining_bytes;
        return SendDropResult {
            .packets = final_offset - first_offset + 1U,
            .bytes = bytes,
            .first_message_number = first.header.message_number,
            .sequences =
                {
                    .first = sequence,
                    .last = first_sequence_.advanced(
                        static_cast<std::uint32_t>(final_offset)),
                },
        };
    }
    if (const auto range = range_drop_request_queue_.next()) {
        return SendDropResult {
            .packets = static_cast<std::size_t>(
                           range->last.distance_from(range->first))
                + 1U,
            .first_message_number = 0U,
            .sequences = *range,
        };
    }
    return std::nullopt;
}

bool SendBuffer::has_pending_drop_request() noexcept
{
    // Discard stale entries from the head only (matching
    // has_pending_retransmission) so queries stay amortized O(1).
    while (drop_request_size_ != 0U) {
        const SequenceNumber sequence = drop_request_queue_[drop_request_head_];
        const std::int32_t signed_offset =
            sequence.distance_from(first_sequence_);
        if (signed_offset >= 0
            && static_cast<std::size_t>(signed_offset) < sequence_span_) {
            const auto& slot =
                slots_[wrap(head_, static_cast<std::size_t>(signed_offset))];
            if (slot.dropped && slot.drop_request_queued) {
                return true;
            }
        }
        drop_request_head_ = wrap(drop_request_head_, 1U);
        --drop_request_size_;
    }
    drop_request_head_ = 0U;
    return !range_drop_request_queue_.empty();
}

std::size_t SendBuffer::queue_retained_drop_requests() noexcept
{
    std::size_t queued = 0U;
    for (std::size_t offset = 0U; offset < sequence_span_;) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (!slot.dropped) {
            ++offset;
            continue;
        }
        const std::uint32_t message_number = slot.header.message_number;
        if (queue_drop_request(
                first_sequence_.advanced(static_cast<std::uint32_t>(offset)))) {
            ++queued;
        }
        do {
            ++offset;
        } while (offset < sequence_span_ && slots_[wrap(head_, offset)].dropped
            && slots_[wrap(head_, offset)].header.message_number
                == message_number);
    }
    return queued;
}

std::optional<SequenceRange> SendBuffer::retired_prefix(
    std::uint32_t* first_message_number) const noexcept
{
    const std::size_t count = first_occupied_offset();
    if (count == 0U)
        return std::nullopt;
    if (first_message_number)
        *first_message_number = slots_[head_].header.message_number;
    return SequenceRange {first_sequence_,
        first_sequence_.advanced(static_cast<std::uint32_t>(count - 1U))};
}

std::optional<SequenceNumber>
SendBuffer::last_retired_group_gap() const noexcept
{
    for (auto offset = first_occupied_offset(); offset != 0U; --offset) {
        const auto& slot = slots_[wrap(head_, offset - 1U)];
        if (slot.group_recovery_gap)
            return slot.header.sequence;
    }
    return std::nullopt;
}

void SendBuffer::release_retired_prefix() noexcept
{
    if (const auto prefix = retired_prefix())
        (void)acknowledge_before(prefix->last.next());
}

bool SendBuffer::has_retained_drop() const noexcept
{
    return retained_drop_count_ != 0U;
}

std::optional<std::uint64_t>
SendBuffer::next_expiration_microseconds() const noexcept
{
    if (expiring_packet_count_ == 0U) {
        return std::nullopt;
    }
    // Mainline tracks a conservative lower bound and refines it during expiry.
    // Reuse it here so polling a finite-TTL queue does not scan every slot.
    return earliest_expiration_microseconds_;
}

bool SendBuffer::queue_range_drop_requests(
    std::span<const SequenceRange> ranges) noexcept
{
    return range_drop_request_queue_.queue(ranges);
}

SendDropResult SendBuffer::drop_messages_older_than(
    std::uint64_t cutoff_microseconds, std::uint64_t now_microseconds) noexcept
{
    SendDropResult result;
    if (occupied_count_ == 0U || sequence_span_ == 0U) {
        return result;
    }
    // Too-late packet drop abandons retained copies of packets that stayed
    // unacknowledged past the deadline after their first transmission. A
    // packet that waited in the buffer before it was first sent is not
    // abandoned for that wait: it is still sent in order, and the receiver
    // applies its own deadline. Originals are sent in sequence order, so
    // first-send times grow along the buffer and unsent packets follow the
    // sent prefix. Skip leading expired-TTL tombstones when inspecting the
    // oldest retained live message.
    const std::size_t first_live_offset = first_occupied_offset();
    if (first_live_offset >= sequence_span_) {
        return result;
    }
    const auto& first = slots_[wrap(head_, first_live_offset)];
    if (!first.sent || (first.external_original && !first.submitted)
        || first.first_send_microseconds > cutoff_microseconds) {
        return result;
    }

    std::size_t retired_slots = 0U;
    std::uint32_t last_message_number = first.header.message_number;
    bool dropped_any_live = false;
    for (std::size_t offset = first_live_offset; offset < sequence_span_;
        ++offset) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (!slot.occupied) {
            continue;
        }
        // Once a message is abandoned, retire its complete tail, including
        // fragments first sent later than the cutoff and unsent fragments.
        // Only a different message gets its own age/first-send decision.
        const bool continues_dropped_message = dropped_any_live
            && slot.header.message_number == last_message_number
            && (slot.header.boundary == MessageBoundary::subsequent
                || slot.header.boundary == MessageBoundary::last);
        if (!continues_dropped_message
            && (!slot.sent || (slot.external_original && !slot.submitted)
                || slot.first_send_microseconds > cutoff_microseconds)) {
            break;
        }
        last_message_number = slot.header.message_number;
        dropped_any_live = true;
        retired_slots = offset + 1U;
    }
    if (!dropped_any_live) {
        return result;
    }

    const auto& head_slot = slots_[head_];
    result.first_message_number = head_slot.header.message_number != 0U
        ? head_slot.header.message_number
        : first.header.message_number;
    result.sequences.first = first_sequence_;
    result.sequences.last = first_sequence_.advanced(
        static_cast<std::uint32_t>(retired_slots - 1U));
    for (std::size_t offset = 0U; offset < retired_slots; ++offset) {
        auto& slot = slots_[wrap(head_, offset)];
        if (slot.occupied) {
            diagnostics::trace_tlpktdrop(now_microseconds, cutoff_microseconds,
                slot.header.sequence.value(), slot.enqueue_microseconds,
                slot.sent, slot.retransmission_queued, slot.plaintext_size,
                occupied_count_, packets_in_flight_);
            result.bytes += slot.plaintext_size;
            ++result.packets;
        }
        discard_slot(slot);
    }
    head_ = wrap(head_, retired_slots);
    sequence_span_ -= retired_slots;
    next_unsent_offset_ -= std::min(next_unsent_offset_, retired_slots);
    first_sequence_ = result.sequences.last.next();
    refresh_first_buffered_enqueue_time();
    return result;
}

SendDropResult SendBuffer::drop_expired_message(
    std::uint64_t now_microseconds) noexcept
{
    SendDropResult result;
    if (expiring_packet_count_ == 0U
        || now_microseconds <= earliest_expiration_microseconds_) {
        return result;
    }
    std::uint64_t next_earliest = (std::numeric_limits<std::uint64_t>::max)();
    for (std::size_t offset = 0; offset < sequence_span_; ++offset) {
        auto& first = slots_[wrap(head_, offset)];
        if (!first.occupied
            || first.metadata.live.expiration_microseconds == 0U) {
            continue;
        }
        if (now_microseconds <= first.metadata.live.expiration_microseconds) {
            next_earliest = std::min(
                next_earliest, first.metadata.live.expiration_microseconds);
            continue;
        }

        result.first_message_number = first.header.message_number;
        result.sequences.first = first_sequence_.advanced(
            static_cast<std::uint32_t>(offset));
        std::size_t message_offset = offset;
        while (message_offset < sequence_span_) {
            auto& slot = slots_[wrap(head_, message_offset)];
            if (!slot.occupied
                || slot.header.message_number
                    != result.first_message_number) {
                break;
            }
            result.bytes += slot.plaintext_size;
            discard_slot(slot, true);
            slot.metadata.dropped.message_first = result.sequences.first;
            ++result.packets;
            ++message_offset;
        }
        result.sequences.last = result.sequences.first.advanced(
            static_cast<std::uint32_t>(result.packets - 1U));
        std::size_t remaining_bytes = 0;
        for (auto i = message_offset; i > offset; --i) {
            auto& slot = slots_[wrap(head_, i - 1U)];
            remaining_bytes += slot.plaintext_size;
            slot.metadata.dropped.message_last = result.sequences.last;
            slot.metadata.dropped.remaining_bytes = remaining_bytes;
        }
        refresh_buffered_enqueue_time_bounds();
        return result;
    }
    // Nothing expired: the scan established the exact earliest expiration.
    earliest_expiration_microseconds_ = next_earliest;
    return result;
}

std::size_t SendBuffer::buffered_payload_bytes() const noexcept
{
    return buffered_plaintext_bytes_;
}

std::uint64_t SendBuffer::buffered_span_milliseconds() const noexcept
{
    if (occupied_count_ == 0U) {
        return 0U;
    }
    return last_buffered_enqueue_microseconds_
            >= first_buffered_enqueue_microseconds_
        ? (last_buffered_enqueue_microseconds_
              - first_buffered_enqueue_microseconds_)
                / 1'000U
            + 1U
        : 1U;
}

} // namespace robotweax::srt
