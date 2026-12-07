#include "robotweax/srt/receive_buffer.hpp"

#include <algorithm>
#include <bit>
#include <memory>
#include <stdexcept>

namespace robotweax::srt {

ReceiveBuffer& ReceiveBuffer::operator=(const ReceiveBuffer& other)
{
    if (this != &other) {
        ReceiveBuffer copy(other);
        *this = std::move(copy);
    }
    return *this;
}

ReceiveBuffer::ReceiveBuffer(
    SequenceNumber initial_sequence, std::size_t capacity_packets)
    : payloads_(capacity_packets)
    , slots_(capacity_packets)
    , first_stored_sequence_(initial_sequence)
    , next_ack_sequence_(initial_sequence)
    , capacity_(capacity_packets)
{
    if (capacity_packets == 0U || capacity_packets >= SequenceNumber::half_range) {
        throw std::invalid_argument("invalid receive-buffer capacity");
    }
    std::size_t words = (capacity_packets + 63U) / 64U;
    std::size_t total_words = 0;
    for (;;) {
        occupied_level_offsets_[occupied_levels_++] = total_words;
        total_words += words;
        if (words == 1U)
            break;
        words = (words + 63U) / 64U;
    }
    occupied_index_.resize(total_words);
    storage_index_.resize(total_words);
    rejected_messages_.resize(capacity_packets * 2U);
    for (std::size_t i = 0; i < rejected_messages_.size(); ++i)
        rejected_messages_[i].children[0] = i + 1U < rejected_messages_.size()
            ? static_cast<std::uint32_t>(i + 1U)
            : no_rejected_node;
}

void ReceiveBuffer::update_bit_index(std::span<std::uint64_t> index,
    std::size_t position, bool occupied) noexcept
{
    for (std::size_t level = 0; level < occupied_levels_; ++level) {
        const auto word_position = position / 64U;
        auto& word = index[occupied_level_offsets_[level] + word_position];
        const bool was_nonempty = word != 0U;
        const auto bit = std::uint64_t {1} << (position % 64U);
        if (occupied)
            word |= bit;
        else
            word &= ~bit;
        const bool nonempty = word != 0U;
        if (was_nonempty == nonempty)
            break;
        position = word_position;
        occupied = nonempty;
    }
}

void ReceiveBuffer::index_occupied(
    std::size_t position, bool occupied, bool storage) noexcept
{
    update_bit_index(occupied_index_, position, occupied);
    // While no payloads are rejected, storage_index_ is identical to
    // occupied_index_; readers consult occupied_index_ directly, and
    // discard_message_payload() clones it on the 0 -> 1 transition.
    if (storage && rejected_root_ != no_rejected_node) {
        update_bit_index(storage_index_, position, occupied);
    }
}

void ReceiveBuffer::advance_frontier(std::size_t packets) noexcept
{
    head_ = packets <= capacity_ ? wrap(head_, packets)
                                 : (head_ + packets) % capacity_;
    first_stored_sequence_ =
        first_stored_sequence_.advanced(static_cast<std::uint32_t>(packets));
    classified_loss_prefix_ -= std::min(packets, classified_loss_prefix_);
    if (discarding_message_.has_value()) {
        constexpr std::uint64_t maximum_discarding_message_span = 1ULL << 25U;
        if (packets
            >= maximum_discarding_message_span - discarding_message_span_) {
            discarding_message_.reset();
            discarding_message_span_ = 0U;
        } else {
            discarding_message_span_ += packets;
        }
    }
}

std::optional<std::size_t> ReceiveBuffer::next_occupied_bit(std::size_t level,
    std::size_t begin, std::size_t end, std::size_t* word_reads,
    bool storage) const noexcept
{
    if (begin >= end)
        return std::nullopt;
    const auto word_position = begin / 64U;
    if (word_reads != nullptr)
        ++*word_reads;
    const auto& index = (storage && rejected_root_ != no_rejected_node)
        ? storage_index_
        : occupied_index_;
    const auto word = index[occupied_level_offsets_[level] + word_position]
        & (~std::uint64_t {0} << (begin % 64U));
    if (word != 0U) {
        const auto found = word_position * 64U
            + static_cast<std::size_t>(std::countr_zero(word));
        return found < end ? std::optional {found} : std::nullopt;
    }
    if (level + 1U == occupied_levels_)
        return std::nullopt;
    const auto next_word = next_occupied_bit(
        level + 1U, word_position + 1U, (end + 63U) / 64U, word_reads, storage);
    if (!next_word)
        return std::nullopt;
    if (word_reads != nullptr)
        ++*word_reads;
    const auto next = index[occupied_level_offsets_[level] + *next_word];
    const auto found =
        *next_word * 64U + static_cast<std::size_t>(std::countr_zero(next));
    return found < end ? std::optional {found} : std::nullopt;
}

std::optional<std::size_t> ReceiveBuffer::next_occupied_offset(
    std::size_t begin, std::size_t* word_reads) const noexcept
{
    if (begin >= capacity())
        return std::nullopt;
    const auto position = wrap(head_, begin);
    const auto end = std::min(capacity_, position + capacity_ - begin);
    auto found = next_occupied_bit(0, position, end, word_reads);
    if (!found && position >= head_ && head_ != 0U)
        found = next_occupied_bit(0, 0, head_, word_reads);
    if (!found)
        return std::nullopt;
    return *found >= head_ ? *found - head_ : *found + capacity_ - head_;
}

ReceiveBuffer::Slot* ReceiveBuffer::find(SequenceNumber sequence) noexcept
{
    const std::int32_t signed_offset = sequence.distance_from(first_stored_sequence_);
    if (signed_offset < 0 || static_cast<std::size_t>(signed_offset) >= capacity()) {
        return nullptr;
    }
    auto& slot = slots_[wrap(head_, static_cast<std::size_t>(signed_offset))];
    return slot.occupied && !slot.rejected_payload
            && slot.header.sequence == sequence
        ? &slot
        : nullptr;
}

const ReceiveBuffer::Slot* ReceiveBuffer::find(SequenceNumber sequence) const noexcept
{
    const std::int32_t signed_offset = sequence.distance_from(first_stored_sequence_);
    if (signed_offset < 0 || static_cast<std::size_t>(signed_offset) >= capacity()) {
        return nullptr;
    }
    const auto& slot =
        slots_[wrap(head_, static_cast<std::size_t>(signed_offset))];
    return slot.occupied && !slot.rejected_payload
            && slot.header.sequence == sequence
        ? &slot
        : nullptr;
}

bool ReceiveBuffer::is_settled(SequenceNumber sequence) const noexcept
{
    const auto offset = sequence.distance_from(first_stored_sequence_);
    if (offset < 0 || static_cast<std::size_t>(offset) >= capacity()) {
        return false;
    }
    const auto& slot = slots_[wrap(head_, static_cast<std::size_t>(offset))];
    // A dropped empty slot may have no DATA header; its logical sequence is
    // already fixed by the receive-window position.
    return slot.dropped || (slot.occupied && slot.header.sequence == sequence);
}

std::optional<std::size_t> ReceiveBuffer::previous_storage_bit(
    std::size_t level, std::size_t begin, std::size_t end,
    std::size_t* word_reads) const noexcept
{
    if (begin >= end)
        return std::nullopt;
    const auto position = (end - 1U) / 64U;
    if (word_reads != nullptr)
        ++*word_reads;
    const auto& index =
        rejected_root_ != no_rejected_node ? storage_index_ : occupied_index_;
    const auto word = index[occupied_level_offsets_[level] + position]
        & (~std::uint64_t {0} >> (63U - ((end - 1U) % 64U)));
    if (word != 0U) {
        const auto found = position * 64U + 63U
            - static_cast<std::size_t>(std::countl_zero(word));
        return found >= begin ? std::optional {found} : std::nullopt;
    }
    if (level + 1U == occupied_levels_)
        return std::nullopt;
    const auto previous =
        previous_storage_bit(level + 1U, begin / 64U, position, word_reads);
    if (!previous)
        return std::nullopt;
    if (word_reads != nullptr)
        ++*word_reads;
    const auto next = index[occupied_level_offsets_[level] + *previous];
    const auto found = *previous * 64U + 63U
        - static_cast<std::size_t>(std::countl_zero(next));
    return found >= begin ? std::optional {found} : std::nullopt;
}

void ReceiveBuffer::refresh_first_buffered_timestamp(
    std::size_t* inspected) noexcept
{
    if (occupied_ == 0U) {
        first_buffered_sequence_ = {};
        last_buffered_sequence_ = {};
        first_buffered_timestamp_ = {};
        last_buffered_timestamp_ = {};
        return;
    }
    auto found = next_occupied_bit(0, head_, capacity(), inspected, true);
    if (!found)
        found = next_occupied_bit(0, 0, head_, inspected, true);
    if (found) {
        first_buffered_sequence_ = slots_[*found].header.sequence;
        first_buffered_timestamp_ = slots_[*found].header.timestamp;
    }
}

void ReceiveBuffer::refresh_buffered_timestamp_bounds(
    std::size_t* inspected) noexcept
{
    refresh_first_buffered_timestamp(inspected);
    if (occupied_ == 0U)
        return;
    auto found = previous_storage_bit(0, 0, head_, inspected);
    if (!found)
        found = previous_storage_bit(0, head_, capacity(), inspected);
    if (found) {
        last_buffered_sequence_ = slots_[*found].header.sequence;
        last_buffered_timestamp_ = slots_[*found].header.timestamp;
    }
}

bool ReceiveBuffer::message_rejected(
    std::uint32_t message, std::size_t* inspected) const noexcept
{
    auto node = rejected_root_;
    while (node != no_rejected_node) {
        if (inspected != nullptr)
            ++*inspected;
        const auto& entry = rejected_messages_[node];
        if (entry.bit == 32U)
            return entry.message == message;
        node = entry.children[(message >> entry.bit) & 1U];
    }
    return false;
}

void ReceiveBuffer::add_rejected_message(std::uint32_t message) noexcept
{
    auto node = rejected_root_;
    while (node != no_rejected_node && rejected_messages_[node].bit != 32U) {
        const auto& entry = rejected_messages_[node];
        node = entry.children[(message >> entry.bit) & 1U];
    }
    if (node != no_rejected_node
        && rejected_messages_[node].message == message) {
        ++rejected_messages_[node].count;
        return;
    }
    const auto leaf = rejected_free_;
    rejected_free_ = rejected_messages_[leaf].children[0];
    rejected_messages_[leaf] = {.message = message, .count = 1};
    if (node == no_rejected_node) {
        rejected_root_ = leaf;
        return;
    }
    const auto bit = 31U
        - static_cast<unsigned>(
            std::countl_zero(message ^ rejected_messages_[node].message));
    auto* link = &rejected_root_;
    while (rejected_messages_[*link].bit != 32U
        && rejected_messages_[*link].bit > bit) {
        auto& entry = rejected_messages_[*link];
        link = &entry.children[(message >> entry.bit) & 1U];
    }
    const auto branch = rejected_free_;
    rejected_free_ = rejected_messages_[branch].children[0];
    auto& entry = rejected_messages_[branch];
    entry = {.bit = bit};
    const auto direction = (message >> bit) & 1U;
    entry.children[direction] = leaf;
    entry.children[direction ^ 1U] = *link;
    *link = branch;
}

void ReceiveBuffer::remove_rejected_message(Slot& slot) noexcept
{
    if (!slot.rejected_payload)
        return;
    slot.rejected_payload = false;
    auto* link = &rejected_root_;
    std::uint32_t parent = no_rejected_node;
    std::uint32_t* parent_link = nullptr;
    unsigned direction = 0;
    while (rejected_messages_[*link].bit != 32U) {
        parent_link = link;
        parent = *link;
        auto& entry = rejected_messages_[parent];
        direction = (slot.header.message_number >> entry.bit) & 1U;
        link = &entry.children[direction];
    }
    const auto leaf = *link;
    if (--rejected_messages_[leaf].count != 0U)
        return;
    if (parent_link == nullptr)
        rejected_root_ = no_rejected_node;
    else {
        *parent_link = rejected_messages_[parent].children[direction ^ 1U];
        rejected_messages_[parent].children[0] = rejected_free_;
        rejected_free_ = parent;
    }
    rejected_messages_[leaf].children[0] = rejected_free_;
    rejected_free_ = leaf;
}

void ReceiveBuffer::advance_acknowledgement() noexcept
{
    for (;;) {
        const std::int32_t signed_offset =
            next_ack_sequence_.distance_from(first_stored_sequence_);
        if (signed_offset < 0
            || static_cast<std::size_t>(signed_offset)
                >= capacity()) {
            return;
        }
        const auto& slot =
            slots_[wrap(head_, static_cast<std::size_t>(signed_offset))];
        if (!slot.dropped
            && !(slot.occupied
                && slot.header.sequence == next_ack_sequence_)) {
            return;
        }
        next_ack_sequence_ = next_ack_sequence_.next();
    }
}

void ReceiveBuffer::trim_dropped_prefix() noexcept
{
    // Keep rejection state across gaps and fragments arriving later. Only
    // actually received slots are removed, so ACK/NAK state still describes
    // packet reception rather than message delivery. Storage stays bounded
    // by the receive window; no unbounded message-number tombstone list.
    for (;;) {
        auto& slot = slots_[head_];
        if (slot.dropped) {
            slot.dropped = false;
        } else {
            if (!slot.occupied) {
                return;
            }
            if (discarding_message_.has_value()
                && (slot.header.message_number != *discarding_message_
                    || slot.header.boundary == MessageBoundary::first
                    || slot.header.boundary == MessageBoundary::solo)) {
                discarding_message_.reset();
                discarding_message_span_ = 0U;
            }
            if (!discarding_message_.has_value()
                && message_rejected(slot.header.message_number)) {
                discarding_message_ = slot.header.message_number;
                discarding_message_span_ = 0U;
            }
            if (!discarding_message_.has_value()) {
                return;
            }
            buffered_payload_bytes_ -= slot.payload_size - slot.payload_offset;
            payloads_.release(slot.payload_index);
            slot.occupied = false;
            --occupied_;
            index_occupied(head_, false);
            remove_rejected_message(slot);
            if (slot.header.boundary == MessageBoundary::last
                || slot.header.boundary == MessageBoundary::solo) {
                discarding_message_.reset();
                discarding_message_span_ = 0U;
            }
        }
        invalidate_delivery_queries();
        slot.payload_size = 0;
        slot.payload_offset = 0;
        clear_gap_deadline(slot);
        advance_frontier(1);
    }
}

void ReceiveBuffer::discard_message_payload(SequenceNumber sequence) noexcept
{
    if (auto* slot = find(sequence)) {
        invalidate_delivery_queries();
        const std::size_t pos = wrap(head_,
            static_cast<std::size_t>(
                sequence.distance_from(first_stored_sequence_)));
        if (rejected_root_ == no_rejected_node) {
            std::copy(occupied_index_.begin(), occupied_index_.end(),
                storage_index_.begin());
        }
        index_occupied(pos, false, false);
        slot->rejected_payload = true;
        add_rejected_message(slot->header.message_number);
        trim_dropped_prefix();
        refresh_buffered_timestamp_bounds();
    }
}

ReceiveInsertResult ReceiveBuffer::insert(const PacketView& packet) noexcept
{
    if (packet.kind != PacketKind::data) {
        return {.error = Error::invalid_packet_type};
    }
    if (packet.payload.empty()
        || packet.payload.size() > maximum_data_payload_size) {
        return {.error = Error::invalid_payload_size};
    }
    const auto sequence = packet.data.sequence;
    const std::int32_t signed_offset = sequence.distance_from(first_stored_sequence_);
    if (signed_offset < 0) {
        return {.status = ReceiveStatus::older_than_window};
    }
    const auto offset = static_cast<std::size_t>(signed_offset);
    if (offset >= capacity_) {
        return {.status = ReceiveStatus::beyond_window};
    }
    const std::size_t pos = wrap(head_, offset);
    auto& slot = slots_[pos];
    if (slot.occupied || slot.dropped) {
        return {.status = ReceiveStatus::duplicate};
    }

    packet_query_valid_ = false;
    clear_gap_deadline(slot);
    std::construct_at(&slot.timing.run_epoch, 0U);
    slot.header = packet.data;
    slot.payload_index = payloads_.acquire(packet.payload);
    slot.payload_size = static_cast<std::uint16_t>(packet.payload.size());
    slot.payload_offset = 0;
    slot.rejected_payload = false;
    slot.occupied = true;
    index_occupied(pos, true);
    slot.dropped = false;
    if (occupied_ == 0U) {
        first_buffered_sequence_ = sequence;
        last_buffered_sequence_ = sequence;
        first_buffered_timestamp_ = packet.data.timestamp;
        last_buffered_timestamp_ = packet.data.timestamp;
    } else {
        if (sequence.distance_from(first_buffered_sequence_) < 0) {
            first_buffered_sequence_ = sequence;
            first_buffered_timestamp_ = packet.data.timestamp;
        }
        if (sequence.distance_from(last_buffered_sequence_) > 0) {
            last_buffered_sequence_ = sequence;
            last_buffered_timestamp_ = packet.data.timestamp;
        }
    }
    ++occupied_;
    buffered_payload_bytes_ += packet.payload.size();
    note_inserted(offset);

    ReceiveInsertResult result;
    const std::int32_t ack_offset = sequence.distance_from(next_ack_sequence_);
    result.status = ack_offset == 0
        ? ReceiveStatus::accepted_in_order
        : ReceiveStatus::accepted_out_of_order;
    if (ack_offset > 0) {
        result.has_gap = true;
        result.gap_before_packet = {
            .first = next_ack_sequence_,
            .last = sequence.advanced(SequenceNumber::mask),
        };
    } else if (ack_offset == 0) {
        const auto previous_ack = next_ack_sequence_;
        next_ack_sequence_ = next_ack_sequence_.next();
        advance_acknowledgement();
        const std::int32_t ack_advance =
            next_ack_sequence_.distance_from(previous_ack);
        result.contiguous_advance =
            ack_advance > 0 ? static_cast<std::uint32_t>(ack_advance) : 0U;
    }
    if (rejected_root_ != no_rejected_node || discarding_message_.has_value()) {
        trim_dropped_prefix();
        refresh_buffered_timestamp_bounds();
    }
    return result;
}

namespace {

// Whether `next`, directly behind `previous`, continues its message.
template <typename Slot>
[[nodiscard]] bool continues_message(
    const Slot& previous, const Slot& next) noexcept
{
    return previous.occupied && !previous.rejected_payload && next.occupied
        && !next.rejected_payload
        && previous.header.message_number == next.header.message_number
        && (previous.header.boundary == MessageBoundary::first
            || previous.header.boundary == MessageBoundary::subsequent)
        && (next.header.boundary == MessageBoundary::subsequent
            || next.header.boundary == MessageBoundary::last);
}

} // namespace

// Keeps the message query current across an insert. A new packet can only
// complete the message it belongs to, so the search does not start over: the
// hints say in constant time whether the run in front of the packet is whole,
// and each packet behind it is linked at most once per epoch.
void ReceiveBuffer::note_inserted(std::size_t offset) noexcept
{
    if (!message_query_valid_) {
        return;
    }
    const auto slot_at = [this](std::size_t at) -> Slot& {
        return slots_[wrap(head_, at)];
    };
    auto& slot = slot_at(offset);
    const auto sequence = slot.header.sequence;
    slot.timing.run_epoch = run_epoch_;
    slot.run_known = false;
    std::optional<BufferedMessageInfo> completed;
    if (slot.header.boundary == MessageBoundary::solo) {
        completed = BufferedMessageInfo {.first_sequence = sequence,
            .last_sequence = sequence,
            .timestamp = slot.header.timestamp};
    } else if (slot.header.boundary == MessageBoundary::first) {
        slot.run_known = true;
        slot.run_first = sequence;
    } else if (offset != 0U) {
        const auto& previous = slot_at(offset - 1U);
        if (continues_message(previous, slot)) {
            if (previous.timing.run_epoch != run_epoch_) {
                // Not looked at since the last invalidation. A full search
                // refreshes every packet in front of its result, so such a
                // packet lies behind the cached message, or the query is
                // invalid. Either way this insert cannot change the answer.
                slot.timing.run_epoch = 0;
                return;
            }
            if (previous.run_known) {
                slot.run_known = true;
                slot.run_first = previous.run_first;
            }
        }
    }
    if (slot.run_known) {
        auto* last = &slot;
        for (auto at = offset; last->header.boundary != MessageBoundary::last
            && at + 1U < capacity_;
            ++at) {
            auto& next = slot_at(at + 1U);
            if (!continues_message(*last, next))
                break;
            next.run_known = true;
            next.run_first = slot.run_first;
            next.timing.run_epoch = run_epoch_;
            last = &next;
        }
        if (last->header.boundary == MessageBoundary::last) {
            const auto* first = find(slot.run_first);
            if (first != nullptr) {
                completed =
                    BufferedMessageInfo {.first_sequence = slot.run_first,
                        .last_sequence = last->header.sequence,
                        .timestamp = first->header.timestamp};
            }
        }
    }
    if (completed.has_value()
        && (!message_query_.has_value()
            || completed->first_sequence.distance_from(
                   message_query_->first_sequence)
                < 0)) {
        message_query_ = completed;
    }
}

std::optional<PacketTimestamp> ReceiveBuffer::next_message_timestamp() const noexcept
{
    const auto* slot = find(first_stored_sequence_);
    if (slot == nullptr) {
        return std::nullopt;
    }
    return slot->header.timestamp;
}

BufferedMessageCopies ReceiveBuffer::copy_complete_messages(
    std::size_t maximum_packets, std::size_t maximum_bytes) const noexcept
{
    BufferedMessageCopies result;
    std::size_t packets = 0;
    std::size_t bytes = 0;
    try {
        for (std::size_t offset = 0; offset < capacity() && occupied_ != 0U;
            ++offset) {
            const auto first_sequence = first_stored_sequence_.advanced(
                static_cast<std::uint32_t>(offset));
            const auto* first = find(first_sequence);
            if (first == nullptr || first->payload_offset != 0U
                || (first->header.boundary != MessageBoundary::solo
                    && first->header.boundary != MessageBoundary::first)) {
                continue;
            }
            const auto last = complete_message_last_offset(offset);
            if (!last.has_value()) {
                continue;
            }
            const auto packet_count = *last - offset + 1U;
            if (packet_count > maximum_packets) {
                offset = *last;
                continue;
            }
            std::size_t message_bytes = 0;
            bool oversized = false;
            for (std::size_t index = offset; index <= *last; ++index) {
                const auto* slot = find(first_stored_sequence_.advanced(
                    static_cast<std::uint32_t>(index)));
                if (slot == nullptr || slot->payload_offset != 0U) {
                    return {.error = Error::invalid_state};
                }
                if (slot->payload_size > maximum_bytes - message_bytes) {
                    oversized = true;
                    break;
                }
                message_bytes += slot->payload_size;
            }
            if (oversized) {
                offset = *last;
                continue;
            }
            // Keep the earliest complete messages within the copy budget.
            // An individually oversized message does not erase that prefix
            // or prevent later, retainable messages from being considered.
            if (packet_count > maximum_packets - packets
                || message_bytes > maximum_bytes - bytes) {
                break;
            }
            BufferedMessageCopy copy {
                .first_sequence = first_sequence,
                .next_sequence = first_stored_sequence_.advanced(
                    static_cast<std::uint32_t>(*last + 1U)),
                .timestamp = first->header.timestamp,
                .message_number = first->header.message_number,
            };
            copy.payload.resize(message_bytes);
            std::size_t written = 0;
            for (std::size_t index = offset; index <= *last; ++index) {
                const auto* slot = find(first_stored_sequence_.advanced(
                    static_cast<std::uint32_t>(index)));
                if (slot == nullptr) {
                    return {.error = Error::invalid_state};
                }
                std::copy_n(payloads_.get(slot->payload_index).begin(),
                    slot->payload_size,
                    copy.payload.begin()
                        + static_cast<std::ptrdiff_t>(written));
                written += slot->payload_size;
            }
            result.messages.push_back(std::move(copy));
            packets += packet_count;
            bytes += message_bytes;
            offset = *last;
        }
    } catch (...) {
        return {.error = Error::buffer_too_small};
    }
    return result;
}

ReceivedMessageResult ReceiveBuffer::pop_message(
    std::span<std::byte> destination, ShortMessageBuffer short_buffer) noexcept
{
    auto& first = slots_[head_];
    if (!first.occupied || first.rejected_payload
        || first.header.sequence != first_stored_sequence_) {
        return {.error = Error::would_block};
    }
    const auto boundary = first.header.boundary;
    if (boundary != MessageBoundary::solo && boundary != MessageBoundary::first) {
        return {.error = Error::invalid_state};
    }
    if (first.payload_offset != 0U) {
        return {.error = Error::invalid_state};
    }

    const std::uint32_t message_number = first.header.message_number;
    const SequenceNumber message_first_sequence = first_stored_sequence_;
    const PacketTimestamp timestamp = first.header.timestamp;
    if (boundary == MessageBoundary::solo) {
        const std::size_t size = first.payload_size;
        if (destination.size() < size
            && short_buffer == ShortMessageBuffer::retain_message) {
            return {.error = Error::buffer_too_small};
        }
        invalidate_delivery_queries();
        std::copy_n(payloads_.get(first.payload_index).begin(),
            std::min(destination.size(), size), destination.begin());
        buffered_payload_bytes_ -= size;
        payloads_.release(first.payload_index);
        index_occupied(head_, false);
        first.occupied = false;
        first.dropped = false;
        first.payload_size = 0;
        first.payload_offset = 0;
        clear_gap_deadline(first);
        advance_frontier(1U);
        --occupied_;
        trim_dropped_prefix();
        refresh_first_buffered_timestamp();
        return {
            .bytes_written = std::min(destination.size(), size),
            .message_number = message_number,
            .first_sequence = message_first_sequence,
            .timestamp = timestamp,
        };
    }

    std::size_t packet_count = 1U;
    std::size_t total_size = first.payload_size;
    SequenceNumber sequence = first_stored_sequence_.next();
    for (;;) {
        if (packet_count >= capacity_) {
            return {.error = Error::invalid_state};
        }
        const auto& slot = slots_[wrap(head_, packet_count)];
        if (!slot.occupied || slot.rejected_payload
            || slot.header.sequence != sequence) {
            return {.error = Error::would_block};
        }
        if (slot.header.message_number != message_number
            || slot.payload_offset != 0U
            || (slot.header.boundary != MessageBoundary::subsequent
                && slot.header.boundary != MessageBoundary::last)) {
            return {.error = Error::invalid_state};
        }
        total_size += slot.payload_size;
        ++packet_count;
        if (slot.header.boundary == MessageBoundary::last) {
            break;
        }
        sequence = sequence.next();
    }
    if (destination.size() < total_size
        && short_buffer == ShortMessageBuffer::retain_message) {
        return {.error = Error::buffer_too_small};
    }

    invalidate_delivery_queries();
    std::size_t written = 0;
    for (std::size_t index = 0; index < packet_count; ++index) {
        const std::size_t pos = wrap(head_, index);
        auto& slot = slots_[pos];
        const auto count = std::min<std::size_t>(
            slot.payload_size, destination.size() - written);
        std::copy_n(payloads_.get(slot.payload_index).begin(), count,
            destination.begin() + static_cast<std::ptrdiff_t>(written));
        written += count;
        buffered_payload_bytes_ -= slot.payload_size;
        payloads_.release(slot.payload_index);
        index_occupied(pos, false);
        slot.occupied = false;
        slot.dropped = false;
        slot.payload_size = 0;
        slot.payload_offset = 0;
        clear_gap_deadline(slot);
    }
    advance_frontier(packet_count);
    occupied_ -= packet_count;
    trim_dropped_prefix();
    refresh_first_buffered_timestamp();
    return {
        .bytes_written = written,
        .message_number = message_number,
        .first_sequence = message_first_sequence,
        .timestamp = timestamp,
    };
}

ReceivedMessageResult ReceiveBuffer::pop_message_unordered(
    std::span<std::byte> destination, ShortMessageBuffer short_buffer) noexcept
{
    const auto message = first_complete_message();
    if (!message.has_value()) {
        return {.error = Error::would_block};
    }
    if (message->first_sequence == first_stored_sequence_) {
        return pop_message(destination, short_buffer);
    }
    if (message->first_sequence != message->last_sequence) {
        return {.error = Error::invalid_state};
    }
    auto* slot = find(message->first_sequence);
    if (slot == nullptr || slot->header.boundary != MessageBoundary::solo
        || slot->payload_offset != 0U) {
        return {.error = Error::invalid_state};
    }
    if (destination.size() < slot->payload_size
        && short_buffer == ShortMessageBuffer::retain_message) {
        return {.error = Error::buffer_too_small};
    }

    invalidate_delivery_queries();
    const std::size_t size = slot->payload_size;
    const std::uint32_t message_number = slot->header.message_number;
    const PacketTimestamp timestamp = slot->header.timestamp;
    std::copy_n(payloads_.get(slot->payload_index).begin(),
        std::min(destination.size(), size), destination.begin());
    payloads_.release(slot->payload_index);
    buffered_payload_bytes_ -= size;
    --occupied_;
    index_occupied(
        wrap(head_,
            static_cast<std::size_t>(
                message->first_sequence.distance_from(first_stored_sequence_))),
        false);
    slot->occupied = false;
    // A delivered marker remains in the fixed sequence slot until the
    // cumulative frontier reaches it. It suppresses duplicates and lets ACK
    // progression distinguish a resolved sample from an unobserved gap.
    slot->dropped = true;
    slot->payload_size = 0;
    slot->payload_offset = 0;
    clear_gap_deadline(*slot);
    advance_acknowledgement();
    trim_dropped_prefix();
    refresh_buffered_timestamp_bounds();
    return {
        .bytes_written = std::min(destination.size(), size),
        .message_number = message_number,
        .first_sequence = message->first_sequence,
        .timestamp = timestamp,
    };
}

ReceivedMessageResult ReceiveBuffer::pop_stream(
    std::span<std::byte> destination, PacketDuePredicate due,
    void* due_context) noexcept
{
    if (destination.empty()) {
        return {.error = Error::invalid_state};
    }
    const auto* first = find(first_stored_sequence_);
    if (first == nullptr
        || (due != nullptr && !due(first->header.timestamp, due_context))) {
        return {.error = Error::would_block};
    }

    const SequenceNumber first_sequence = first_stored_sequence_;
    const std::uint32_t message_number =
        first->header.message_number;
    const PacketTimestamp timestamp = first->header.timestamp;
    std::size_t written = 0;
    bool removed_packet = false;
    while (written < destination.size()) {
        auto* slot = find(first_stored_sequence_);
        if (slot == nullptr
            || (due != nullptr && !due(slot->header.timestamp, due_context))) {
            break;
        }
        const std::size_t remaining =
            static_cast<std::size_t>(slot->payload_size)
            - static_cast<std::size_t>(slot->payload_offset);
        const std::size_t copied = std::min(
            remaining, destination.size() - written);
        std::copy_n(payloads_.get(slot->payload_index).begin()
                + static_cast<std::ptrdiff_t>(slot->payload_offset),
            copied, destination.begin() + static_cast<std::ptrdiff_t>(written));
        written += copied;
        buffered_payload_bytes_ -= copied;
        slot->payload_offset = static_cast<std::uint16_t>(
            static_cast<std::size_t>(slot->payload_offset) + copied);

        if (slot->payload_offset != slot->payload_size) {
            break;
        }
        invalidate_delivery_queries();
        payloads_.release(slot->payload_index);
        index_occupied(head_, false);
        slot->occupied = false;
        slot->dropped = false;
        slot->payload_size = 0;
        slot->payload_offset = 0;
        clear_gap_deadline(*slot);
        advance_frontier(1);
        --occupied_;
        removed_packet = true;
        trim_dropped_prefix();
    }
    if (removed_packet) {
        refresh_first_buffered_timestamp();
    }
    return {
        .bytes_written = written,
        .message_number = message_number,
        .first_sequence = first_sequence,
        .timestamp = timestamp,
    };
}

std::size_t ReceiveBuffer::window_available() const noexcept
{
    for (std::size_t offset = capacity(); offset > 0U; --offset) {
        const auto& slot = slots_[wrap(head_, offset - 1U)];
        if (slot.occupied || slot.dropped) {
            return capacity() - offset;
        }
    }
    return capacity();
}

void ReceiveBuffer::mark_gap(
    SequenceRange range, std::uint64_t deadline_microseconds) noexcept
{
    if (deadline_microseconds == 0U
        || range.last.distance_from(range.first) < 0) {
        return;
    }
    SequenceNumber sequence = range.first;
    for (;;) {
        const std::int32_t signed_offset =
            sequence.distance_from(first_stored_sequence_);
        if (signed_offset >= 0
            && static_cast<std::size_t>(signed_offset) < capacity()) {
            auto& slot =
                slots_[wrap(head_, static_cast<std::size_t>(signed_offset))];
            if (!slot.occupied && !slot.dropped && !slot.has_gap_deadline) {
                slot.has_gap_deadline = true;
                std::construct_at(&slot.timing.gap_deadline_microseconds,
                    deadline_microseconds);
                if (armed_gap_deadlines_ == 0U
                    || sequence.distance_from(armed_gap_end_) >= 0) {
                    armed_gap_end_ = sequence.next();
                }
                ++armed_gap_deadlines_;
            }
        }
        if (sequence == range.last) {
            break;
        }
        sequence = sequence.next();
    }
}

void ReceiveBuffer::clear_gap_deadline(Slot& slot) noexcept
{
    if (slot.has_gap_deadline) {
        slot.has_gap_deadline = false;
        slot.timing.gap_deadline_microseconds = 0;
        --armed_gap_deadlines_;
    }
}

std::optional<std::uint64_t> ReceiveBuffer::next_gap_deadline() const noexcept
{
    std::optional<std::uint64_t> earliest;
    // Callers ask on every service pass. Without an armed deadline there is
    // nothing to find, whatever the capacity.
    if (armed_gap_deadlines_ == 0U)
        return earliest;
    // No armed gap lies at or behind armed_gap_end_; one in front of the
    // window was cleared when the window passed it.
    const auto end = armed_gap_end_.distance_from(first_stored_sequence_);
    const auto count = end <= 0
        ? std::size_t {0}
        : std::min(capacity_, static_cast<std::size_t>(end));
    for (std::size_t offset = 0; offset < count; ++offset) {
        const auto& slot = slots_[wrap(head_, offset)];
        if (slot.has_gap_deadline
            && (!earliest.has_value()
                || slot.timing.gap_deadline_microseconds < *earliest)) {
            earliest = slot.timing.gap_deadline_microseconds;
        }
    }
    return earliest;
}

std::optional<SequenceNumber> ReceiveBuffer::next_expired_gap(
    std::uint64_t now_microseconds) const noexcept
{
    auto cursor = first_stored_sequence_;
    auto remaining = capacity();
    return next_expired_gap(now_microseconds, cursor, remaining);
}

std::optional<SequenceNumber> ReceiveBuffer::next_expired_gap(
    std::uint64_t now_microseconds, SequenceNumber& cursor,
    std::size_t& remaining_inspections) const noexcept
{
    if (armed_gap_deadlines_ == 0U)
        return std::nullopt;
    if (cursor.distance_from(first_stored_sequence_) < 0)
        cursor = first_stored_sequence_;
    const auto offset =
        static_cast<std::size_t>(cursor.distance_from(first_stored_sequence_));
    const auto size = capacity();
    // No armed gap lies at or behind armed_gap_end_.
    const auto end = armed_gap_end_.distance_from(first_stored_sequence_);
    const auto stop = end <= 0 ? std::size_t {0}
                               : std::min(size, static_cast<std::size_t>(end));
    if (offset >= stop)
        return std::nullopt;

    // Traverse the ring by offset and advance the sequence cursor once per scan.
    const auto limit = std::min(remaining_inspections, stop - offset);
    for (std::size_t i = 0; i < limit; ++i) {
        const auto& slot = slots_[wrap(head_, offset + i)];
        if (!slot.occupied && !slot.dropped && slot.has_gap_deadline
            && slot.timing.gap_deadline_microseconds <= now_microseconds) {
            const auto sequence =
                cursor.advanced(static_cast<std::uint32_t>(i));
            cursor = sequence.next();
            remaining_inspections -= i + 1U;
            return sequence;
        }
    }
    cursor = cursor.advanced(static_cast<std::uint32_t>(limit));
    remaining_inspections -= limit;
    return std::nullopt;
}

bool ReceiveBuffer::has_complete_message() const noexcept
{
    // Only a message starting at the head qualifies. A missing head packet
    // decides the answer without scanning the buffer behind the gap.
    const auto& head = slots_[head_];
    if (!head.occupied || head.rejected_payload
        || head.header.sequence != first_stored_sequence_) {
        return false;
    }
    if (head.header.boundary == MessageBoundary::solo) {
        return true;
    }
    if (head.header.boundary != MessageBoundary::first) {
        return false;
    }
    const auto message = first_complete_message();
    return message.has_value()
        && message->first_sequence == first_stored_sequence_;
}

std::optional<BufferedMessageInfo>
ReceiveBuffer::first_buffered_packet() const noexcept
{
    return query_first_buffered_packet(nullptr);
}

std::optional<BufferedMessageInfo> ReceiveBuffer::query_first_buffered_packet(
    std::size_t* inspected) const noexcept
{
    if (packet_query_valid_) {
        return packet_query_;
    }
    const auto remember = [this](std::optional<BufferedMessageInfo> packet) {
        packet_query_ = packet;
        packet_query_valid_ = true;
        return packet;
    };
    if (occupied_ == 0U) {
        return remember(std::nullopt);
    }
    if (const auto offset = next_occupied_offset(0); offset.has_value()) {
        const auto candidate = first_stored_sequence_.advanced(
            static_cast<std::uint32_t>(*offset));
        if (inspected != nullptr)
            ++*inspected;
        const auto* slot = find(candidate);
        if (slot != nullptr)
            return remember(BufferedMessageInfo {
                candidate, candidate, slot->header.timestamp});
    }
    return remember(std::nullopt);
}

std::optional<BufferedMessageInfo>
ReceiveBuffer::first_complete_message() const noexcept
{
    return query_first_complete_message(nullptr);
}

std::optional<BufferedMessageInfo> ReceiveBuffer::query_first_complete_message(
    std::size_t* inspected) const noexcept
{
    if (message_query_valid_) {
        return message_query_;
    }
    const auto remember = [this](std::optional<BufferedMessageInfo> message) {
        message_query_ = message;
        message_query_valid_ = true;
        return message;
    };
    // Runtime readiness also queries idle receive sides of active senders.
    // No occupied packet means no complete message, regardless of capacity.
    if (occupied_ == 0U) {
        return remember(std::nullopt);
    }
    // Walk retained DATA, not empty sequence positions. A new incomplete
    // packet must not invalidate the cache into another capacity-sized gap scan.
    for (auto offset = next_occupied_offset(0); offset.has_value();
        offset = next_occupied_offset(*offset + 1U)) {
        const auto candidate = first_stored_sequence_.advanced(
            static_cast<std::uint32_t>(*offset));
        if (inspected != nullptr)
            ++*inspected;
        const auto* first = find(candidate);
        if (first == nullptr)
            continue;
        if (first->header.boundary != MessageBoundary::solo
            && first->header.boundary != MessageBoundary::first) {
            // A fragment that no walk from a first fragment reached below.
            if (first->timing.run_epoch != run_epoch_) {
                first->timing.run_epoch = run_epoch_;
                first->run_known = false;
            }
            continue;
        }
        first->timing.run_epoch = run_epoch_;
        first->run_known = first->header.boundary == MessageBoundary::first;
        first->run_first = candidate;

        if (first->header.boundary == MessageBoundary::solo) {
            return remember(BufferedMessageInfo {
                .first_sequence = candidate,
                .last_sequence = candidate,
                .timestamp = first->header.timestamp,
            });
        }

        const std::uint32_t message_number =
            first->header.message_number;
        SequenceNumber sequence = candidate.next();
        const std::size_t remaining = capacity_ - *offset - 1U;
        for (std::size_t fragment = 0;
             fragment < remaining;
             ++fragment) {
            if (inspected != nullptr)
                ++*inspected;
            const auto* slot = find(sequence);
            if (slot == nullptr
                || slot->header.message_number != message_number
                || (slot->header.boundary
                        != MessageBoundary::subsequent
                    && slot->header.boundary
                        != MessageBoundary::last)) {
                break;
            }
            slot->timing.run_epoch = run_epoch_;
            slot->run_known = true;
            slot->run_first = candidate;
            if (slot->header.boundary == MessageBoundary::last) {
                return remember(BufferedMessageInfo {
                    .first_sequence = candidate,
                    .last_sequence = sequence,
                    .timestamp = first->header.timestamp,
                });
            }
            sequence = sequence.next();
        }
    }
    return remember(std::nullopt);
}

Error ReceiveBuffer::discard_before(
    SequenceNumber next_sequence) noexcept
{
    const std::int32_t distance =
        next_sequence.distance_from(first_stored_sequence_);
    if (distance <= 0) {
        return Error::none;
    }
    if (static_cast<std::uint32_t>(distance)
        >= SequenceNumber::half_range) {
        return Error::invalid_state;
    }

    invalidate_delivery_queries();
    const auto count = static_cast<std::uint32_t>(distance);
    const std::size_t inspected = std::min<std::size_t>(count, capacity_);
    for (std::size_t index = 0; index < inspected; ++index) {
        const std::size_t pos = wrap(head_, index);
        auto& slot = slots_[pos];
        if (slot.occupied) {
            if (discarding_message_.has_value()
                && (slot.header.message_number != *discarding_message_
                    || slot.header.boundary == MessageBoundary::last
                    || slot.header.boundary == MessageBoundary::solo)) {
                discarding_message_.reset();
                discarding_message_span_ = 0U;
            }
            buffered_payload_bytes_ -=
                static_cast<std::size_t>(slot.payload_size)
                - static_cast<std::size_t>(slot.payload_offset);
            payloads_.release(slot.payload_index);
            --occupied_;
            index_occupied(pos, false);
            remove_rejected_message(slot);
        }
        clear_gap_deadline(slot);
        slot = {};
    }
    if (count >= capacity_) {
        // Every physical slot in the ring was already cleared above.
        occupied_ = 0U;
        buffered_payload_bytes_ = 0U;
        armed_gap_deadlines_ = 0U;
        discarding_message_.reset();
        discarding_message_span_ = 0U;
    }
    advance_frontier(count);
    if (next_ack_sequence_.distance_from(next_sequence) < 0) {
        next_ack_sequence_ = next_sequence;
        // DATA already held after the discarded gap is received. Without
        // this walk, reading it later moves the frontier past the ACK point,
        // which then can never advance again.
        advance_acknowledgement();
    }
    if (rejected_root_ != no_rejected_node || discarding_message_.has_value()) {
        trim_dropped_prefix();
        if (first_stored_sequence_.distance_from(next_ack_sequence_) > 0) {
            next_ack_sequence_ = first_stored_sequence_;
            advance_acknowledgement();
        }
    }
    refresh_first_buffered_timestamp();
    return Error::none;
}

std::size_t ReceiveBuffer::buffered_payload_bytes() const noexcept
{
    return buffered_payload_bytes_;
}

std::uint64_t ReceiveBuffer::buffered_span_milliseconds() const noexcept
{
    if (occupied_ == 0U) {
        return 0U;
    }
    const std::int64_t span =
        last_buffered_timestamp_.distance_from(first_buffered_timestamp_);
    return span >= 0
        ? static_cast<std::uint64_t>(span) / 1'000U + 1U
        : 0U;
}

Error ReceiveBuffer::drop_range(SequenceRange range,
    std::uint32_t message_number, std::size_t* newly_dropped_packets) noexcept
{
    return drop_range_impl(
        range, message_number, newly_dropped_packets, DropPreservation::none);
}

Error ReceiveBuffer::drop_peer_requested_range(SequenceRange range,
    std::uint32_t message_number, std::size_t* newly_dropped_packets) noexcept
{
    return drop_range_impl(range, message_number, newly_dropped_packets,
        DropPreservation::complete_messages);
}

Error ReceiveBuffer::drop_peer_requested_stream_range(SequenceRange range,
    std::uint32_t message_number, std::size_t* newly_dropped_packets) noexcept
{
    return drop_range_impl(range, message_number, newly_dropped_packets,
        DropPreservation::received_packets);
}

bool ReceiveBuffer::acknowledge_peer_drop_range(SequenceRange range) noexcept
{
    if (range.last.distance_from(range.first) < 0
        || range.first.distance_from(next_ack_sequence_) > 0
        || range.last.distance_from(next_ack_sequence_) < 0) {
        return false;
    }
    next_ack_sequence_ = range.last.next();
    advance_acknowledgement();
    return true;
}

std::optional<std::size_t> ReceiveBuffer::complete_message_last_offset(
    std::size_t offset) const noexcept
{
    const auto slot_at = [this](std::size_t index) -> const Slot* {
        const auto& slot = slots_[wrap(head_, index)];
        return slot.occupied
                && slot.header.sequence
                    == first_stored_sequence_.advanced(
                        static_cast<std::uint32_t>(index))
            ? &slot
            : nullptr;
    };
    const Slot* member = slot_at(offset);
    if (member == nullptr || member->payload_offset != 0U) {
        return std::nullopt;
    }
    if (member->header.boundary == MessageBoundary::solo) {
        return offset;
    }

    const auto message_number = member->header.message_number;
    std::size_t first = offset;
    while (first > 0U) {
        const auto* current = slot_at(first);
        if (current == nullptr
            || current->header.message_number != message_number) {
            return std::nullopt;
        }
        if (current->header.boundary == MessageBoundary::first) {
            break;
        }
        if (first != offset
            && current->header.boundary != MessageBoundary::subsequent) {
            return std::nullopt;
        }
        if (first == offset
            && current->header.boundary != MessageBoundary::subsequent
            && current->header.boundary != MessageBoundary::last) {
            return std::nullopt;
        }
        --first;
    }
    const auto* start = slot_at(first);
    if (start == nullptr || start->header.boundary != MessageBoundary::first
        || start->header.message_number != message_number) {
        return std::nullopt;
    }
    for (std::size_t index = first + 1U; index < capacity(); ++index) {
        const auto* fragment = slot_at(index);
        if (fragment == nullptr || fragment->payload_offset != 0U
            || fragment->header.message_number != message_number) {
            return std::nullopt;
        }
        if (fragment->header.boundary == MessageBoundary::last) {
            return index;
        }
        if (fragment->header.boundary != MessageBoundary::subsequent) {
            return std::nullopt;
        }
    }
    return std::nullopt;
}

Error ReceiveBuffer::drop_range_impl(SequenceRange& range,
    std::uint32_t message_number, std::size_t* newly_dropped_packets,
    DropPreservation preservation) noexcept
{
    // The sequence range is authoritative for what is dropped inside it. A
    // peer request may also start in the middle of a message: a reference
    // sender whose message TTL expires while it retransmits a later fragment
    // names that fragment as the first sequence and the message number in
    // the control header. The message's earlier fragments are then searched
    // behind the range, as the reference receiver does.
    if (newly_dropped_packets != nullptr) {
        *newly_dropped_packets = 0U;
    }
    const auto last_offset = range.last.distance_from(range.first);
    if (last_offset < 0) {
        return Error::invalid_control_payload;
    }
    const auto start_offset = range.first.distance_from(first_stored_sequence_);
    const auto end_offset = range.last.distance_from(first_stored_sequence_);
    if (end_offset < 0) {
        return Error::none;
    }

    const auto occupied_before = occupied_;
    const std::size_t first_offset =
        start_offset > 0 ? static_cast<std::size_t>(start_offset) : 0U;
    const std::size_t final_offset = std::min<std::size_t>(
        static_cast<std::size_t>(end_offset), capacity() - 1U);
    std::optional<SequenceNumber> first_preserved_sequence;
    std::optional<std::size_t> preserve_through_offset;
    // Number 0 is the wire value for "no message"; a range starting at the
    // buffer head has nothing stored behind it.
    bool drop_earlier_fragments =
        preservation == DropPreservation::complete_messages
        && message_number != 0U && start_offset > 0
        && first_offset < capacity();
    const auto drop_slot = [&](std::size_t offset) {
        auto& slot = slots_[wrap(head_, offset)];
        if (!slot.dropped && newly_dropped_packets != nullptr) {
            ++*newly_dropped_packets;
        }
        if (slot.occupied) {
            invalidate_delivery_queries();
            buffered_payload_bytes_ -=
                static_cast<std::size_t>(slot.payload_size)
                - static_cast<std::size_t>(slot.payload_offset);
            payloads_.release(slot.payload_index);
            index_occupied(wrap(head_, offset), false);
            remove_rejected_message(slot);
            slot.occupied = false;
            slot.payload_size = 0;
            slot.payload_offset = 0;
            --occupied_;
        }
        slot.dropped = true;
        clear_gap_deadline(slot);
    };
    for (std::size_t offset = first_offset; offset <= final_offset; ++offset) {
        auto& slot = slots_[wrap(head_, offset)];
        if (drop_earlier_fragments && slot.occupied
            && slot.header.message_number == message_number
            && (slot.header.boundary == MessageBoundary::first
                || slot.header.boundary == MessageBoundary::solo)) {
            // The message starts inside the range.
            drop_earlier_fragments = false;
        }
        if (preservation == DropPreservation::received_packets && slot.occupied
            && !slot.rejected_payload
            && slot.header.sequence
                == first_stored_sequence_.advanced(
                    static_cast<std::uint32_t>(offset))) {
            if (!first_preserved_sequence.has_value()) {
                first_preserved_sequence = slot.header.sequence;
            }
            continue;
        }
        if (preservation == DropPreservation::complete_messages) {
            if (preserve_through_offset.has_value()
                && offset <= *preserve_through_offset) {
                continue;
            }
            if (const auto last = complete_message_last_offset(offset);
                last.has_value()) {
                if (!first_preserved_sequence.has_value()) {
                    first_preserved_sequence = slot.header.sequence;
                }
                preserve_through_offset = *last;
                if (slot.header.message_number == message_number) {
                    // The named message completed before the request
                    // arrived; it stays deliverable as a whole.
                    drop_earlier_fragments = false;
                }
                continue;
            }
        }
        drop_slot(offset);
    }
    if (drop_earlier_fragments) {
        std::size_t prefix = first_offset;
        for (std::size_t offset = first_offset; offset-- > 0U;) {
            auto& slot = slots_[wrap(head_, offset)];
            if (!slot.occupied
                || slot.header.sequence
                    != first_stored_sequence_.advanced(
                        static_cast<std::uint32_t>(offset))) {
                // Not received, or dropped already: nothing identifies it.
                continue;
            }
            if (slot.header.message_number != message_number
                || slot.header.boundary == MessageBoundary::solo
                || slot.header.boundary == MessageBoundary::last) {
                break;
            }
            prefix = offset;
            if (slot.header.boundary == MessageBoundary::first)
                break;
        }
        // Gaps between matching fragments belong to the abandoned message.
        // Leave gaps before the earliest identified fragment recoverable.
        for (std::size_t offset = prefix; offset < first_offset; ++offset)
            drop_slot(offset);
        range.first =
            first_stored_sequence_.advanced(static_cast<std::uint32_t>(prefix));
    }

    advance_acknowledgement();
    trim_dropped_prefix();
    if (start_offset <= 0
        && range.last.distance_from(first_stored_sequence_) >= 0) {
        SequenceNumber target = range.last.next();
        if (first_preserved_sequence.has_value()
            && first_preserved_sequence->distance_from(first_stored_sequence_)
                >= 0
            && target.distance_from(*first_preserved_sequence) > 0) {
            target = *first_preserved_sequence;
        }
        const auto additional_advance = static_cast<std::size_t>(
            target.distance_from(first_stored_sequence_));
        if (newly_dropped_packets != nullptr) {
            *newly_dropped_packets += additional_advance;
        }
        if (additional_advance != 0U) {
            invalidate_delivery_queries();
        }
        advance_frontier(additional_advance);
    }
    if (first_stored_sequence_.distance_from(next_ack_sequence_) > 0) {
        next_ack_sequence_ = first_stored_sequence_;
        advance_acknowledgement();
    }
    // Empty drops and frontier movement cannot alter the stored endpoints.
    // A deferred group refreshes once, even when many ranges remove payload.
    if (occupied_ != occupied_before) {
        if (defer_drop_timestamp_refresh_)
            drop_timestamp_refresh_pending_ = true;
        else
            refresh_buffered_timestamp_bounds();
    }
    return Error::none;
}

} // namespace robotweax::srt
