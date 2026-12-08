#include "robotweax/srt/reliability.hpp"

#include <algorithm>
#include <stdexcept>

namespace robotweax::srt {

ReceiveWindow::ReceiveWindow(SequenceNumber first_expected, std::size_t capacity)
    : first_expected_(first_expected), slots_(capacity, 0)
{
    if (capacity == 0 || capacity >= SequenceNumber::half_range) {
        throw std::invalid_argument("receive-window capacity is outside sequence space");
    }
}

ReceiveDecision ReceiveWindow::observe(SequenceNumber sequence) noexcept
{
    const std::int32_t signed_offset = sequence.distance_from(first_expected_);
    if (signed_offset < 0) {
        return {.status = ReceiveStatus::older_than_window};
    }
    const auto offset = static_cast<std::uint32_t>(signed_offset);
    if (offset >= slots_.size()) {
        return {.status = ReceiveStatus::beyond_window};
    }

    const std::size_t capacity = slots_.size();
    const std::size_t sum = head_ + offset;
    const std::size_t slot = sum >= capacity ? sum - capacity : sum;
    if (slots_[slot] != 0U) {
        return {.status = ReceiveStatus::duplicate};
    }
    slots_[slot] = 1U;

    ReceiveDecision decision;
    decision.status = offset == 0U
        ? ReceiveStatus::accepted_in_order
        : ReceiveStatus::accepted_out_of_order;
    if (offset > 0U) {
        decision.gap_before_packet = SequenceRange{
            .first = first_expected_,
            .last = sequence.advanced(SequenceNumber::mask),
        };
        return decision;
    }

    while (slots_[head_] != 0U) {
        slots_[head_] = 0U;
        ++head_;
        if (head_ == capacity) {
            head_ = 0U;
        }
        first_expected_ = first_expected_.next();
        ++decision.contiguous_advance;
    }
    return decision;
}

ReceiveLossList::ReceiveLossList(std::size_t capacity)
    : entries_(capacity * 2U)
    , admission_capacity_(capacity)
{
    if (capacity == 0U || capacity >= SequenceNumber::half_range) {
        throw std::invalid_argument(
            "receive-loss capacity is outside sequence space");
    }
}

bool ReceiveLossList::contains(SequenceNumber sequence) const noexcept
{
    return find_containing(sequence) != size_;
}

void ReceiveLossList::note_added(const Entry& entry) noexcept
{
    if (entry.fresh) {
        ++fresh_count_;
    }
    if (entry.initial_report_pending || entry.periodic_report_pending) {
        ++pending_count_;
    }
}

void ReceiveLossList::note_removed(const Entry& entry) noexcept
{
    if (entry.fresh) {
        --fresh_count_;
    }
    if (entry.initial_report_pending || entry.periodic_report_pending) {
        --pending_count_;
    }
}

std::size_t ReceiveLossList::lower_bound(SequenceNumber sequence) const noexcept
{
    std::size_t low = 0;
    std::size_t high = size_;
    while (low < high) {
        const std::size_t middle = low + (high - low) / 2U;
        if (sequence.distance_from(entries_[middle].range.last) > 0) {
            low = middle + 1U;
        } else {
            high = middle;
        }
    }
    return low;
}

namespace {

constexpr std::uint64_t initial_loss_position = std::uint64_t {1} << 62;

[[nodiscard]] std::uint64_t range_span(SequenceRange range) noexcept
{
    return static_cast<std::uint64_t>(range.last.distance_from(range.first));
}

[[nodiscard]] bool range_contains(
    SequenceRange range, SequenceNumber value) noexcept
{
    const auto offset = value.distance_from(range.first);
    return offset >= 0 && offset <= range.last.distance_from(range.first);
}

[[nodiscard]] bool ranges_overlap(
    SequenceRange left, SequenceRange right) noexcept
{
    return range_contains(left, right.first)
        || range_contains(right, left.first);
}

[[nodiscard]] bool is_strictly_sorted_disjoint(
    std::span<const SequenceRange> ranges, bool& has_invalid_range) noexcept
{
    has_invalid_range = false;
    if (ranges.empty()) {
        return true;
    }
    const SequenceNumber origin = ranges.front().first;
    std::int32_t previous_last = 0;
    for (std::size_t index = 0; index < ranges.size(); ++index) {
        if (ranges[index].last.distance_from(ranges[index].first) < 0) {
            has_invalid_range = true;
            return false;
        }
        const std::int32_t first_offset =
            ranges[index].first.distance_from(origin);
        const std::int32_t last_offset =
            ranges[index].last.distance_from(origin);
        if (first_offset < 0 || last_offset < first_offset) {
            return false;
        }
        if (index != 0U && first_offset <= previous_last) {
            return false;
        }
        previous_last = last_offset;
    }
    return true;
}

// Given two valid sequences that are each monotonic within one half-range from
// their own first endpoint, verify whether both fit monotonically within one
// half-range from their shared earliest endpoint `origin`.
[[nodiscard]] bool shares_single_sequence_origin(SequenceRange left_first_range,
    SequenceRange left_last_range, SequenceRange right_first_range,
    SequenceRange right_last_range, SequenceNumber& origin) noexcept
{
    origin = left_first_range.first.distance_from(right_first_range.first) <= 0
        ? left_first_range.first
        : right_first_range.first;
    const std::int32_t left_first =
        left_first_range.first.distance_from(origin);
    const std::int32_t left_last = left_last_range.last.distance_from(origin);
    const std::int32_t right_first =
        right_first_range.first.distance_from(origin);
    const std::int32_t right_last = right_last_range.last.distance_from(origin);
    return left_first >= 0 && left_last >= left_first && right_first >= 0
        && right_last >= right_first;
}

} // namespace

std::size_t ReceiveLossList::find_containing(
    SequenceNumber sequence) const noexcept
{
    if (single_epoch_) {
        const auto index = lower_bound(sequence);
        return index < size_ && range_contains(entries_[index].range, sequence)
            ? index
            : size_;
    }
    for (std::size_t index = 0; index < size_; ++index) {
        if (range_contains(entries_[index].range, sequence)) {
            return index;
        }
    }
    return size_;
}

bool ReceiveLossList::shares_single_epoch(SequenceRange range) const noexcept
{
    SequenceNumber origin {};
    return size_ != 0U && single_epoch_
        && shares_single_sequence_origin(entries_[0].range,
            entries_[size_ - 1U].range, range, range, origin);
}

bool ReceiveLossList::add(
    SequenceRange range, std::uint32_t initial_ttl) noexcept
{
    return add_all(std::span<const SequenceRange> {&range, 1U}, initial_ttl);
}

bool ReceiveLossList::add_all(
    std::span<const SequenceRange> ranges, std::uint32_t initial_ttl) noexcept
{
    if (!can_append(ranges)) {
        return false;
    }

    for (const auto& range : ranges) {
        std::uint64_t position = initial_loss_position;
        if (size_ != 0U) {
            const auto& previous = entries_[size_ - 1U];
            position = previous.position + range_span(previous.range)
                + static_cast<std::uint64_t>(
                    range.first.distance_from(previous.range.last));
            if (single_epoch_) {
                SequenceNumber origin {};
                single_epoch_ = shares_single_sequence_origin(
                    entries_[0].range, previous.range, range, range, origin);
            }
        }
        entries_[size_] = {
            .range = range,
            .position = position,
            .ttl = initial_ttl,
            .fresh = initial_ttl != 0U,
            .initial_report_pending = initial_ttl == 0U,
        };
        note_added(entries_[size_]);
        ++size_;
    }
    return true;
}

bool ReceiveLossList::insert_sorted(
    SequenceRange range, std::uint32_t initial_ttl) noexcept
{
    if (range.last.distance_from(range.first) < 0) {
        return false;
    }
    if (!can_insert_all_sorted(std::span<const SequenceRange> {&range, 1U})) {
        // A fully covered range succeeds even when the list is at capacity.
        for (std::size_t i = 0; i < size_; ++i) {
            if (range_contains(entries_[i].range, range.first)
                && range_contains(entries_[i].range, range.last)) {
                return true;
            }
        }
        return false;
    }
    insert_disjoint(range, initial_ttl);
    return true;
}

void ReceiveLossList::insert_disjoint(
    SequenceRange range, std::uint32_t initial_ttl) noexcept
{
    std::size_t position = 0;
    SequenceNumber origin {};
    const bool keep_single_epoch = size_ == 0U
        || (single_epoch_
            && shares_single_sequence_origin(entries_[0].range,
                entries_[size_ - 1U].range, range, range, origin));
    if (size_ != 0U && keep_single_epoch) {
        const std::int32_t target = range.first.distance_from(origin);
        std::size_t low = 0;
        std::size_t high = size_;
        while (low < high) {
            const std::size_t middle = low + (high - low) / 2U;
            if (entries_[middle].range.first.distance_from(origin) < target) {
                low = middle + 1U;
            } else {
                high = middle;
            }
        }
        position = low;
    } else {
        while (position < size_
            && entries_[position].range.first.distance_from(range.first) < 0) {
            ++position;
        }
    }
    std::uint64_t unwrapped = initial_loss_position;
    if (size_ != 0U) {
        if (keep_single_epoch) {
            unwrapped = static_cast<std::uint64_t>(
                static_cast<std::int64_t>(entries_[0].position)
                + range.first.distance_from(entries_[0].range.first));
        } else if (position < size_) {
            unwrapped = entries_[position].position
                - static_cast<std::uint64_t>(
                    entries_[position].range.first.distance_from(range.first));
        } else {
            const auto& previous = entries_[size_ - 1U];
            unwrapped = previous.position + range_span(previous.range)
                + static_cast<std::uint64_t>(
                    range.first.distance_from(previous.range.last));
        }
    }
    single_epoch_ = keep_single_epoch;
    for (std::size_t source = size_; source > position; --source) {
        entries_[source] = entries_[source - 1U];
    }
    entries_[position] = {
        .range = range,
        .position = unwrapped,
        .ttl = initial_ttl,
        .fresh = initial_ttl != 0U,
        .initial_report_pending = initial_ttl == 0U,
    };
    note_added(entries_[position]);
    ++size_;
}

bool ReceiveLossList::can_insert_all_sorted(
    std::span<const SequenceRange> ranges) const noexcept
{
    if (ranges.empty()) {
        return true;
    }
    if (size_ > admission_capacity_
        || ranges.size() > admission_capacity_ - size_) {
        return false;
    }
    bool has_invalid = false;
    if (is_strictly_sorted_disjoint(ranges, has_invalid)) {
        if (size_ == 0U) {
            return true;
        }
        SequenceNumber min_first {};
        if (single_epoch_
            && shares_single_sequence_origin(entries_[0].range,
                entries_[size_ - 1U].range, ranges.front(), ranges.back(),
                min_first)) {
            const auto first_offset =
                ranges.front().first.distance_from(min_first);
            std::size_t low = 0;
            std::size_t high = size_;
            while (low < high) {
                const std::size_t mid = low + (high - low) / 2U;
                if (entries_[mid].range.last.distance_from(min_first)
                    < first_offset) {
                    low = mid + 1U;
                } else {
                    high = mid;
                }
            }
            std::size_t entry = low;
            for (const SequenceRange& range : ranges) {
                const auto range_first = range.first.distance_from(min_first);
                const auto range_last = range.last.distance_from(min_first);
                while (entry < size_
                    && entries_[entry].range.last.distance_from(min_first)
                        < range_first) {
                    ++entry;
                }
                if (entry < size_
                    && entries_[entry].range.first.distance_from(min_first)
                        <= range_last) {
                    return false;
                }
            }
            return true;
        }
    } else if (has_invalid) {
        return false;
    }
    for (std::size_t index = 0; index < ranges.size(); ++index) {
        const SequenceRange& range = ranges[index];
        if (range.last.distance_from(range.first) < 0) {
            return false;
        }
        for (std::size_t entry = 0; entry < size_; ++entry) {
            if (ranges_overlap(range, entries_[entry].range)) {
                return false;
            }
        }
        for (std::size_t earlier = 0; earlier < index; ++earlier) {
            if (ranges_overlap(range, ranges[earlier])) {
                return false;
            }
        }
    }
    return true;
}

bool ReceiveLossList::insert_sorted_batch(
    std::span<const SequenceRange> ranges, std::uint32_t initial_ttl) noexcept
{
    if (ranges.empty()) {
        return true;
    }
    if (size_ > admission_capacity_
        || ranges.size() > admission_capacity_ - size_) {
        return false;
    }
    bool has_invalid = false;
    if (is_strictly_sorted_disjoint(ranges, has_invalid)) {
        if (size_ == 0U) {
            for (std::size_t i = 0; i < ranges.size(); ++i) {
                entries_[i] = {
                    .range = ranges[i],
                    .position = initial_loss_position
                        + static_cast<std::uint64_t>(
                            ranges[i].first.distance_from(ranges[0].first)),
                    .ttl = initial_ttl,
                    .fresh = initial_ttl != 0U,
                    .initial_report_pending = initial_ttl == 0U,
                };
                note_added(entries_[i]);
            }
            size_ = ranges.size();
            single_epoch_ = true;
            return true;
        }
        SequenceNumber min_first {};
        if (single_epoch_
            && shares_single_sequence_origin(entries_[0].range,
                entries_[size_ - 1U].range, ranges.front(), ranges.back(),
                min_first)) {
            const auto first_offset =
                ranges.front().first.distance_from(min_first);
            std::size_t low = 0;
            std::size_t high = size_;
            while (low < high) {
                const std::size_t mid = low + (high - low) / 2U;
                if (entries_[mid].range.last.distance_from(min_first)
                    < first_offset) {
                    low = mid + 1U;
                } else {
                    high = mid;
                }
            }
            std::size_t entry = low;
            for (const SequenceRange& range : ranges) {
                const auto range_first = range.first.distance_from(min_first);
                const auto range_last = range.last.distance_from(min_first);
                while (entry < size_
                    && entries_[entry].range.last.distance_from(min_first)
                        < range_first) {
                    ++entry;
                }
                if (entry < size_
                    && entries_[entry].range.first.distance_from(min_first)
                        <= range_last) {
                    return false;
                }
            }
            const SequenceNumber anchor_seq = entries_[0].range.first;
            const auto anchor_pos =
                static_cast<std::int64_t>(entries_[0].position);
            std::size_t read_e = size_;
            std::size_t read_r = ranges.size();
            std::size_t write = size_ + ranges.size();
            while (read_r > 0U) {
                if (read_e > 0U
                    && entries_[read_e - 1U].range.first.distance_from(
                           min_first)
                        > ranges[read_r - 1U].first.distance_from(min_first)) {
                    entries_[--write] = entries_[--read_e];
                } else {
                    const SequenceRange added = ranges[--read_r];
                    Entry created {
                        .range = added,
                        .position = static_cast<std::uint64_t>(
                            anchor_pos + added.first.distance_from(anchor_seq)),
                        .ttl = initial_ttl,
                        .fresh = initial_ttl != 0U,
                        .initial_report_pending = initial_ttl == 0U,
                    };
                    note_added(created);
                    entries_[--write] = created;
                }
            }
            size_ += ranges.size();
            return true;
        }
    } else if (has_invalid) {
        return false;
    }
    if (!can_insert_all_sorted(ranges)) {
        return false;
    }
    for (const SequenceRange& range : ranges) {
        insert_disjoint(range, initial_ttl);
    }
    return true;
}

bool ReceiveLossList::can_append(
    std::span<const SequenceRange> ranges) const noexcept
{
    if (size_ > admission_capacity_
        || ranges.size() > admission_capacity_ - size_) {
        return false;
    }

    bool has_previous = size_ != 0U;
    SequenceNumber previous_last {};
    if (has_previous) {
        previous_last = entries_[size_ - 1U].range.last;
    }

    for (const auto& range : ranges) {
        if (range.last.distance_from(range.first) < 0
            || (has_previous
                && range.first.distance_from(previous_last) <= 0)) {
            return false;
        }
        previous_last = range.last;
        has_previous = true;
    }
    return true;
}

void ReceiveLossList::refresh_single_epoch() noexcept
{
    if (size_ <= 1U) {
        single_epoch_ = true;
        return;
    }
    const auto& last = entries_[size_ - 1U];
    const std::uint64_t last_end = last.position + range_span(last.range);
    single_epoch_ = last_end >= entries_[0].position
        && (last_end - entries_[0].position) < SequenceNumber::half_range;
}

void ReceiveLossList::erase(std::size_t index) noexcept
{
    note_removed(entries_[index]);
    for (std::size_t source = index + 1U; source < size_; ++source) {
        entries_[source - 1U] = entries_[source];
    }
    --size_;
    entries_[size_] = {};
    refresh_single_epoch();
}

ReceiveLossRemoval ReceiveLossList::remove(
    SequenceNumber sequence) noexcept
{
    const std::size_t index = find_containing(sequence);
    if (index < size_) {
        auto& entry = entries_[index];
        const std::int32_t from_first =
            sequence.distance_from(entry.range.first);
        const std::int32_t from_last =
            sequence.distance_from(entry.range.last);
        const ReceiveLossRemoval result{
            .removed = true,
            .remaining_ttl = entry.fresh ? entry.ttl : 0U,
        };
        if (from_first == 0 && from_last == 0) {
            erase(index);
            return result;
        }
        if (from_first == 0) {
            entry.range.first = sequence.next();
            ++entry.position;
            return result;
        }
        if (from_last == 0) {
            entry.range.last =
                sequence.advanced(SequenceNumber::mask);
            return result;
        }

        if (size_ == entries_.size()) {
            return {.capacity_exhausted = true};
        }
        const Entry upper = entry;
        for (std::size_t source = size_; source > index + 1U; --source) {
            entries_[source] = entries_[source - 1U];
        }
        entry.range.last =
            sequence.advanced(SequenceNumber::mask);
        entries_[index + 1U] = upper;
        entries_[index + 1U].range.first = sequence.next();
        entries_[index + 1U].position =
            entry.position + static_cast<std::uint64_t>(from_first) + 1U;
        note_added(entries_[index + 1U]);
        ++size_;
        return result;
    }
    return {};
}

void ReceiveLossList::remove_through(
    SequenceNumber last) noexcept
{
    if (size_ == 0U) {
        return;
    }
    const auto cutoff_offset = last.distance_from(entries_[0].range.first);
    if (cutoff_offset < 0) {
        return;
    }
    const std::uint64_t cutoff =
        entries_[0].position + static_cast<std::uint64_t>(cutoff_offset);
    std::size_t removed = 0;
    while (removed < size_) {
        auto& entry = entries_[removed];
        if (entry.position > cutoff) {
            break;
        }
        const std::uint64_t end = entry.position + range_span(entry.range);
        if (cutoff < end) {
            entry.position = cutoff + 1U;
            entry.range.first = last.next();
            break;
        }
        ++removed;
    }
    if (removed == 0U) {
        refresh_single_epoch();
        return;
    }
    for (std::size_t index = 0; index < removed; ++index) {
        note_removed(entries_[index]);
    }

    // Compact the surviving suffix once. Erasing each covered range in turn
    // repeatedly moves the same survivors and is quadratic for fragmented loss.
    const std::size_t previous_size = size_;
    size_ -= removed;
    for (std::size_t index = 0; index < size_; ++index) {
        entries_[index] = entries_[index + removed];
    }
    for (std::size_t index = size_; index < previous_size; ++index) {
        entries_[index] = {};
    }
    refresh_single_epoch();
}

bool ReceiveLossList::remove_range(SequenceRange range) noexcept
{
    if (range.last.distance_from(range.first) < 0) {
        return false;
    }
    if (size_ == 0U) {
        return true;
    }
    if (!shares_single_epoch(range)) {
        return remove_range_across_epochs(range);
    }
    std::size_t read = lower_bound(range.first);
    std::size_t write = read;
    for (; read < size_; ++read) {
        auto& entry = entries_[read];
        if (range.last.distance_from(entry.range.first) < 0) {
            break;
        }
        if (ranges_overlap(range, entry.range)) {
            const bool covers_head = range_contains(range, entry.range.first);
            const bool covers_tail = range_contains(range, entry.range.last);
            if (covers_head && covers_tail) {
                note_removed(entry);
                continue;
            }
            if (covers_head) {
                const SequenceNumber next_first = range.last.next();
                entry.position += static_cast<std::uint64_t>(
                    next_first.distance_from(entry.range.first));
                entry.range.first = next_first;
            } else if (covers_tail) {
                entry.range.last = range.first.advanced(SequenceNumber::mask);
            } else {
                // A cut strictly inside one disjoint entry affects only it.
                if (size_ == entries_.size()) {
                    return false;
                }
                for (std::size_t i = size_; i > read + 1U; --i) {
                    entries_[i] = entries_[i - 1U];
                }
                const SequenceNumber next_first = range.last.next();
                entries_[read + 1U] = entry;
                entries_[read + 1U].position = entry.position
                    + static_cast<std::uint64_t>(
                        next_first.distance_from(entry.range.first));
                entries_[read + 1U].range.first = next_first;
                entry.range.last = range.first.advanced(SequenceNumber::mask);
                note_added(entries_[read + 1U]);
                ++size_;
                return true;
            }
        }
        if (write != read) {
            entries_[write] = entry;
        }
        ++write;
    }
    if (write != read) {
        const auto new_size = size_ - (read - write);
        for (; read < size_; ++read) {
            entries_[write++] = entries_[read];
        }
        for (std::size_t i = new_size; i < size_; ++i) {
            entries_[i] = {};
        }
        size_ = new_size;
    }
    refresh_single_epoch();
    return true;
}

bool ReceiveLossList::remove_range_across_epochs(SequenceRange range) noexcept
{
    // One cut can touch several copies of the same wire sequence. Count
    // the final size first so a capacity failure cannot change the list.
    std::size_t removed = 0;
    std::size_t splits = 0;
    for (std::size_t i = 0; i < size_; ++i) {
        const auto entry = entries_[i].range;
        if (!ranges_overlap(range, entry)) {
            continue;
        }
        const bool head = range_contains(range, entry.first);
        const bool tail = range_contains(range, entry.last);
        removed += head && tail;
        splits += !head && !tail;
    }
    const auto new_size = size_ - removed + splits;
    if (new_size > entries_.size()) {
        return false;
    }

    // Drop covered entries and trim the outer overlaps in one forward pass.
    // Strict interior cuts remain intact until the backward split pass.
    std::size_t kept = 0;
    for (std::size_t i = 0; i < size_; ++i) {
        auto& entry = entries_[i];
        if (ranges_overlap(range, entry.range)) {
            const bool head = range_contains(range, entry.range.first);
            const bool tail = range_contains(range, entry.range.last);
            if (head && tail) {
                note_removed(entry);
                continue;
            }
            if (head) {
                const SequenceNumber next_first = range.last.next();
                entry.position += static_cast<std::uint64_t>(
                    next_first.distance_from(entry.range.first));
                entry.range.first = next_first;
            } else if (tail) {
                entry.range.last = range.first.advanced(SequenceNumber::mask);
            }
        }
        if (kept != i) {
            entries_[kept] = entry;
        }
        ++kept;
    }

    // Expand into the final positions without overwriting unread survivors.
    for (std::size_t out = new_size; kept < out;) {
        auto entry = entries_[--kept];
        if (ranges_overlap(range, entry.range)) {
            const SequenceNumber next_first = range.last.next();
            auto upper = entry;
            upper.position = entry.position
                + static_cast<std::uint64_t>(
                    next_first.distance_from(entry.range.first));
            upper.range.first = next_first;
            entries_[--out] = upper;
            note_added(upper);
            entry.range.last = range.first.advanced(SequenceNumber::mask);
        }
        entries_[--out] = entry;
    }
    for (std::size_t i = new_size; i < size_; ++i) {
        entries_[i] = {};
    }
    size_ = new_size;
    refresh_single_epoch();
    return true;
}

void ReceiveLossList::rearm_report(SequenceRange range) noexcept
{
    if (range.last.distance_from(range.first) < 0) {
        return;
    }
    const bool ordered = shares_single_epoch(range);
    for (std::size_t index = ordered ? lower_bound(range.first) : 0U;
        index < size_; ++index) {
        auto& entry = entries_[index];
        if (ordered && entry.range.first.distance_from(range.last) > 0) {
            break;
        }
        if (!ordered && !ranges_overlap(range, entry.range)) {
            continue;
        }
        if (entry.fresh) {
            continue;
        }
        if (!entry.initial_report_pending && !entry.periodic_report_pending) {
            ++pending_count_;
        }
        entry.initial_report_pending = true;
        entry.reported = false;
    }
}

void ReceiveLossList::age_fresh() noexcept
{
    if (fresh_count_ == 0U) {
        return;
    }
    for (std::size_t index = 0; index < size_; ++index) {
        auto& entry = entries_[index];
        if (!entry.fresh) {
            continue;
        }
        if (entry.ttl == 0U) {
            entry.fresh = false;
            --fresh_count_;
            if (!entry.initial_report_pending
                && !entry.periodic_report_pending) {
                ++pending_count_;
            }
            entry.initial_report_pending = true;
        } else {
            --entry.ttl;
        }
    }
}

void ReceiveLossList::mark_periodic_reports(std::uint64_t now_microseconds,
    std::uint64_t retry_interval_microseconds) noexcept
{
    for (std::size_t index = 0; index < size_; ++index) {
        auto& entry = entries_[index];
        if (entry.fresh) {
            continue;
        }
        if (entry.reported
            && (now_microseconds < entry.last_report_microseconds
                || now_microseconds - entry.last_report_microseconds
                    < retry_interval_microseconds)) {
            continue;
        }
        if (!entry.initial_report_pending && !entry.periodic_report_pending) {
            ++pending_count_;
        }
        entry.periodic_report_pending = true;
    }
}

std::optional<SequenceRange> ReceiveLossList::take_pending_report(
    std::uint64_t now_microseconds) noexcept
{
    SequenceRange report;
    return take_pending_reports({&report, 1U}, now_microseconds) == 1U
        ? std::optional<SequenceRange> {report}
        : std::nullopt;
}

std::size_t ReceiveLossList::take_pending_reports(
    std::span<SequenceRange> destination,
    std::uint64_t now_microseconds) noexcept
{
    std::size_t written = 0;
    for (std::size_t index = 0;
        index < size_ && pending_count_ != 0U && written < destination.size();
        ++index) {
        auto& entry = entries_[index];
        if (!entry.initial_report_pending
            && !entry.periodic_report_pending) {
            continue;
        }
        destination[written++] = entry.range;
        entry.reported = true;
        entry.last_report_microseconds = now_microseconds;
        entry.initial_report_pending = false;
        entry.periodic_report_pending = false;
        --pending_count_;
    }
    return written;
}

} // namespace robotweax::srt
