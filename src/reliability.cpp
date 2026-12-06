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
    const std::size_t index = lower_bound(sequence);
    return index < size_
        && sequence.distance_from(entries_[index].range.first) >= 0;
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

[[nodiscard]] bool ranges_overlap(
    const SequenceRange& left, const SequenceRange& right) noexcept
{
    const bool left_starts_by_right_end =
        left.first.distance_from(right.last) <= 0;
    const bool right_starts_by_left_end =
        right.first.distance_from(left.last) <= 0;
    return left_starts_by_right_end && right_starts_by_left_end;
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
        if (size_ != 0U && single_epoch_) {
            SequenceNumber origin {};
            single_epoch_ = shares_single_sequence_origin(entries_[0].range,
                entries_[size_ - 1U].range, range, range, origin);
        }
        entries_[size_] = {
            .range = range,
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
    // Skip fully covered ranges, but reject partial overlaps without mutation.
    if (position > 0U) {
        const SequenceRange& previous = entries_[position - 1U].range;
        if (range.first.distance_from(previous.last) <= 0) {
            return range.last.distance_from(previous.last) <= 0;
        }
    }
    if (position < size_) {
        const SequenceRange& following = entries_[position].range;
        if (following.first.distance_from(range.last) <= 0) {
            return range.first == following.first
                && range.last.distance_from(following.last) <= 0;
        }
    }
    if (size_ >= admission_capacity_) {
        return false;
    }
    single_epoch_ = keep_single_epoch;
    for (std::size_t source = size_; source > position; --source) {
        entries_[source] = entries_[source - 1U];
    }
    entries_[position] = {
        .range = range,
        .ttl = initial_ttl,
        .fresh = initial_ttl != 0U,
        .initial_report_pending = initial_ttl == 0U,
    };
    note_added(entries_[position]);
    ++size_;
    return true;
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
                    Entry created {
                        .range = ranges[--read_r],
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
        (void)insert_sorted(range, initial_ttl);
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

void ReceiveLossList::erase(std::size_t index) noexcept
{
    note_removed(entries_[index]);
    for (std::size_t source = index + 1U; source < size_; ++source) {
        entries_[source - 1U] = entries_[source];
    }
    --size_;
    entries_[size_] = {};
    if (size_ <= 1U) {
        single_epoch_ = true;
    }
}

ReceiveLossRemoval ReceiveLossList::remove(
    SequenceNumber sequence) noexcept
{
    // Sorted, disjoint entries: only the first entry ending at or after the
    // sequence can contain it.
    const std::size_t index = lower_bound(sequence);
    if (index < size_) {
        auto& entry = entries_[index];
        const std::int32_t from_first =
            sequence.distance_from(entry.range.first);
        const std::int32_t from_last =
            sequence.distance_from(entry.range.last);
        if (from_first < 0 || from_last > 0) {
            return {};
        }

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
        note_added(entries_[index + 1U]);
        ++size_;
        return result;
    }
    return {};
}

void ReceiveLossList::remove_through(
    SequenceNumber last) noexcept
{
    std::size_t removed = 0;
    while (removed < size_) {
        auto& entry = entries_[removed];
        if (last.distance_from(entry.range.first) < 0) {
            break;
        }
        if (last.distance_from(entry.range.last) < 0) {
            entry.range.first = last.next();
            break;
        }
        ++removed;
    }
    if (removed == 0U) {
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
    if (size_ <= 1U) {
        single_epoch_ = true;
    }
}

bool ReceiveLossList::remove_range(SequenceRange range) noexcept
{
    if (range.last.distance_from(range.first) < 0) {
        return false;
    }
    // Single pass from the first entry ending at or after range.first: trim at
    // most one leading tail and one trailing head, and compact any contiguous
    // run of fully covered entries once to avoid quadratic shifting.
    std::size_t index = lower_bound(range.first);
    std::size_t erase_begin = size_;
    std::size_t erase_end = size_;
    while (index < size_) {
        auto& entry = entries_[index];
        if (range.last.distance_from(entry.range.first) < 0) {
            // Entries are sorted; nothing later can overlap.
            break;
        }
        if (range.first.distance_from(entry.range.last) > 0) {
            ++index;
            continue;
        }
        const bool covers_head =
            range.first.distance_from(entry.range.first) <= 0;
        const bool covers_tail =
            range.last.distance_from(entry.range.last) >= 0;
        if (covers_head && covers_tail) {
            if (erase_begin == size_) {
                erase_begin = index;
            }
            erase_end = index + 1U;
            ++index;
            continue;
        }
        if (covers_head) {
            entry.range.first = range.last.next();
            break;
        }
        if (covers_tail) {
            entry.range.last = range.first.advanced(SequenceNumber::mask);
            ++index;
            continue;
        }
        // The range lies strictly inside this entry: split it.
        if (size_ == entries_.size()) {
            return false;
        }
        const Entry upper = entry;
        for (std::size_t source = size_; source > index + 1U; --source) {
            entries_[source] = entries_[source - 1U];
        }
        entry.range.last = range.first.advanced(SequenceNumber::mask);
        entries_[index + 1U] = upper;
        entries_[index + 1U].range.first = range.last.next();
        note_added(entries_[index + 1U]);
        ++size_;
        return true;
    }
    if (erase_begin < erase_end) {
        for (std::size_t i = erase_begin; i < erase_end; ++i) {
            note_removed(entries_[i]);
        }
        const std::size_t removed = erase_end - erase_begin;
        const std::size_t previous_size = size_;
        size_ -= removed;
        for (std::size_t i = erase_begin; i < size_; ++i) {
            entries_[i] = entries_[i + removed];
        }
        for (std::size_t i = size_; i < previous_size; ++i) {
            entries_[i] = {};
        }
        if (size_ <= 1U) {
            single_epoch_ = true;
        }
    }
    return true;
}

void ReceiveLossList::rearm_report(SequenceRange range) noexcept
{
    for (std::size_t index = lower_bound(range.first); index < size_; ++index) {
        auto& entry = entries_[index];
        if (entry.range.first.distance_from(range.last) > 0) {
            break;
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
