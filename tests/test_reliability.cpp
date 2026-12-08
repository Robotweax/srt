#include "test.hpp"

#include "robotweax/srt/reliability.hpp"

#include <array>
#include <iterator>
#include <set>

using namespace robotweax::srt;

TEST(receive_window_tracks_gap_and_recovery)
{
    ReceiveWindow window{SequenceNumber{100}, 32};
    const auto out_of_order = window.observe(SequenceNumber{102});
    REQUIRE_EQ(out_of_order.status, ReceiveStatus::accepted_out_of_order);
    REQUIRE(out_of_order.gap_before_packet.has_value());
    REQUIRE_EQ(out_of_order.gap_before_packet->first, SequenceNumber{100});
    REQUIRE_EQ(out_of_order.gap_before_packet->last, SequenceNumber{101});

    const auto first = window.observe(SequenceNumber{100});
    REQUIRE_EQ(first.contiguous_advance, 1U);
    REQUIRE_EQ(window.first_expected(), SequenceNumber{101});

    const auto second = window.observe(SequenceNumber{101});
    REQUIRE_EQ(second.contiguous_advance, 2U);
    REQUIRE_EQ(window.first_expected(), SequenceNumber{103});
}

TEST(receive_window_handles_wrap_and_duplicates)
{
    ReceiveWindow window{SequenceNumber{SequenceNumber::mask}, 8};
    REQUIRE_EQ(window.observe(SequenceNumber{0}).status, ReceiveStatus::accepted_out_of_order);
    REQUIRE_EQ(window.observe(SequenceNumber{0}).status, ReceiveStatus::duplicate);
    const auto final = window.observe(SequenceNumber{SequenceNumber::mask});
    REQUIRE_EQ(final.contiguous_advance, 2U);
    REQUIRE_EQ(window.first_expected(), SequenceNumber{1});
}

TEST(receive_window_rejects_packets_outside_bounds)
{
    ReceiveWindow window{SequenceNumber{10}, 4};
    REQUIRE_EQ(window.observe(SequenceNumber{9}).status, ReceiveStatus::older_than_window);
    REQUIRE_EQ(window.observe(SequenceNumber{14}).status, ReceiveStatus::beyond_window);
}

TEST(receive_loss_list_ages_splits_and_handles_sequence_rollover)
{
    ReceiveLossList losses{8};
    REQUIRE(losses.add({
        .first = SequenceNumber{SequenceNumber::mask - 1U},
        .last = SequenceNumber{1},
    }, 2));
    REQUIRE(!losses.has_pending_report());

    const auto first_recovery =
        losses.remove(SequenceNumber{SequenceNumber::mask});
    REQUIRE(first_recovery.removed);
    REQUIRE_EQ(first_recovery.remaining_ttl, 2U);
    REQUIRE_EQ(losses.size(), 2U);

    losses.age_fresh();
    REQUIRE(!losses.has_pending_report());
    const auto second_recovery =
        losses.remove(SequenceNumber{0});
    REQUIRE(second_recovery.removed);
    REQUIRE_EQ(second_recovery.remaining_ttl, 1U);

    losses.age_fresh();
    REQUIRE(!losses.has_pending_report());
    losses.age_fresh();
    REQUIRE(losses.has_pending_report());

    const auto lower = losses.take_pending_report();
    const auto upper = losses.take_pending_report();
    REQUIRE(lower.has_value());
    REQUIRE(upper.has_value());
    REQUIRE_EQ(lower->first,
        SequenceNumber{SequenceNumber::mask - 1U});
    REQUIRE_EQ(lower->last,
        SequenceNumber{SequenceNumber::mask - 1U});
    REQUIRE_EQ(upper->first, SequenceNumber{1});
    REQUIRE_EQ(upper->last, SequenceNumber{1});
    REQUIRE(!losses.take_pending_report().has_value());
}

TEST(receive_loss_list_periodic_reports_and_drop_removal_cover_all_ranges)
{
    ReceiveLossList losses{8};
    REQUIRE(losses.add({
        .first = SequenceNumber{10},
        .last = SequenceNumber{11},
    }, 5));
    REQUIRE(losses.add({
        .first = SequenceNumber{13},
        .last = SequenceNumber{15},
    }, 5));

    for (unsigned age = 0; age < 6; ++age) {
        losses.age_fresh();
    }
    losses.mark_periodic_reports();
    const auto first = losses.take_pending_report();
    const auto second = losses.take_pending_report();
    REQUIRE(first.has_value());
    REQUIRE(second.has_value());
    REQUIRE_EQ(first->first, SequenceNumber{10});
    REQUIRE_EQ(first->last, SequenceNumber{11});
    REQUIRE_EQ(second->first, SequenceNumber{13});
    REQUIRE_EQ(second->last, SequenceNumber{15});

    losses.remove_through(SequenceNumber{14});
    REQUIRE_EQ(losses.size(), 1U);
    losses.mark_periodic_reports();
    const auto remaining = losses.take_pending_report();
    REQUIRE(remaining.has_value());
    REQUIRE_EQ(remaining->first, SequenceNumber{15});
    REQUIRE_EQ(remaining->last, SequenceNumber{15});
}

TEST(receive_loss_list_remove_range_keeps_losses_outside_the_range)
{
    ReceiveLossList losses {8};
    REQUIRE(losses.add({SequenceNumber {10}, SequenceNumber {12}}, 1));
    REQUIRE(losses.add({SequenceNumber {20}, SequenceNumber {25}}, 1));
    REQUIRE(losses.add({SequenceNumber {30}, SequenceNumber {30}}, 1));

    // A range covering only the middle entry leaves the others intact.
    REQUIRE(losses.remove_range({SequenceNumber {20}, SequenceNumber {25}}));
    REQUIRE_EQ(losses.size(), 2U);

    // Trim the head and tail of entries the range partially overlaps.
    REQUIRE(losses.add({SequenceNumber {40}, SequenceNumber {45}}, 1));
    REQUIRE(losses.remove_range({SequenceNumber {12}, SequenceNumber {30}}));
    losses.age_fresh();
    losses.age_fresh();
    losses.mark_periodic_reports();
    std::array<SequenceRange, 8> reports {};
    REQUIRE_EQ(losses.take_pending_reports(reports), 2U);
    REQUIRE_EQ(reports[0].first, SequenceNumber {10});
    REQUIRE_EQ(reports[0].last, SequenceNumber {11});
    REQUIRE_EQ(reports[1].first, SequenceNumber {40});
    REQUIRE_EQ(reports[1].last, SequenceNumber {45});

    // A range strictly inside an entry splits it.
    REQUIRE(losses.remove_range({SequenceNumber {42}, SequenceNumber {43}}));
    losses.mark_periodic_reports();
    REQUIRE_EQ(losses.take_pending_reports(reports), 3U);
    REQUIRE_EQ(reports[1].first, SequenceNumber {40});
    REQUIRE_EQ(reports[1].last, SequenceNumber {41});
    REQUIRE_EQ(reports[2].first, SequenceNumber {44});
    REQUIRE_EQ(reports[2].last, SequenceNumber {45});

    // A range across the sequence rollover is handled like any other.
    ReceiveLossList wrapped {4};
    REQUIRE(wrapped.add(
        {SequenceNumber {SequenceNumber::mask - 1U}, SequenceNumber {1}}, 1));
    REQUIRE(wrapped.remove_range(
        {SequenceNumber {SequenceNumber::mask}, SequenceNumber {0}}));
    wrapped.age_fresh();
    wrapped.age_fresh();
    wrapped.mark_periodic_reports();
    REQUIRE_EQ(wrapped.take_pending_reports(reports), 2U);
    REQUIRE_EQ(reports[0].first, SequenceNumber {SequenceNumber::mask - 1U});
    REQUIRE_EQ(reports[0].last, SequenceNumber {SequenceNumber::mask - 1U});
    REQUIRE_EQ(reports[1].first, SequenceNumber {1});
    REQUIRE_EQ(reports[1].last, SequenceNumber {1});
}

TEST(receive_loss_list_pending_and_membership_stay_consistent_under_churn)
{
    // The list keeps counters so per-packet paths skip full walks. A random
    // walk over every mutating operation checks that has_pending_report()
    // always agrees with what take_pending_reports() yields and that
    // remove() agrees with a plain set of lost sequences.
    std::uint32_t state = 0x1234'5678U;
    const auto next_random = [&state]() {
        state ^= state << 13U;
        state ^= state >> 17U;
        state ^= state << 5U;
        return state;
    };
    ReceiveLossList losses {64};
    std::set<std::uint32_t> model;
    std::uint32_t highest = 100;
    std::array<SequenceRange, 64> reports {};
    for (unsigned step = 0; step < 4'000; ++step) {
        switch (next_random() % 8U) {
        case 0:
        case 1: {
            // A new gap behind the highest sequence, fresh or not.
            const std::uint32_t gap = 1U + next_random() % 4U;
            const SequenceRange range {
                SequenceNumber {highest + 1U}, SequenceNumber {highest + gap}};
            const std::uint32_t ttl = next_random() % 3U;
            if (losses.add(range, ttl)) {
                for (std::uint32_t seq = highest + 1U; seq <= highest + gap;
                    ++seq) {
                    model.insert(seq);
                }
            }
            highest += gap + 1U;
            break;
        }
        case 2:
        case 3: {
            if (model.empty()) {
                break;
            }
            // Remove a lost sequence (hit) or a random one (mostly a miss).
            std::uint32_t target = 0;
            if (next_random() % 2U == 0U) {
                auto it = model.begin();
                std::advance(it, next_random() % model.size());
                target = *it;
            } else {
                target = highest - next_random() % 40U;
            }
            const auto removal = losses.remove(SequenceNumber {target});
            REQUIRE_EQ(removal.removed, model.erase(target) == 1U);
            break;
        }
        case 4:
            losses.age_fresh();
            break;
        case 5:
            // The membership model has no TTL. Expire the maximum generated
            // TTL before asserting that every surviving range is reportable.
            for (unsigned age = 0; age < 4; ++age) {
                losses.age_fresh();
            }
            losses.mark_periodic_reports();
            REQUIRE_EQ(losses.has_pending_report(), !model.empty());
            break;
        case 6: {
            const std::uint32_t through = highest - next_random() % 40U;
            losses.remove_through(SequenceNumber {through});
            for (auto it = model.begin(); it != model.end();) {
                it = *it <= through ? model.erase(it) : std::next(it);
            }
            break;
        }
        case 7: {
            const std::uint32_t first = highest - next_random() % 40U;
            const std::uint32_t last = first + next_random() % 6U;
            REQUIRE(losses.remove_range(
                {SequenceNumber {first}, SequenceNumber {last}}));
            for (auto it = model.begin(); it != model.end();) {
                it = (*it >= first && *it <= last) ? model.erase(it)
                                                   : std::next(it);
            }
            break;
        }
        }
        REQUIRE_EQ(losses.empty(), model.empty());
        const bool pending = losses.has_pending_report();
        const std::size_t taken = losses.take_pending_reports(reports);
        REQUIRE_EQ(pending, taken != 0U);
        REQUIRE(!losses.has_pending_report());
        for (std::size_t index = 0; index < taken; ++index) {
            for (std::uint32_t seq = reports[index].first.value();
                seq <= reports[index].last.value(); ++seq) {
                REQUIRE(model.contains(seq));
            }
        }
    }
}

TEST(receive_loss_list_batches_pending_ranges_without_losing_overflow)
{
    constexpr std::size_t batch_capacity = 8;
    ReceiveLossList losses{batch_capacity + 3U};
    for (std::size_t index = 0;
         index < batch_capacity + 3U; ++index) {
        const auto sequence = static_cast<std::uint32_t>(
            index * 2U + 10U);
        REQUIRE(losses.add({
            .first = SequenceNumber{sequence},
            .last = SequenceNumber{sequence},
        }, 1));
    }

    losses.age_fresh();
    losses.age_fresh();
    losses.mark_periodic_reports();
    std::array<SequenceRange, batch_capacity> first_batch{};
    REQUIRE_EQ(
        losses.take_pending_reports(first_batch),
        batch_capacity);
    REQUIRE_EQ(first_batch.front().first,
        SequenceNumber{10});
    REQUIRE_EQ(first_batch.back().first,
        SequenceNumber{24});
    REQUIRE(losses.has_pending_report());

    std::array<SequenceRange, batch_capacity> second_batch{};
    REQUIRE_EQ(
        losses.take_pending_reports(second_batch), 3U);
    REQUIRE_EQ(second_batch[0].first, SequenceNumber{26});
    REQUIRE_EQ(second_batch[2].first, SequenceNumber{30});
    REQUIRE(!losses.has_pending_report());
}

TEST(receive_loss_list_validates_batch_append_without_mutation)
{
    ReceiveLossList losses {3};
    REQUIRE(losses.add(
        {
            .first = SequenceNumber {10},
            .last = SequenceNumber {10},
        },
        0));

    const std::array overlapping {
        SequenceRange {
            .first = SequenceNumber {12},
            .last = SequenceNumber {12},
        },
        SequenceRange {
            .first = SequenceNumber {12},
            .last = SequenceNumber {13},
        },
    };
    REQUIRE(!losses.add_all(overlapping, 0));
    REQUIRE_EQ(losses.size(), 1U);

    const std::array valid {
        SequenceRange {
            .first = SequenceNumber {12},
            .last = SequenceNumber {12},
        },
        SequenceRange {
            .first = SequenceNumber {14},
            .last = SequenceNumber {14},
        },
    };
    REQUIRE(losses.add_all(valid, 0));
    REQUIRE_EQ(losses.size(), 3U);

    const std::array overflow {SequenceRange {
        .first = SequenceNumber {16},
        .last = SequenceNumber {16},
    }};
    REQUIRE(!losses.add_all(overflow, 0));
}

TEST(receive_loss_list_prefix_matches_packet_set_across_all_small_gap_patterns)
{
    for (const auto origin :
        {SequenceNumber {100}, SequenceNumber {SequenceNumber::mask - 3}}) {
        for (unsigned missing = 0; missing < 256; ++missing) {
            for (int cutoff = -1; cutoff <= 8; ++cutoff) {
                ReceiveLossList losses {8};
                for (unsigned index = 0; index < 8;) {
                    if ((missing & (1U << index)) == 0U) {
                        ++index;
                        continue;
                    }
                    const auto first = index;
                    while (
                        index + 1 < 8 && (missing & (1U << (index + 1))) != 0U)
                        ++index;
                    REQUIRE(losses.add(
                        {origin.advanced(first), origin.advanced(index)}, 0));
                    ++index;
                }
                const auto last = origin.advanced(cutoff < 0
                        ? SequenceNumber::mask
                        : static_cast<std::uint32_t>(cutoff));
                const unsigned covered = cutoff < 0
                    ? 0U
                    : (1U << static_cast<unsigned>(cutoff + 1)) - 1U;
                const unsigned expected = missing & ~covered;
                for (unsigned repeat = 0; repeat < 2; ++repeat) {
                    losses.remove_through(last);
                    if (repeat != 0U)
                        losses.mark_periodic_reports();
                    std::array<SequenceRange, 8> reports {};
                    const auto count = losses.take_pending_reports(reports);
                    REQUIRE_EQ(count, losses.size());
                    unsigned observed = 0;
                    for (std::size_t index = 0; index < count; ++index) {
                        const int first =
                            reports[index].first.distance_from(origin);
                        const int end =
                            reports[index].last.distance_from(origin);
                        REQUIRE(first >= 0 && first <= end && end < 8);
                        for (int bit = first; bit <= end; ++bit) {
                            REQUIRE(
                                (observed & (1U << static_cast<unsigned>(bit)))
                                == 0U);
                            observed |= 1U << static_cast<unsigned>(bit);
                        }
                    }
                    REQUIRE_EQ(observed, expected);
                    REQUIRE(!losses.has_pending_report());
                }
            }
        }
    }
}

TEST(receive_loss_list_prefix_preserves_report_flags_ttl_and_split_capacity)
{
    ReceiveLossList losses {4};
    REQUIRE(losses.add({SequenceNumber {10}, SequenceNumber {10}}, 0));
    REQUIRE(losses.add({SequenceNumber {20}, SequenceNumber {24}}, 3));
    losses.mark_periodic_reports();
    REQUIRE(
        losses.take_pending_report().has_value()); // Consume only the prefix.
    REQUIRE(losses.add({SequenceNumber {30}, SequenceNumber {32}}, 0));
    REQUIRE(losses.add({SequenceNumber {40}, SequenceNumber {44}}, 2));
    losses.remove_through(SequenceNumber {21});
    REQUIRE_EQ(losses.size(), 3U);
    std::array<SequenceRange, 4> reports {};
    REQUIRE_EQ(losses.take_pending_reports(reports), 1U);
    REQUIRE_EQ(reports[0].first, SequenceNumber {30});
    REQUIRE_EQ(reports[0].last, SequenceNumber {32});
    REQUIRE(!losses.has_pending_report());
    const auto split = losses.remove(SequenceNumber {23});
    REQUIRE(split.removed);
    REQUIRE_EQ(split.remaining_ttl, 3U);
    REQUIRE_EQ(losses.size(), 4U);
    REQUIRE(losses.remove(SequenceNumber {31}).removed);
    REQUIRE_EQ(losses.size(), 5U);
    losses.remove_through(SequenceNumber {24});
    const auto recovered = losses.remove(SequenceNumber {30});
    REQUIRE(recovered.removed);
    REQUIRE_EQ(recovered.remaining_ttl, 0U);
    REQUIRE_EQ(losses.size(), 2U);
    losses.remove_through(SequenceNumber {32});
    REQUIRE_EQ(losses.size(), 1U);
    losses.age_fresh();
    const auto fresh = losses.remove(SequenceNumber {40});
    REQUIRE(fresh.removed);
    REQUIRE_EQ(fresh.remaining_ttl, 1U);
    losses.age_fresh();
    REQUIRE(!losses.has_pending_report());
    losses.age_fresh();
    REQUIRE_EQ(losses.take_pending_reports(reports), 1U);
    REQUIRE_EQ(reports[0].first, SequenceNumber {41});
    REQUIRE_EQ(reports[0].last, SequenceNumber {44});
    REQUIRE(!losses.has_pending_report());
}

TEST(receive_loss_list_split_reserve_reports_overflow_without_losing_losses)
{
    ReceiveLossList losses {1};
    REQUIRE(losses.add({SequenceNumber {10}, SequenceNumber {20}}, 0));
    REQUIRE(losses.remove(SequenceNumber {12}).removed);
    REQUIRE_EQ(losses.size(), 2U);
    REQUIRE(!losses.contains(SequenceNumber {12}));
    REQUIRE(losses.contains(SequenceNumber {15}));

    const auto exhausted = losses.remove(SequenceNumber {15});
    REQUIRE(!exhausted.removed);
    REQUIRE(exhausted.capacity_exhausted);
    REQUIRE(losses.contains(SequenceNumber {15}));
    REQUIRE(!losses.remove_range({SequenceNumber {16}, SequenceNumber {17}}));
    REQUIRE(losses.contains(SequenceNumber {16}));
    REQUIRE(losses.contains(SequenceNumber {17}));
}

TEST(
    receive_loss_list_fragmented_prefix_removal_reuses_full_capacity_after_wrap)
{
    constexpr unsigned count = 256;
    const SequenceNumber first {SequenceNumber::mask - 300};
    ReceiveLossList losses {count};
    for (unsigned index = 0; index < count; ++index) {
        const auto sequence = first.advanced(index * 2);
        REQUIRE(losses.add({sequence, sequence}, 0));
    }
    losses.remove_through(
        first.advanced(255)); // Cut in a gap after 128 ranges.
    REQUIRE_EQ(losses.size(), 128U);
    losses.remove_through(first.advanced(510));
    REQUIRE(losses.empty());
    REQUIRE(!losses.has_pending_report());
    losses.remove_through(first.advanced(510));
    for (unsigned index = 0; index < count; ++index) {
        const auto sequence = first.advanced(512 + index * 2);
        REQUIRE(losses.add({sequence, sequence}, 2));
    }
    REQUIRE_EQ(losses.size(), count);
    REQUIRE(!losses.has_pending_report());
    const auto overflow = first.advanced(512 + count * 2);
    REQUIRE(!losses.add({overflow, overflow}, 0));
    losses.age_fresh();
    losses.age_fresh();
    losses.age_fresh();
    losses.mark_periodic_reports();
    std::array<SequenceRange, count> reports {};
    REQUIRE_EQ(losses.take_pending_reports(reports), count);
    REQUIRE_EQ(reports.front().first, first.advanced(512));
    REQUIRE_EQ(reports.back().last, first.advanced(512 + (count - 1) * 2));
}

TEST(receive_loss_list_sorted_insert_rejects_partial_overlaps)
{
    const std::array overlapping {
        SequenceRange {SequenceNumber {105}, SequenceNumber {120}},
        SequenceRange {SequenceNumber {90}, SequenceNumber {105}},
        SequenceRange {SequenceNumber {90}, SequenceNumber {120}},
        SequenceRange {SequenceNumber {100}, SequenceNumber {120}},
    };
    for (const auto& range : overlapping) {
        ReceiveLossList losses {4};
        REQUIRE(losses.insert_sorted(
            {SequenceNumber {100}, SequenceNumber {110}}, 2));
        REQUIRE(!losses.insert_sorted(range, 0));
        REQUIRE_EQ(losses.size(), 1U);
        REQUIRE(!losses.has_pending_report());
        losses.age_fresh();
        losses.age_fresh();
        REQUIRE(!losses.has_pending_report());
        losses.age_fresh();
        const auto report = losses.take_pending_report();
        REQUIRE(report.has_value());
        REQUIRE_EQ(report->first, SequenceNumber {100});
        REQUIRE_EQ(report->last, SequenceNumber {110});
        REQUIRE(!losses.take_pending_report().has_value());
    }
}

TEST(receive_loss_list_sorted_insert_accepts_covered_ranges_at_capacity)
{
    ReceiveLossList losses {1};
    REQUIRE(
        losses.insert_sorted({SequenceNumber {100}, SequenceNumber {110}}, 0));
    REQUIRE(
        losses.insert_sorted({SequenceNumber {100}, SequenceNumber {110}}, 5));
    REQUIRE(
        losses.insert_sorted({SequenceNumber {103}, SequenceNumber {107}}, 5));
    REQUIRE(
        losses.insert_sorted({SequenceNumber {100}, SequenceNumber {105}}, 5));
    REQUIRE_EQ(losses.size(), 1U);
    const auto report = losses.take_pending_report();
    REQUIRE(report.has_value());
    REQUIRE_EQ(report->first, SequenceNumber {100});
    REQUIRE_EQ(report->last, SequenceNumber {110});
    REQUIRE(
        !losses.insert_sorted({SequenceNumber {120}, SequenceNumber {120}}, 0));
}

TEST(receive_loss_list_sorted_batch_orders_ranges_across_rollover)
{
    ReceiveLossList losses {4};
    const auto mask = SequenceNumber::mask;
    REQUIRE(losses.insert_sorted(
        {SequenceNumber {mask - 3U}, SequenceNumber {mask - 2U}}, 0));
    const std::array batch {
        SequenceRange {SequenceNumber {3}, SequenceNumber {4}},
        SequenceRange {SequenceNumber {mask - 6U}, SequenceNumber {mask - 5U}},
        SequenceRange {SequenceNumber {mask}, SequenceNumber {1}},
    };
    REQUIRE(losses.can_insert_all_sorted(batch));
    REQUIRE_EQ(losses.size(), 1U);
    for (const auto& range : batch) {
        REQUIRE(losses.insert_sorted(range, 0));
    }
    REQUIRE_EQ(losses.size(), 4U);
    const std::array expected {
        batch[1],
        SequenceRange {SequenceNumber {mask - 3U}, SequenceNumber {mask - 2U}},
        batch[2],
        batch[0],
    };
    for (const auto& range : expected) {
        const auto report = losses.take_pending_report();
        REQUIRE(report.has_value());
        REQUIRE_EQ(report->first, range.first);
        REQUIRE_EQ(report->last, range.last);
    }
    REQUIRE(!losses.take_pending_report().has_value());
    REQUIRE(!losses.insert_sorted({SequenceNumber {0}, SequenceNumber {2}}, 0));
    const std::array overflow {
        SequenceRange {SequenceNumber {6}, SequenceNumber {6}},
    };
    REQUIRE(!losses.can_insert_all_sorted(overflow));
    REQUIRE_EQ(losses.size(), 4U);
}

TEST(receive_loss_list_sorted_batch_rejects_overlap_without_mutation)
{
    ReceiveLossList losses {4};
    REQUIRE(
        losses.insert_sorted({SequenceNumber {100}, SequenceNumber {110}}, 0));
    const std::array existing_overlap {
        SequenceRange {SequenceNumber {130}, SequenceNumber {140}},
        SequenceRange {SequenceNumber {105}, SequenceNumber {115}},
    };
    REQUIRE(!losses.can_insert_all_sorted(existing_overlap));
    const std::array batch_overlap {
        SequenceRange {SequenceNumber {130}, SequenceNumber {140}},
        SequenceRange {SequenceNumber {125}, SequenceNumber {135}},
    };
    REQUIRE(!losses.can_insert_all_sorted(batch_overlap));
    REQUIRE_EQ(losses.size(), 1U);
    const auto report = losses.take_pending_report();
    REQUIRE(report.has_value());
    REQUIRE_EQ(report->first, SequenceNumber {100});
    REQUIRE_EQ(report->last, SequenceNumber {110});
    REQUIRE(!losses.take_pending_report().has_value());
}

TEST(receive_loss_list_rejects_overlapping_long_ranges_transactionally)
{
    const SequenceRange first {
        SequenceNumber {0}, SequenceNumber {1'000'000'000U}};
    const SequenceRange second {
        SequenceNumber {900'000'000U}, SequenceNumber {1'900'000'000U}};
    ReceiveLossList losses {4};
    const std::array batch {first, second};
    REQUIRE(!losses.can_insert_all_sorted(batch));
    REQUIRE(!losses.insert_sorted_batch(batch, 0));
    REQUIRE(losses.empty());
    REQUIRE(!losses.has_pending_report());

    REQUIRE(losses.add(second, 0));
    const std::array incoming {SequenceRange {SequenceNumber {2'000'000'000U},
                                   SequenceNumber {2'000'000'000U}},
        first};
    REQUIRE(!losses.insert_sorted_batch(incoming, 0));
    REQUIRE_EQ(losses.size(), 1U);
    const auto retained = losses.take_pending_report();
    REQUIRE(retained.has_value());
    REQUIRE_EQ(retained->first, second.first);
    REQUIRE_EQ(retained->last, second.last);
}

TEST(receive_loss_list_removes_ranges_across_multiple_epochs)
{
    const auto point = [](std::uint32_t n) {
        return SequenceRange {SequenceNumber {n}, SequenceNumber {n}};
    };
    const std::array points {point(0), point(800'000'000U),
        point(1'600'000'000U), point(2'000'000'000U)};
    ReceiveLossList losses {4};
    REQUIRE(losses.add_all(points, 0));
    REQUIRE(losses.remove_range(points.front()));
    REQUIRE_EQ(losses.size(), 3U);
    for (std::size_t i = 1; i < points.size(); ++i) {
        const auto report = losses.take_pending_report();
        REQUIRE(report.has_value());
        REQUIRE_EQ(report->first, points[i].first);
        REQUIRE_EQ(report->last, points[i].last);
    }
    REQUIRE(!losses.has_pending_report());

    ReceiveLossList wrapped {4};
    REQUIRE(wrapped.add_all(points, 0));
    REQUIRE(wrapped.remove_range({points.back().first, points.front().last}));
    REQUIRE_EQ(wrapped.size(), 2U);
    for (std::size_t i = 1; i <= 2; ++i) {
        const auto report = wrapped.take_pending_report();
        REQUIRE(report.has_value());
        REQUIRE_EQ(report->first, points[i].first);
        REQUIRE_EQ(report->last, points[i].last);
    }
}

TEST(receive_loss_list_compacts_removal_and_split_in_different_cycles)
{
    ReceiveLossList losses {4};
    const auto range = [](std::uint32_t first, std::uint32_t last) {
        return SequenceRange {SequenceNumber {first}, SequenceNumber {last}};
    };
    REQUIRE(losses.add(range(4, 6), 0));
    REQUIRE(losses.add(range(800'000'000, 800'000'000), 2));
    REQUIRE(losses.add(range(1'600'000'000, 1'600'000'000), 0));
    REQUIRE(losses.add(range(0, 20), 0));
    losses.mark_periodic_reports();
    REQUIRE(losses.remove_range(range(2, 8)));
    REQUIRE_EQ(losses.size(), 4U);
    REQUIRE(losses.has_fresh());

    std::array<SequenceRange, 8> reports {};
    REQUIRE_EQ(losses.take_pending_reports(reports), 3U);
    REQUIRE_EQ(reports[0].first, SequenceNumber {1'600'000'000});
    REQUIRE_EQ(reports[1].first, SequenceNumber {0});
    REQUIRE_EQ(reports[1].last, SequenceNumber {1});
    REQUIRE_EQ(reports[2].first, SequenceNumber {9});
    REQUIRE_EQ(reports[2].last, SequenceNumber {20});
    REQUIRE(!losses.has_pending_report());

    losses.age_fresh();
    REQUIRE(losses.has_fresh());
    REQUIRE(!losses.has_pending_report());
    losses.mark_periodic_reports();
    REQUIRE(losses.remove_range(range(9, 20)));
    REQUIRE(losses.remove_range(range(1'600'000'000, 1'600'000'000)));
    REQUIRE(losses.remove_range(range(0, 1)));
    REQUIRE(!losses.has_pending_report());
    REQUIRE(losses.remove_range(range(800'000'000, 800'000'000)));
    REQUIRE(losses.empty());
    REQUIRE(!losses.has_fresh());

    REQUIRE(losses.add(range(30, 30), 1));
    losses.age_fresh();
    REQUIRE(!losses.has_pending_report());
    losses.age_fresh();
    REQUIRE_EQ(losses.take_pending_reports(reports), 1U);
    REQUIRE_EQ(reports[0].first, SequenceNumber {30});
    REQUIRE(!losses.has_pending_report());
    REQUIRE(!losses.has_fresh());
}

TEST(receive_loss_list_splits_each_cycle_and_checks_capacity_transactionally)
{
    ReceiveLossList losses {4};
    const auto range = [](std::uint32_t first, std::uint32_t last) {
        return SequenceRange {SequenceNumber {first}, SequenceNumber {last}};
    };
    REQUIRE(losses.add(range(0, 50), 0));
    REQUIRE(losses.add(range(800'000'000, 800'000'000), 0));
    REQUIRE(losses.add(range(1'600'000'000, 1'600'000'000), 0));
    REQUIRE(losses.add(range(0, 50), 1));
    REQUIRE(losses.remove_range(range(10, 10)));
    REQUIRE_EQ(losses.size(), 6U);
    REQUIRE(losses.remove_range(range(20, 20)));
    REQUIRE_EQ(losses.size(), 8U);
    REQUIRE(!losses.remove_range(range(30, 30)));
    REQUIRE_EQ(losses.size(), 8U);

    std::array<SequenceRange, 8> reports {};
    REQUIRE_EQ(losses.take_pending_reports(reports), 5U);
    REQUIRE(!losses.has_pending_report());
    losses.age_fresh();
    REQUIRE(losses.has_fresh());
    REQUIRE(!losses.has_pending_report());
    losses.age_fresh();
    REQUIRE(!losses.has_fresh());
    REQUIRE_EQ(losses.take_pending_reports(std::span {reports}.subspan(5)), 3U);
    const std::array expected {range(0, 9), range(11, 19), range(21, 50),
        range(800'000'000, 800'000'000), range(1'600'000'000, 1'600'000'000),
        range(0, 9), range(11, 19), range(21, 50)};
    for (std::size_t i = 0; i < expected.size(); ++i) {
        REQUIRE_EQ(reports[i].first, expected[i].first);
        REQUIRE_EQ(reports[i].last, expected[i].last);
    }
    REQUIRE(!losses.has_pending_report());
}

TEST(receive_loss_list_lookup_rearm_and_prefix_across_a_full_cycle)
{
    ReceiveLossList losses {4};
    const SequenceNumber first {4}, middle {800'000'000}, late {1'600'000'000},
        revisited {0}, tail {20};
    REQUIRE(losses.add({first, first}, 2));
    REQUIRE(losses.add({middle, middle}, 0));
    REQUIRE(losses.add({late, late}, 0));
    REQUIRE(losses.add({revisited, tail}, 0));
    REQUIRE(losses.contains(first));
    REQUIRE(losses.contains(revisited));
    REQUIRE(losses.contains(middle));
    REQUIRE(losses.contains(late));
    REQUIRE(!losses.contains(SequenceNumber {21}));

    const auto removed = losses.remove(first);
    REQUIRE(removed.removed);
    REQUIRE_EQ(removed.remaining_ttl, 2U);
    REQUIRE(!losses.has_fresh());
    REQUIRE(losses.contains(first)); // The second cycle still has this number.
    REQUIRE(losses.remove(late).removed);
    std::array<SequenceRange, 4> reports {};
    REQUIRE_EQ(losses.take_pending_reports(reports, 100), 2U);

    losses.rearm_report({revisited, first});
    REQUIRE_EQ(losses.take_pending_reports(reports, 101), 1U);
    REQUIRE_EQ(reports[0].first, revisited);
    REQUIRE_EQ(reports[0].last, tail);
    REQUIRE(!losses.has_pending_report());

    REQUIRE(losses.contains(middle));
    losses.remove_through(middle);
    REQUIRE_EQ(losses.size(), 1U);
    REQUIRE(losses.contains(revisited));
    losses.remove_through(first);
    REQUIRE(!losses.contains(first));
    REQUIRE(losses.contains(first.next()));
    losses.remove_through(tail);
    REQUIRE(losses.empty());
}

TEST(receive_loss_list_sorted_batch_rejects_full_space_wraparound_overlap)
{
    ReceiveLossList losses {8};
    const std::array wrapped_duplicate {
        SequenceRange {SequenceNumber {0}, SequenceNumber {0}},
        SequenceRange {
            SequenceNumber {900'000'000U}, SequenceNumber {900'000'000U}},
        SequenceRange {
            SequenceNumber {1'800'000'000U}, SequenceNumber {1'800'000'000U}},
        SequenceRange {SequenceNumber {0}, SequenceNumber {0}},
    };
    REQUIRE(!losses.can_insert_all_sorted(wrapped_duplicate));
    REQUIRE(!losses.insert_sorted_batch(wrapped_duplicate, 0));
    REQUIRE_EQ(losses.size(), 0U);

    // Invalid range after a cross-half-range step must also fail closed.
    const std::array wrapped_invalid {
        SequenceRange {SequenceNumber {0}, SequenceNumber {0}},
        SequenceRange {
            SequenceNumber {900'000'000U}, SequenceNumber {900'000'000U}},
        SequenceRange {
            SequenceNumber {1'800'000'000U}, SequenceNumber {1'800'000'000U}},
        SequenceRange {SequenceNumber {20}, SequenceNumber {10}},
    };
    REQUIRE(!losses.can_insert_all_sorted(wrapped_invalid));
    REQUIRE(!losses.insert_sorted_batch(wrapped_invalid, 0));
    REQUIRE_EQ(losses.size(), 0U);

    // A batch that fits inside one half-range on its own, combined with an
    // existing entry outside that shared half-range, must fall back instead of
    // wrapping max_last against min_first.
    REQUIRE(losses.insert_sorted({SequenceNumber {0}, SequenceNumber {0}}, 0));
    const std::array cross_epoch_batch {
        SequenceRange {
            SequenceNumber {900'000'000U}, SequenceNumber {900'000'000U}},
        SequenceRange {
            SequenceNumber {1'900'000'000U}, SequenceNumber {1'900'000'000U}},
    };
    REQUIRE(losses.can_insert_all_sorted(cross_epoch_batch));
    REQUIRE(losses.insert_sorted_batch(cross_epoch_batch, 0));
    REQUIRE_EQ(losses.size(), 3U);
    const std::array overlapping_after_cross_epoch {
        SequenceRange {
            SequenceNumber {1'950'000'000U}, SequenceNumber {1'950'000'000U}},
        SequenceRange {
            SequenceNumber {900'000'000U}, SequenceNumber {900'000'000U}},
    };
    REQUIRE(!losses.can_insert_all_sorted(overlapping_after_cross_epoch));
    REQUIRE(!losses.insert_sorted_batch(overlapping_after_cross_epoch, 0));
    REQUIRE_EQ(losses.size(), 3U);

    const auto first = losses.take_pending_report();
    const auto second = losses.take_pending_report();
    const auto third = losses.take_pending_report();
    REQUIRE(first.has_value() && second.has_value() && third.has_value());
    REQUIRE_EQ(first->first, SequenceNumber {1'900'000'000U});
    REQUIRE_EQ(second->first, SequenceNumber {0});
    REQUIRE_EQ(third->first, SequenceNumber {900'000'000U});
    REQUIRE(!losses.take_pending_report().has_value());
}

TEST(
    receive_loss_list_keeps_retry_times_when_ranges_split_and_reports_are_bounded)
{
    ReceiveLossList losses {8};
    REQUIRE(losses.add(
        {SequenceNumber {SequenceNumber::mask - 1U}, SequenceNumber {2}}, 0));
    std::array<SequenceRange, 1> report {};
    REQUIRE_EQ(losses.take_pending_reports(report, 0), 1U);
    REQUIRE(losses.remove(SequenceNumber {0}).removed);
    losses.mark_periodic_reports(49'999, 50'000);
    REQUIRE(!losses.has_pending_report());
    losses.mark_periodic_reports(50'000, 50'000);
    REQUIRE_EQ(losses.take_pending_reports(report, 50'000), 1U);
    REQUIRE_EQ(report[0].last, SequenceNumber {SequenceNumber::mask});
    // Marking again must neither inflate the pending count nor delay the
    // second range that did not fit in the previous report's output storage.
    losses.mark_periodic_reports(60'000, 50'000);
    REQUIRE_EQ(losses.take_pending_reports(report, 60'000), 1U);
    REQUIRE_EQ(report[0].first, SequenceNumber {1});
    REQUIRE(!losses.has_pending_report());
    losses.mark_periodic_reports(100'000, 50'000);
    REQUIRE_EQ(losses.take_pending_reports(report, 100'000), 1U);
    REQUIRE_EQ(report[0].last, SequenceNumber {SequenceNumber::mask});
    REQUIRE(!losses.has_pending_report());
    REQUIRE(losses.add({SequenceNumber {5}, SequenceNumber {5}}, 0));
    REQUIRE_EQ(losses.take_pending_reports(report, 100'001), 1U);
    REQUIRE_EQ(report[0].first, SequenceNumber {5});
}

TEST(receive_loss_list_periodic_report_respects_fresh_ttl_and_retry)
{
    ReceiveLossList losses {8};
    REQUIRE(losses.add({SequenceNumber {10}, SequenceNumber {10}}, 2));
    std::array<SequenceRange, 8> ranges {};
    for (unsigned index = 0; index < 3; ++index) {
        losses.mark_periodic_reports(1'000 + index, 100'000);
        REQUIRE_EQ(losses.take_pending_reports(ranges, 1'000 + index), 0U);
        losses.age_fresh();
    }
    REQUIRE_EQ(losses.take_pending_reports(ranges, 2'000), 1U);
    losses.mark_periodic_reports(2'001, 100'000);
    REQUIRE_EQ(losses.take_pending_reports(ranges, 2'001), 0U);
    losses.mark_periodic_reports(102'000, 100'000);
    REQUIRE_EQ(losses.take_pending_reports(ranges, 102'000), 1U);
}

TEST(
    receive_loss_list_rearms_unsent_ranges_without_reviving_recovered_or_fresh_losses)
{
    ReceiveLossList losses {8};
    REQUIRE(losses.add(
        {SequenceNumber {SequenceNumber::mask - 1U}, SequenceNumber {2}}, 0));
    REQUIRE(losses.add({SequenceNumber {5}, SequenceNumber {5}}, 2));
    std::array<SequenceRange, 8> ranges {};
    REQUIRE_EQ(losses.take_pending_reports(ranges, 100), 1U);
    REQUIRE(losses.remove(SequenceNumber {0}).removed);
    REQUIRE(losses.remove_range({SequenceNumber {1}, SequenceNumber {2}}));
    losses.rearm_report(
        {SequenceNumber {SequenceNumber::mask - 1U}, SequenceNumber {5}});
    REQUIRE_EQ(losses.take_pending_reports(ranges, 101), 1U);
    REQUIRE_EQ(ranges[0].first, SequenceNumber {SequenceNumber::mask - 1U});
    REQUIRE_EQ(ranges[0].last, SequenceNumber {SequenceNumber::mask});
}

TEST(receive_loss_list_single_report_uses_the_supplied_clock_for_retry)
{
    ReceiveLossList losses {4};
    REQUIRE(losses.add({SequenceNumber {10}, SequenceNumber {10}}, 0));
    REQUIRE(losses.take_pending_report(1'000'000).has_value());
    losses.mark_periodic_reports(1'000'001, 100'000);
    REQUIRE(!losses.take_pending_report(1'000'001).has_value());
    losses.mark_periodic_reports(1'100'000, 100'000);
    REQUIRE(losses.take_pending_report(1'100'000).has_value());
}

TEST(
    receive_loss_list_remove_through_preserves_later_cycle_after_point_removals)
{
    ReceiveLossList losses {8};
    const SequenceNumber origin {100};
    constexpr std::uint32_t quarter = SequenceNumber::half_range / 2U;
    const SequenceNumber step1 = origin.advanced(quarter);
    const SequenceNumber step2 = step1.advanced(quarter);
    const SequenceNumber step3 = step2.advanced(quarter);
    // One full 31-bit cycle + 5 past origin (wire value 105, cycle 1).
    const SequenceNumber cycle1 = step3.advanced(quarter + 5U);
    REQUIRE_EQ(cycle1, SequenceNumber {105});

    REQUIRE(losses.add({origin, origin}, 0));
    REQUIRE(losses.add({step1, step1}, 0));
    REQUIRE(losses.add({step2, step2}, 0));
    REQUIRE(losses.add({step3, step3}, 0));
    REQUIRE(losses.add({cycle1, cycle1}, 0));

    // Removing the intermediate half-cycle anchors must not collapse cycle1's
    // unwrapped position into cycle 0.
    REQUIRE(losses.remove(step1).removed);
    REQUIRE(losses.remove(step2).removed);
    REQUIRE(losses.remove(step3).removed);
    REQUIRE_EQ(losses.size(), 2U);

    losses.remove_through(SequenceNumber {110});
    REQUIRE_EQ(losses.size(), 1U);
    REQUIRE(losses.contains(cycle1));
}
