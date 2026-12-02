// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>

namespace robotweax::srt {
class SharedTransmitKeySchedule;
}

// Synthetic r6 fixtures for the two guards that keep a shared Group transmit
// schedule away from a peer-authenticated session. Never installed.
namespace robotweax::srt::ag1_r6 {

enum class ScheduleGuardMutant : int {
    none = 0,
    // MG-KM-1: peer authentication no longer checks for an attached schedule.
    start_ignores_schedule = 1,
    // MG-KM-2: a schedule may be attached to a peer-authenticated session.
    attach_ignores_peer_authentication = 2,
};
inline std::atomic<ScheduleGuardMutant> schedule_guard_mutant {
    ScheduleGuardMutant::none};
// Whether the schedule guard itself refused the most recent
// start_peer_authentication call. Other state checks can refuse the same
// call, so the return value alone does not show that this guard is kept.
inline std::atomic<bool> start_refused_by_schedule_guard {false};

// When a schedule is set here, every admission offers it to its session
// immediately after peer-authenticated keys start. That is the one moment a
// directional key is still unannounced, so the attach guard is then the only
// thing between a member and a shared Group key.
struct SetupScheduleProbe {
    std::mutex mutex;
    std::shared_ptr<SharedTransmitKeySchedule> schedule;
    std::atomic<std::uint64_t> offered {0};
    std::atomic<std::uint64_t> accepted {0};
};
inline SetupScheduleProbe setup_schedule_probe;

// Key lifetime of a live AG1 member (compat/ag1_key_lifetime.hpp). Zero keeps
// the profile constant. Tests lower E, W and M so the end is reached quickly.
inline std::atomic<std::uint64_t> key_lifetime_test_positions {0};
inline std::atomic<std::uint64_t> key_lifetime_test_window {0};
inline std::atomic<std::uint64_t> key_lifetime_test_drain_margin_us {0};
// Stimulus, not a mutant: lets a sender run past the limit so a test can
// show what an unchanged receiver does with a position beyond it.
inline std::atomic<bool> key_lifetime_test_sender_overrun {false};
// Stimulus, not a mutant: a receiving member's delivery clock is set this
// much later, so its buffer releases data later than arrival plus its delay.
inline std::atomic<std::uint64_t> key_lifetime_test_release_hold_us {0};

enum class KeyLifetimeMutant : int {
    none = 0,
    // MG-KL-1: the sender does not end at E.
    sender_ignores_limit = 1,
    // MG-KL-2: the receiver takes "key lifetime reached" from SHUTDOWN alone.
    receiver_reason_from_shutdown = 2,
    // MG-KL-3: the receiver ignores the window W.
    receiver_ignores_window = 3,
    // MG-KL-4: the sender drains without a deadline.
    drain_without_deadline = 4,
    // MG-KL-5: the "ended" event is queued without reading the commit state.
    event_ignores_commit = 5,
    // MG-KL-6: a refresh rate below E is accepted at setup.
    setup_accepts_low_refresh_rate = 6,
    // MG-KL-7: ending one member closes its group.
    end_closes_group = 7,
    // MG-KL-8: the "ended" event is queued on every terminal transition.
    event_on_every_transition = 8,
    // MG-KL-9: the reason may be overwritten after it was first set.
    reason_overwritten = 9,
    // MG-KL-10: the receiver delivers a position beyond E.
    receiver_accepts_beyond_limit = 10,
    // MG-KL-11: a watch holding only ended events reports itself empty.
    ended_take_reports_empty = 11,
    // MG-KL-12: the receiver ends a member that reached E by a timer on the
    // reverse direction's latency, not when its buffer has released the data.
    receiver_waits_peer_latency = 12,
    // MG-KL-13: the receiver ends it by a timer on its own latency plus M,
    // not when its buffer has released the data.
    receiver_timer_only = 13,
    // MG-KL-14: the receiver has no absolute cap on slow-reader bound restarts.
    receiver_no_cap = 14,
    // MG-KL-15: a two-member receiver does not end when its buffer releases
    // redundant copies, waiting instead until the upper-bound cap.
    receiver_two_member_ignores_release = 15,
    // MG-KL-16: group epoll readiness ORs a single ended member's SRT_EPOLL_ERR
    // onto the group handle while another member is still connected.
    group_err_on_single_member_end = 16,
    // MG-KL-17: peer-authenticated / AG1 sessions use the #458 default odd
    // initial transmit key selector instead of even.
    ag1_uses_default_458_selector = 17,
};
inline std::atomic<KeyLifetimeMutant> key_lifetime_mutant {
    KeyLifetimeMutant::none};

} // namespace robotweax::srt::ag1_r6
#endif
