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

} // namespace robotweax::srt::ag1_r6
#endif
