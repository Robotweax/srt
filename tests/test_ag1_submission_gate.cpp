// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_submission_gate.hpp"
#include <future>
#include <thread>

using namespace robotweax::srt::compat;
using Gate = Ag1SubmissionGate;
// A non-diagnostic gate must not retain the fixed event buffer in its instance.
static_assert(Gate::recording_enabled || sizeof(Gate) < sizeof(Gate::Evidence));
namespace robotweax::srt::compat {
struct Ag1SubmissionGateTestAccess {
    static void exhaust_attempts(Gate& gate)
    {
        std::lock_guard lock(gate.submission_);
        gate.attempt_ = UINT64_MAX;
    }
    static auto eligibility(Gate& gate)
    {
        return std::unique_lock(gate.eligibility_);
    }
};
}
namespace {
auto deadline()
{
    return Gate::Clock::now() + std::chrono::seconds(5);
}
}
TEST(ag1_seam_commit_is_idempotent_and_stale_members_never_gain_authority)
{
    Gate gate;
    REQUIRE_EQ(gate.acquire({1, 0}, deadline()).result, Gate::Result::stale);
    REQUIRE_EQ(gate.commit({1, 0}, deadline()), Gate::Result::committed);
    REQUIRE_EQ(
        gate.commit({1, 0}, deadline()), Gate::Result::already_committed);
    REQUIRE_EQ(gate.commit({2, 0}, deadline()), Gate::Result::stale);
    REQUIRE_EQ(gate.commit({0, 1}, deadline()), Gate::Result::stale);
    REQUIRE_EQ(gate.commit({2, 2}, deadline()), Gate::Result::stale);
    REQUIRE_EQ(gate.commit({2, 1}, deadline()), Gate::Result::committed);
    REQUIRE_EQ(gate.acquire({2, 0}, deadline()).result, Gate::Result::stale);
    REQUIRE_EQ(gate.commit({3, 1}, Gate::Clock::now()), Gate::Result::expired);
}
TEST(
    ag1_seam_fence_cannot_pass_an_owned_submission_and_denies_every_later_submit)
{
    Gate gate;
    REQUIRE_EQ(gate.commit({1, 0}, deadline()), Gate::Result::committed);
    {
        auto acquired = gate.acquire({1, 0}, deadline());
        REQUIRE(acquired.submission.has_value());
        // Different thread: do not try-lock a nonrecursive mutex already owned
        // by this thread. No sleeps or timing assumptions are used.
        auto fence = std::async(std::launch::async, [&] {
            return gate.withdraw();
        });
        REQUIRE_EQ(fence.get(), Gate::Result::retry_later);
        REQUIRE_EQ(*acquired.submission->begin_attempt(), 1U);
        REQUIRE(!acquired.submission->begin_attempt().has_value());
    }
    REQUIRE_EQ(gate.withdraw(), Gate::Result::withdrawn);
    REQUIRE_EQ(gate.withdraw(), Gate::Result::already_withdrawn);
    REQUIRE_EQ(gate.acquire({1, 0}, deadline()).result, Gate::Result::fenced);
    REQUIRE_EQ(gate.commit({2, 1}, deadline()), Gate::Result::fenced);
    const auto evidence = gate.evidence();
    REQUIRE_EQ(evidence.available, Gate::recording_enabled);
    if constexpr (Gate::recording_enabled) {
        REQUIRE_EQ(evidence.size, 3U);
        REQUIRE_EQ(evidence.events[1].kind, Gate::EventKind::submit);
        REQUIRE_EQ(evidence.events[2].kind, Gate::EventKind::fence);
    }
}
TEST(ag1_seam_busy_G_cannot_partially_commit_or_fence_and_releases_S)
{
    Gate gate;
    std::promise<void> locked, release;
    auto released = release.get_future();
    std::thread holder([&] {
        auto g = Ag1SubmissionGateTestAccess::eligibility(gate);
        locked.set_value();
        released.wait();
    });
    locked.get_future().wait();
    const auto commit = gate.commit({1, 0}, deadline());
    const auto fence = gate.withdraw();
    const auto acquire = gate.acquire({1, 0}, deadline()).result;
    release.set_value();
    holder.join();
    REQUIRE_EQ(commit, Gate::Result::retry_later);
    REQUIRE_EQ(fence, Gate::Result::retry_later);
    REQUIRE_EQ(acquire, Gate::Result::stale);
    REQUIRE_EQ(gate.evidence().size, 0U);
    REQUIRE_EQ(gate.commit({1, 0}, deadline()), Gate::Result::committed);
}
TEST(ag1_seam_recorder_overflow_is_sticky_and_never_defeats_withdrawal)
{
    Gate gate;
    REQUIRE_EQ(gate.commit({1, 0}, deadline()), Gate::Result::committed);
    for (unsigned i = 0; i < 20; ++i) {
        auto acquired = gate.acquire({1, 0}, deadline());
        REQUIRE_EQ(*acquired.submission->begin_attempt(), i + 1U);
    }
    REQUIRE_EQ(gate.evidence().available, Gate::recording_enabled);
    REQUIRE_EQ(gate.evidence().overflow, Gate::recording_enabled);
    REQUIRE_EQ(gate.evidence().size, Gate::recording_enabled ? 16U : 0U);
    REQUIRE_EQ(gate.withdraw(), Gate::Result::withdrawn);
    REQUIRE_EQ(gate.acquire({1, 0}, deadline()).result, Gate::Result::fenced);
}
TEST(ag1_seam_expired_attempts_never_record_submission)
{
    Gate gate;
    REQUIRE_EQ(gate.commit({1, 0}, Gate::Clock::now()), Gate::Result::expired);
    REQUIRE_EQ(gate.evidence().size, 0U);
    REQUIRE_EQ(gate.commit({1, 0}, deadline()), Gate::Result::committed);
    REQUIRE_EQ(
        gate.acquire({1, 0}, Gate::Clock::now()).result, Gate::Result::expired);
    REQUIRE_EQ(gate.evidence().size, Gate::recording_enabled ? 1U : 0U);
}
TEST(ag1_seam_moved_guard_cannot_duplicate_submission_authority)
{
    Gate gate;
    REQUIRE_EQ(gate.commit({1, 0}, deadline()), Gate::Result::committed);
    {
        auto acquired = gate.acquire({1, 0}, deadline());
        auto moved = std::move(*acquired.submission);
        REQUIRE(!acquired.submission->begin_attempt().has_value());
        REQUIRE_EQ(*moved.begin_attempt(), 1U);
        REQUIRE(!moved.begin_attempt().has_value());
    }
    REQUIRE_EQ(gate.withdraw(), Gate::Result::withdrawn);
}

TEST(ag1_seam_attempt_exhaustion_never_wraps_or_prevents_withdrawal)
{
    Gate gate;
    REQUIRE_EQ(gate.commit({1, 0}, deadline()), Gate::Result::committed);
    Ag1SubmissionGateTestAccess::exhaust_attempts(gate);
    {
        auto acquired = gate.acquire({1, 0}, deadline());
        REQUIRE(acquired.submission);
        REQUIRE(!acquired.submission->begin_attempt());
        REQUIRE(!acquired.submission->begin_attempt());
    }
    REQUIRE_EQ(gate.withdraw(), Gate::Result::withdrawn);
    REQUIRE_EQ(gate.acquire({1, 0}, deadline()).result, Gate::Result::fenced);
    const auto evidence = gate.evidence();
    if constexpr (Gate::recording_enabled) {
        REQUIRE_EQ(evidence.size, 2U);
        REQUIRE_EQ(evidence.events[1].kind, Gate::EventKind::fence);
        REQUIRE_EQ(evidence.events[1].submit_attempt, UINT64_MAX);
    }
}

TEST(ag1_seam_idempotent_commit_and_retry_cannot_extend_stored_deadline)
{
    Gate gate;
    const auto expires = Gate::Clock::now() + std::chrono::milliseconds(20);
    REQUIRE_EQ(gate.commit({1, 0}, expires), Gate::Result::committed);
    REQUIRE_EQ(
        gate.commit({1, 0}, deadline()), Gate::Result::already_committed);
    std::this_thread::sleep_until(expires);
    REQUIRE_EQ(gate.acquire({1, 0}, deadline()).result, Gate::Result::expired);
    REQUIRE_EQ(gate.withdraw(), Gate::Result::withdrawn);
}
