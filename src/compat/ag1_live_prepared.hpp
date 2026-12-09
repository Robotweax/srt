// SPDX-License-Identifier: MIT
#pragma once

#include "compat/ag1_lock_diagnostics.hpp"
#include "robotweax/srt/private/ag1_live_member_v1.h"

#include <atomic>
#include <chrono>
#include <thread>
#include <optional>
#include <memory>
#include <vector>

namespace robotweax::srt::compat::ag1 {

class PreparedWatch;

// Owns only the provisional generation and its immutable snapshot. Socket
// cleanup and publication to Group readers belong to the live setup caller.
class PreparedMember {
public:
    using Clock = std::chrono::steady_clock;
    using Snapshot = robotweax_srt_private_ag1_snapshot_v1;
    using Ended = robotweax_srt_private_ag1_ended_v1;
    using RetireSocket = void (*)(SRTSOCKET) noexcept;

    [[nodiscard]] static std::shared_ptr<PreparedMember> prepare(
        const Snapshot& snapshot, Clock::time_point expiry,
        RetireSocket retire = nullptr, bool can_commit = true) noexcept;
    [[nodiscard]] const Snapshot& reservation() const noexcept
    {
        return snapshot_;
    }
    [[nodiscard]] int32_t commit() noexcept;
    [[nodiscard]] int32_t cancel() noexcept;
    void retire_socket() noexcept;
    // First terminal transition of the member's runtime. Sets the reason
    // once; a later call changes nothing and returns false. A pending member
    // is closed. A committed member queues its one "ended" event. Call with
    // the runtime lock released; takes only this member's leaf.
    bool end(int32_t reason, std::uint64_t positions) noexcept;
    [[nodiscard]] int32_t end_reason() const noexcept
    {
        return end_reason_.load(std::memory_order_acquire);
    }
    // Before the member is offered: where its "ended" event goes.
    void bind_watch(const std::shared_ptr<PreparedWatch>& watch) noexcept;
    [[nodiscard]] std::uint64_t published_generation() const noexcept;
    [[nodiscard]] std::optional<Clock::time_point>
    committed_at() const noexcept;
    [[nodiscard]] bool accepts_receipt(
        std::uint64_t generation, Clock::time_point ingress
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        ,
        Clock::time_point* checked = nullptr
#endif
    ) const noexcept;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    [[nodiscard]] Clock::time_point commit_time_for_testing() const noexcept;
    [[nodiscard]] auto lock_leaf_for_testing()
    {
        return std::unique_lock(leaf_);
    }
#endif

private:
    friend class PreparedWatch;
    enum class State { pending, committed, closed, expired };

    PreparedMember(const Snapshot& snapshot, Clock::time_point expiry,
        RetireSocket retire, bool can_commit) noexcept;
    void expire() noexcept;
    [[nodiscard]] int32_t take_snapshot(Snapshot& result) noexcept;
    [[nodiscard]] bool pending_at(Clock::time_point now) const noexcept;

    const Snapshot snapshot_;
    const Clock::time_point expiry_;
    const RetireSocket retire_;
    const bool can_commit_;
    std::atomic<bool> retired_ = false;
    mutable lks::TimedMutex<lks::Kind::eligibility> leaf_;
    std::atomic<State> state_ = State::pending;
    std::atomic<bool> offered_ = false;
    std::atomic<int32_t> end_reason_ = ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
    std::weak_ptr<PreparedWatch> watch_;
    Clock::time_point commit_time_ {};
    bool taken_ = false;
};

// The owner detaches the borrowed fd from polling before closing the watch,
// and keeps the watch object alive until concurrent take calls have returned.
class PreparedWatch {
public:
    static constexpr std::size_t capacity = 64;
    using Snapshot = PreparedMember::Snapshot;
    using Ended = PreparedMember::Ended;
    using Clock = PreparedMember::Clock;

    [[nodiscard]] static std::unique_ptr<PreparedWatch> open(
        bool monitor_expiry = false) noexcept;
    ~PreparedWatch();
    PreparedWatch(const PreparedWatch&) = delete;
    PreparedWatch& operator=(const PreparedWatch&) = delete;

    [[nodiscard]] int poll_fd() const noexcept;
    [[nodiscard]] int32_t enqueue(
        const std::shared_ptr<PreparedMember>& member) noexcept;
    [[nodiscard]] int32_t take(
        std::shared_ptr<PreparedMember>& member, Snapshot& snapshot) noexcept;
    // Producer side of the "ended" queue. Takes no lock: it links one node
    // and writes one byte to the pipe, so it may run under any caller lock.
    void enqueue_ended(const Ended& event) noexcept;
    [[nodiscard]] int32_t take_ended(Ended& event) noexcept;
    [[nodiscard]] std::uint64_t queue_full_count() const noexcept;
    // Logical listener stop wakes the consumer without retiring the fd.
    void stop() noexcept;
    void close() noexcept;

private:
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    friend struct PreparedWatchTestAccess;
    enum class ClosePhase { before_lock, before_join };
    void (*close_hook_for_testing_)(void*, ClosePhase) noexcept = nullptr;
    void* close_hook_context_ = nullptr;
#endif
    PreparedWatch() = default;
    void signal_locked() noexcept;
    struct EndedNode {
        Ended event {};
        EndedNode* next = nullptr;
    };
    // Moves newly linked events, oldest first, into the consumer's list.
    void collect_ended_locked() noexcept;
    // Keeps the pipe readable exactly while a prepared member or an "ended"
    // event is waiting.
    void rearm_signal_locked() noexcept;
    void monitor_expiry() noexcept;

    mutable lks::Mutex<> mutex_;
    lks::Mutex<> stop_mutex_;
    lks::Mutex<> close_mutex_;
    lks::ConditionVariable changed_;
    std::thread expiry_worker_;
    std::vector<std::shared_ptr<PreparedMember>> queued_;
    std::vector<std::weak_ptr<PreparedMember>> attempts_;
    std::atomic<EndedNode*> ended_incoming_ = nullptr;
    // Written once at open and read without a lock by enqueue_ended.
    std::atomic<int> ended_write_fd_ = -1;
    // Producers inside enqueue_ended. close() waits for zero before it
    // closes the pipe, so a late wake byte cannot reach a closed or reused fd.
    std::atomic<unsigned> ended_writers_ = 0;
    EndedNode* ended_head_ = nullptr;
    EndedNode* ended_tail_ = nullptr;
    std::uint64_t queue_full_ = 0;
    int read_fd_ = -1;
    int write_fd_ = -1;
    bool stopped_ = false;
    bool signaled_ = false;
};

} // namespace robotweax::srt::compat::ag1
