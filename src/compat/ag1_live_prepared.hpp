// SPDX-License-Identifier: MIT
#pragma once

#include "compat/ag1_lock_diagnostics.hpp"
#include "robotweax/srt/private/ag1_live_member_v1.h"

#include <atomic>
#include <chrono>
#include <thread>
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
    [[nodiscard]] std::uint64_t published_generation() const noexcept;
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
    Clock::time_point commit_time_ {};
    bool taken_ = false;
};

// The owner detaches the borrowed fd from polling before closing the watch,
// and keeps the watch object alive until concurrent take calls have returned.
class PreparedWatch {
public:
    static constexpr std::size_t capacity = 64;
    using Snapshot = PreparedMember::Snapshot;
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
    [[nodiscard]] std::uint64_t queue_full_count() const noexcept;
    // Logical listener stop wakes the consumer without retiring the fd.
    void stop() noexcept;
    void close() noexcept;

private:
    PreparedWatch() = default;
    void signal_locked() noexcept;
    void clear_signal_locked() noexcept;
    void monitor_expiry() noexcept;

    mutable lks::Mutex<> mutex_;
    lks::Mutex<> stop_mutex_;
    lks::ConditionVariable changed_;
    std::thread expiry_worker_;
    std::vector<std::shared_ptr<PreparedMember>> queued_;
    std::vector<std::weak_ptr<PreparedMember>> attempts_;
    std::uint64_t queue_full_ = 0;
    int read_fd_ = -1;
    int write_fd_ = -1;
    bool stopped_ = false;
    bool signaled_ = false;
};

} // namespace robotweax::srt::compat::ag1
