// SPDX-License-Identifier: MIT
#pragma once

#include "compat/ag1_lock_diagnostics.hpp"
#include "srt/srt.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

namespace robotweax::srt::compat {

struct SocketRecord;
class GroupAdmissionWatch;

// Public deferred listener admission handle for authenticated GROUP_BOUND
// (0x05/0x07) Broadcast/Backup members. Owns the pending -> committed/closed/
// expired leaf transition and queues exactly one ended event upon terminal
// teardown of a committed member.
class PreparedGroupMember {
public:
    using Clock = std::chrono::steady_clock;
    using Snapshot = ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1;
    using Ended = ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1;
    using RetireCallback = void (*)(SRTSOCKET member, SRTSOCKET group,
        std::uint64_t group_generation, bool first_member) noexcept;
    using CommitFloorCallback = bool (*)(const Snapshot& snapshot,
        std::uint32_t member_isn, std::uint32_t& committed_floor) noexcept;
    using PublishCallback = void (*)(
        const Snapshot& snapshot, std::uint32_t committed_floor) noexcept;

    [[nodiscard]] static std::shared_ptr<PreparedGroupMember> prepare(
        const Snapshot& snapshot, std::uint32_t member_isn,
        Clock::time_point expiry, RetireCallback retire,
        CommitFloorCallback on_commit, PublishCallback on_publish) noexcept;

    [[nodiscard]] const Snapshot& snapshot() const noexcept
    {
        return snapshot_;
    }
    [[nodiscard]] std::uint32_t member_isn() const noexcept
    {
        return member_isn_;
    }
    [[nodiscard]] Clock::time_point expiry() const noexcept
    {
        return expiry_;
    }

    [[nodiscard]] int32_t commit() noexcept;
    [[nodiscard]] int32_t cancel() noexcept;
    void cancel_and_notify_watch() noexcept;
    void retire_socket() noexcept;

    // First terminal transition of the member's runtime. A pending member is
    // closed without emitting an ended event. A committed member queues
    // exactly one ended event onto its watch. Call outside runtime/group locks.
    bool end(int32_t reason) noexcept;

    [[nodiscard]] int32_t end_reason() const noexcept
    {
        return end_reason_.load(std::memory_order_acquire);
    }
    void bind_watch(const std::shared_ptr<GroupAdmissionWatch>& watch) noexcept;

    [[nodiscard]] bool is_committed() const noexcept
    {
        return state_.load(std::memory_order_acquire) == State::committed;
    }
    [[nodiscard]] std::uint64_t published_generation() const noexcept
    {
        return is_committed() ? snapshot_.member_generation : 0U;
    }
    [[nodiscard]] std::uint32_t committed_floor() const noexcept
    {
        return committed_floor_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::optional<Clock::time_point>
    committed_at() const noexcept;
    [[nodiscard]] bool accepts_receipt(
        std::uint64_t generation, Clock::time_point ingress) const noexcept;

private:
    friend class GroupAdmissionWatch;
    enum class State : std::uint8_t {
        pending,
        committing,
        committed,
        closed,
        expired
    };

    PreparedGroupMember(const Snapshot& snapshot, std::uint32_t member_isn,
        Clock::time_point expiry, RetireCallback retire,
        CommitFloorCallback on_commit, PublishCallback on_publish) noexcept;
    void expire() noexcept;
    [[nodiscard]] int32_t take_snapshot(Snapshot& result) noexcept;
    [[nodiscard]] bool pending_at(Clock::time_point now) const noexcept;

    const Snapshot snapshot_;
    const std::uint32_t member_isn_;
    const Clock::time_point expiry_;
    const RetireCallback retire_;
    const CommitFloorCallback on_commit_;
    const PublishCallback on_publish_;
    std::atomic<bool> retired_ {false};
    mutable lks::TimedMutex<lks::Kind::eligibility> leaf_;
    std::atomic<State> state_ {State::pending};
    std::atomic<bool> offered_ {false};
    std::atomic<int32_t> end_reason_ {ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE};
    std::atomic<std::uint32_t> committed_floor_ {0U};
    std::weak_ptr<GroupAdmissionWatch> watch_;
    Clock::time_point commit_time_ {};
    bool taken_ = false;
};

class GroupAdmissionWatch {
public:
    static constexpr std::size_t capacity = 64;
    using Snapshot = PreparedGroupMember::Snapshot;
    using Ended = PreparedGroupMember::Ended;
    using Clock = PreparedGroupMember::Clock;

    [[nodiscard]] static std::unique_ptr<GroupAdmissionWatch> open(
        bool monitor_expiry = true) noexcept;
    ~GroupAdmissionWatch();
    GroupAdmissionWatch(const GroupAdmissionWatch&) = delete;
    GroupAdmissionWatch& operator=(const GroupAdmissionWatch&) = delete;

    [[nodiscard]] int32_t poll_fd() const noexcept;
    [[nodiscard]] int32_t enqueue(
        const std::shared_ptr<PreparedGroupMember>& member) noexcept;
    [[nodiscard]] int32_t take(std::shared_ptr<PreparedGroupMember>& member,
        Snapshot& snapshot) noexcept;
    void enqueue_ended(const Ended& event) noexcept;
    [[nodiscard]] int32_t take_ended(Ended& event) noexcept;
    [[nodiscard]] int32_t wait_for(std::int32_t timeout_ms) noexcept;
    void notify_state_changed() noexcept;
    void stop() noexcept;
    void close() noexcept;

private:
    GroupAdmissionWatch() = default;
    void signal_locked() noexcept;
    struct EndedNode {
        Ended event {};
        EndedNode* next = nullptr;
    };
    void collect_ended_locked() noexcept;
    void rearm_signal_locked() noexcept;
    void monitor_expiry() noexcept;

    mutable lks::Mutex<> mutex_;
    lks::Mutex<> stop_mutex_;
    lks::Mutex<> close_mutex_;
    lks::ConditionVariable changed_;
    lks::ConditionVariable event_ready_;
    std::thread expiry_worker_;
    std::vector<std::shared_ptr<PreparedGroupMember>> queued_;
    std::vector<std::weak_ptr<PreparedGroupMember>> attempts_;
    std::atomic<EndedNode*> ended_incoming_ {nullptr};
    std::atomic<int> ended_write_fd_ {-1};
    std::atomic<unsigned> ended_writers_ {0U};
    EndedNode* ended_head_ = nullptr;
    EndedNode* ended_tail_ = nullptr;
    int read_fd_ = -1;
    int write_fd_ = -1;
    bool stopped_ = false;
    bool signaled_ = false;
};

// Restricts robotweax_srt_group_admission_select_v1() to the active
// srt_listen_callback() invocation for `child`.
class GroupAdmissionSelectionScope {
public:
    explicit GroupAdmissionSelectionScope(SRTSOCKET child) noexcept;
    ~GroupAdmissionSelectionScope();
    GroupAdmissionSelectionScope(const GroupAdmissionSelectionScope&) = delete;
    GroupAdmissionSelectionScope& operator=(
        const GroupAdmissionSelectionScope&) = delete;

private:
    SRTSOCKET previous_;
};

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
[[nodiscard]] std::shared_ptr<PreparedGroupMember> create_prepared_group_member(
    const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1& snapshot,
    std::uint32_t member_isn, PreparedGroupMember::Clock::time_point expiry,
    const std::shared_ptr<GroupAdmissionWatch>& watch) noexcept;
#endif

} // namespace robotweax::srt::compat
