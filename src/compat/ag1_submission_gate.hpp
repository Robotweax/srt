// SPDX-License-Identifier: MIT
#pragma once
#include "compat/ag1_lock_diagnostics.hpp"

// Private L2 seam foundation. This does not enable AG1 admission or change the wire.
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <utility>
#include "robotweax/srt/udp.hpp"

namespace robotweax::srt::compat {
class Ag1SubmissionGate {
public:
    using Clock = std::chrono::steady_clock;
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
    static constexpr bool recording_enabled = true;
#else
    static constexpr bool recording_enabled = false;
#endif
    struct Member {
        std::uint64_t generation = 0;
        std::uint8_t slot = 0;
        friend bool operator==(Member, Member) = default;
    };
    enum class Result {
        committed,
        already_committed,
        retry_later,
        stale,
        expired,
        fenced,
        withdrawn,
        already_withdrawn
    };
    enum class EventKind { commit, fence, submit };
    struct Event {
        EventKind kind {};
        Member member {};
        std::uint64_t order = 0;
        std::uint64_t submit_attempt = 0;
        bool outcome_available = false;
        UdpIoResult outcome {};
    };
    struct Evidence {
        bool available = recording_enabled;
        std::array<Event, 16> events {};
        std::size_t size = 0;
        bool overflow = false;
    };

    // One owner per incarnation; never reset/reuse a gate for another incarnation.
    Ag1SubmissionGate() = default;
    ~Ag1SubmissionGate()
    {
        lks::no_locks();
    }
    Ag1SubmissionGate(const Ag1SubmissionGate&) = delete;
    Ag1SubmissionGate& operator=(const Ag1SubmissionGate&) = delete;

    // Caller performs current-policy authorization outside the library. This
    // primitive only serializes authority already supplied by that owner.
    [[nodiscard]] Result commit(Member member, Clock::time_point deadline)
    {
        std::unique_lock s(submission_, std::try_to_lock);
        if (!s.owns_lock())
            return Result::retry_later;
        std::unique_lock g(eligibility_, std::try_to_lock);
        if (!g.owns_lock())
            return Result::retry_later;
        if (withdrawn_)
            return Result::fenced;
        if (!valid(member))
            return Result::stale;
        if (Clock::now() >= deadline)
            return Result::expired;
        auto& slot = members_[member.slot];
        if (slot.generation == member.generation)
            return Result::already_committed;
        // Slot replacement belongs to the later owned member-removal contract.
        // Never silently overwrite a live member here.
        if (slot.generation != 0)
            return Result::stale;
        slot = member;
        deadlines_[member.slot] = deadline;
        record(EventKind::commit, member);
        return Result::committed;
    }
    [[nodiscard]] Result withdraw()
    {
        std::unique_lock s(submission_, std::try_to_lock);
        if (!s.owns_lock())
            return Result::retry_later;
        std::unique_lock g(eligibility_, std::try_to_lock);
        if (!g.owns_lock())
            return Result::retry_later;
        if (withdrawn_)
            return Result::already_withdrawn;
        withdrawn_ = true;
        members_ = {};
        record(EventKind::fence, {});
        return Result::withdrawn;
    }

    // Own S through final transport submission. No G is held during I/O.
    // Owner must outlive this guard and destroy it before dropping channel leases.
    class Submission {
    public:
        Submission(Submission&&) = default;
        Submission& operator=(Submission&&) = delete;
        Submission(const Submission&) = delete;
        // Reserved immediately before the actual UDP call, not at queue/dequeue.
        // Exactly one submission per guard, even when UDP returns would-block.
        [[nodiscard]] std::optional<std::uint64_t> begin_attempt()
        {
            if (!lock_.owns_lock() || attempted_)
                return std::nullopt;
            if (Clock::now() >= deadline_)
                return std::nullopt;
            if (owner_->attempt_ == UINT64_MAX)
                return std::nullopt;
            attempted_ = true;
            ++owner_->attempt_;
            owner_->record(EventKind::submit, member_);
            return owner_->attempt_;
        }
        // Called immediately after the native send, while S still serializes
        // this attempt against fence. Never reports a packet as received.
        void complete_attempt(UdpIoResult outcome)
        {
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
            if (!lock_.owns_lock() || !attempted_)
                return;
            for (std::size_t i = 0; i < owner_->evidence_.size; ++i) {
                auto& event = owner_->evidence_.events[i];
                if (event.kind == EventKind::submit
                    && event.submit_attempt == owner_->attempt_
                    && !event.outcome_available) {
                    event.outcome = outcome;
                    event.outcome_available = true;
                    return;
                }
            }
#else
            (void)outcome;
#endif
        }

    private:
        friend class Ag1SubmissionGate;
        Submission(Ag1SubmissionGate& owner, Member member,
            Clock::time_point deadline,
            std::unique_lock<::robotweax::srt::compat::lks::Mutex<
                ::robotweax::srt::compat::lks::Kind::submission>>
                lock)
            : owner_(&owner)
            , member_(member)
            , deadline_(deadline)
            , lock_(std::move(lock))
        {
        }
        Ag1SubmissionGate* owner_;
        Member member_;
        Clock::time_point deadline_;
        std::unique_lock<::robotweax::srt::compat::lks::Mutex<
            ::robotweax::srt::compat::lks::Kind::submission>>
            lock_;
        bool attempted_ = false;
    };
    struct Acquisition {
        Result result;
        std::optional<Submission> submission;
    };
    // Call only after acquiring D outside relay locks; no callback is accepted.
    [[nodiscard]] Acquisition acquire(Member member, Clock::time_point deadline)
    {
        std::unique_lock s(submission_, std::try_to_lock);
        if (!s.owns_lock())
            return {Result::retry_later, std::nullopt};
        if (withdrawn_)
            return {Result::fenced, std::nullopt};
        if (!valid(member) || members_[member.slot] != member)
            return {Result::stale, std::nullopt};
        deadline = std::min(deadline, deadlines_[member.slot]);
        if (Clock::now() >= deadline)
            return {Result::expired, std::nullopt};
        return {Result::committed,
            Submission(*this, member, deadline, std::move(s))};
    }
    // Read outside relay/library gates; snapshots never call application code.
    [[nodiscard]] Evidence evidence()
    {
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
        std::lock_guard s(submission_);
        return evidence_;
#else
        return {}; // unavailable, never a successful zero-event observation
#endif
    }

private:
    friend struct Ag1SubmissionGateTestAccess;
    static bool valid(Member m)
    {
        return m.generation != 0 && m.slot < 2;
    }
    void record(EventKind kind, Member member)
    {
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
        // Fixed, bounded recorder. Sticky overflow invalidates ordering evidence;
        // exhausting evidence capacity never reopens authority or wraps counters.
        if (evidence_.size == evidence_.events.size() || order_ == UINT64_MAX) {
            evidence_.overflow = true;
            return;
        }
        evidence_.events[evidence_.size++] = {kind, member, ++order_, attempt_};
#else
        (void)kind;
        (void)member;
#endif
    }
    ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::submission>
        submission_; // S
    ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::eligibility>
        eligibility_; // G; only acquired after S, never held over send
    std::array<Member, 2> members_ {};
    std::array<Clock::time_point, 2> deadlines_ {};
    bool withdrawn_ = false;
    std::uint64_t attempt_ = 0;
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
    std::uint64_t order_ = 0;
    Evidence evidence_;
#endif
};
} // namespace robotweax::srt::compat
#endif
