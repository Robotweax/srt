// SPDX-License-Identifier: MIT
#pragma once

#include "srt/srt.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace robotweax::srt::compat {

// Source-private, read-only srt_getsockflag selector for the synthetic r6
// fixtures. The value is exactly one uint64_t: datagrams of application DATA
// that reached this listener child and were discarded because the member was
// not eligible. It never clears. No installed header declares it, and a build
// without ROBOTWEAX_SRT_AG1_R6_FIXTURES rejects it like any unknown selector.
inline constexpr auto private_ag1_pre_commit_dropped =
    static_cast<SRT_SOCKOPT>(0x01ff0003);

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
namespace ag1 {

// One per live AG1 listener child, created before its setup route exists and
// shared with the promoted runtime, so setup and runtime arrivals land in one
// sequence. Metadata only: no payload, key or peer address is stored.
//
// Writers are wait-free and take no lock, so recording adds no lock edge. A
// record is written after the eligibility decision has left the member leaf.
class ReceiveObservations {
public:
    using Clock = std::chrono::steady_clock;
    enum class Stage : std::uint8_t {
        setup_route = 0, // dropped by the channel before the setup inbox
        promotion_drain = 1, // found queued when the runtime took the route
        runtime = 2, // decided by the member eligibility check
        setup_actor = 3, // popped from the setup inbox during proof and KM
    };
    struct Record {
        std::uint32_t child = 0;
        std::uint32_t sequence = 0;
        std::uint32_t message = 0;
        // Zero when the envelope carried no native receive stamp.
        std::uint64_t ingress_ns = 0;
        Stage stage = Stage::setup_route;
        // MessageBoundary bits as decoded from the wire header.
        std::uint8_t boundary = 0;
        bool post_commit = false;
        // True only when the receive buffer stored this arrival.
        bool kept = false;
    };
    static constexpr std::size_t capacity = 1024;

    void count_pre_commit_drop() noexcept
    {
        pre_commit_dropped_.fetch_add(1U, std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t pre_commit_dropped() const noexcept
    {
        return pre_commit_dropped_.load(std::memory_order_relaxed);
    }

    void record(const Record& value) noexcept
    {
        const auto index = next_.fetch_add(1U, std::memory_order_relaxed);
        if (index >= capacity)
            return; // overflowed() reports it; the counter is unaffected.
        auto& slot = slots_[index];
        slot.packet.store(static_cast<std::uint64_t>(value.sequence)
                | (static_cast<std::uint64_t>(value.message) << 32U),
            std::memory_order_relaxed);
        slot.ingress.store(value.ingress_ns, std::memory_order_relaxed);
        slot.state.store(static_cast<std::uint64_t>(value.child)
                | (valid << 32U)
                | (static_cast<std::uint64_t>(value.post_commit) << 33U)
                | (static_cast<std::uint64_t>(value.kept) << 34U)
                | (static_cast<std::uint64_t>(value.stage) << 35U)
                | (static_cast<std::uint64_t>(value.boundary & 3U) << 37U),
            std::memory_order_release);
    }

    // Arrivals offered so far, including any beyond capacity.
    [[nodiscard]] std::uint64_t offered() const noexcept
    {
        return next_.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool overflowed() const noexcept
    {
        return offered() > capacity;
    }
    // False while a concurrent writer has claimed the slot but not finished.
    [[nodiscard]] bool read(std::size_t index, Record& out) const noexcept
    {
        if (index >= capacity)
            return false;
        const auto& slot = slots_[index];
        const auto state = slot.state.load(std::memory_order_acquire);
        if ((state >> 32U & valid) == 0U)
            return false;
        const auto packet = slot.packet.load(std::memory_order_relaxed);
        out.child = static_cast<std::uint32_t>(state);
        out.sequence = static_cast<std::uint32_t>(packet);
        out.message = static_cast<std::uint32_t>(packet >> 32U);
        out.ingress_ns = slot.ingress.load(std::memory_order_relaxed);
        out.post_commit = (state >> 33U & 1U) != 0U;
        out.kept = (state >> 34U & 1U) != 0U;
        out.stage = static_cast<Stage>(state >> 35U & 3U);
        out.boundary = static_cast<std::uint8_t>(state >> 37U & 3U);
        return true;
    }

    [[nodiscard]] static std::uint64_t stamp(Clock::time_point ingress) noexcept
    {
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            ingress.time_since_epoch())
                            .count();
        return ns > 0 ? static_cast<std::uint64_t>(ns) : 0U;
    }

private:
    static constexpr std::uint64_t valid = 1U;
    struct Slot {
        std::atomic<std::uint64_t> packet {0};
        std::atomic<std::uint64_t> ingress {0};
        std::atomic<std::uint64_t> state {0};
    };
    std::atomic<std::uint64_t> pre_commit_dropped_ {0};
    std::atomic<std::uint64_t> next_ {0};
    std::array<Slot, capacity> slots_ {};
};

// Synthetic pause points around the setup-to-runtime handoff. The function
// may block; it runs on the thread performing the promotion.
enum class PromotionPhase : std::uint8_t {
    actor_stopped, // setup actor stopped, setup route still registered, no lock held
    route_swapped, // runtime owns the route, routing lock held, queue not yet drained
};
struct PromotionHook {
    using Function = void (*)(
        void*, PromotionPhase, std::uint32_t child) noexcept;
    Function function = nullptr;
    void* context = nullptr;
};
inline std::atomic<const PromotionHook*> promotion_hook_for_testing {nullptr};
inline void run_promotion_hook(
    PromotionPhase phase, std::uint32_t child) noexcept
{
    if (const auto* hook =
            promotion_hook_for_testing.load(std::memory_order_acquire))
        hook->function(hook->context, phase, child);
}

// Private observation of Group receive alignment applied on behalf of a live
// AG1 listener child. A correct held member has none: its runtime keeps the
// caller's wire sequence and the Group cursor is selected by the reader.
// Process-wide, bounded and lock-free; written after the Group lock is left.
struct AlignmentEvent {
    std::uint32_t child = 0;
    std::int32_t group = 0;
    std::uint32_t wire_sequence = 0; // what the caller negotiated
    std::uint32_t applied_sequence = 0; // what the child runtime was given
    bool seeded_group_cursor = false;
    bool member_published = false; // sampled when the alignment was applied
};
class AlignmentEvents {
public:
    static constexpr std::size_t capacity = 64;
    void record(const AlignmentEvent& event) noexcept
    {
        const auto index = next_.fetch_add(1U, std::memory_order_relaxed);
        if (index >= capacity)
            return;
        auto& slot = slots_[index];
        slot.sequences.store(static_cast<std::uint64_t>(event.wire_sequence)
                | (static_cast<std::uint64_t>(event.applied_sequence) << 32U),
            std::memory_order_relaxed);
        slot.group.store(event.group, std::memory_order_relaxed);
        slot.state.store(static_cast<std::uint64_t>(event.child) | (1ULL << 32U)
                | (static_cast<std::uint64_t>(event.seeded_group_cursor) << 33U)
                | (static_cast<std::uint64_t>(event.member_published) << 34U),
            std::memory_order_release);
    }
    [[nodiscard]] std::uint64_t offered() const noexcept
    {
        return next_.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool read(
        std::size_t index, AlignmentEvent& out) const noexcept
    {
        if (index >= capacity)
            return false;
        const auto& slot = slots_[index];
        const auto state = slot.state.load(std::memory_order_acquire);
        if ((state >> 32U & 1U) == 0U)
            return false;
        const auto sequences = slot.sequences.load(std::memory_order_relaxed);
        out.child = static_cast<std::uint32_t>(state);
        out.group = slot.group.load(std::memory_order_relaxed);
        out.wire_sequence = static_cast<std::uint32_t>(sequences);
        out.applied_sequence = static_cast<std::uint32_t>(sequences >> 32U);
        out.seeded_group_cursor = (state >> 33U & 1U) != 0U;
        out.member_published = (state >> 34U & 1U) != 0U;
        return true;
    }

private:
    struct Slot {
        std::atomic<std::uint64_t> sequences {0};
        std::atomic<std::int32_t> group {0};
        std::atomic<std::uint64_t> state {0};
    };
    std::atomic<std::uint64_t> next_ {0};
    std::array<Slot, capacity> slots_ {};
};
inline AlignmentEvents alignment_events_for_testing;
// MG-E1A-2: apply the released mirror receive alignment to a pending member
// when its runtime is attached, instead of leaving the child unaligned.
inline std::atomic<bool> align_pending_member_for_testing {false};

} // namespace ag1
#endif
} // namespace robotweax::srt::compat
