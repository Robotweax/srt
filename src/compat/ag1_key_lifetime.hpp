// SPDX-License-Identifier: MIT
#pragma once
#include "ag1_r6_crypto_fixtures.hpp"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>

// Key lifetime of a live AG1 member. A member keeps the one traffic key per
// direction that its initial exchange installed, so its use of that key ends
// at a fixed position. These are constants of the profile, not options.
namespace robotweax::srt::compat::ag1 {

// E: the last DATA position a member may use on its key.
inline constexpr std::uint64_t key_lifetime_positions = 1ULL << 24U;
// W: a receiver reports "key lifetime reached" only from position E - W on.
inline constexpr std::uint64_t key_lifetime_window = 1ULL << 16U;
// M: the sender's drain lasts at most the peer latency plus this margin.
inline constexpr std::chrono::milliseconds key_lifetime_drain_margin {1'000};

struct KeyLifetimeLimits {
    std::uint64_t positions = key_lifetime_positions;
    std::uint64_t window = key_lifetime_window;
    std::chrono::microseconds drain_margin = key_lifetime_drain_margin;
};

// The limits in force. Only a build with the r6 test fixtures can lower them.
[[nodiscard]] inline KeyLifetimeLimits key_lifetime_limits() noexcept
{
    KeyLifetimeLimits limits;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (const auto e =
            ag1_r6::key_lifetime_test_positions.load(std::memory_order_acquire))
        limits.positions = e;
    if (const auto w =
            ag1_r6::key_lifetime_test_window.load(std::memory_order_acquire))
        limits.window = w;
    if (const auto m = ag1_r6::key_lifetime_test_drain_margin_us.load(
            std::memory_order_acquire))
        limits.drain_margin = std::chrono::microseconds {m};
#endif
    if (limits.window > limits.positions)
        limits.window = limits.positions;
    return limits;
}

// End state of one live AG1 member socket, shared by its runtime and its
// socket record so the private calls can read it without a lock.
struct LiveEndState {
    // ROBOTWEAX_SRT_PRIVATE_AG1_END_*; set once, at the first terminal
    // transition, and never changed afterwards.
    std::atomic<std::int32_t> reason {0};
    // Sender: positions consumed. Receiver: highest authenticated position.
    std::atomic<std::uint64_t> position {0};
    std::atomic<std::uint64_t> limit {key_lifetime_positions};
};

[[nodiscard]] inline std::shared_ptr<LiveEndState>
make_live_end_state() noexcept
{
    try {
        return std::make_shared<LiveEndState>();
    } catch (...) {
        return {};
    }
}

// Position of a DATA sequence number: its offset from the member's initial
// sequence number, counted from 1. That base is the ISN in the handshake
// header of M1, which the AG1 transcript hash HC covers byte for byte, so an
// on-path party cannot shift it. Sequence numbers are 31 bits wide and the
// limit is far below 2^31, so the offset is unambiguous.
[[nodiscard]] constexpr std::uint64_t key_lifetime_position(
    std::uint32_t sequence, std::uint32_t initial_sequence) noexcept
{
    return static_cast<std::uint64_t>(
               (sequence - initial_sequence) & 0x7fff'ffffU)
        + 1U;
}

} // namespace robotweax::srt::compat::ag1
