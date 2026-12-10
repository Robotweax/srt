// SPDX-License-Identifier: MIT
#pragma once

#include "robotweax/srt/crypto.hpp"

#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
#include <atomic>
#include <cstdint>

// Test-only override for the PEERAUTH SRTO_KMREFRESHRATE floor (2^16).
// Compiled only when ROBOTWEAX_SRT_BUILD_TESTS=ON and BUILD_SHARED_LIBS=OFF;
// completely absent from non-test and installed libraries. Never installed.
namespace robotweax::srt::peer_auth_test {

// Zero keeps minimum_peer_auth_key_refresh_rate (65,536). A value in
// [3, minimum_peer_auth_key_refresh_rate) lowers the floor for deterministic
// rotation tests.
inline std::atomic<std::uint32_t> minimum_refresh_rate_override {0};

struct ScopedMinimumRefreshRateOverride {
    std::uint32_t previous = 0;

    explicit ScopedMinimumRefreshRateOverride(
        std::uint32_t minimum_packets) noexcept
        : previous(minimum_refresh_rate_override.exchange(
              minimum_packets, std::memory_order_acq_rel))
    {
    }

    ~ScopedMinimumRefreshRateOverride() noexcept
    {
        minimum_refresh_rate_override.store(
            previous, std::memory_order_release);
    }

    ScopedMinimumRefreshRateOverride(
        const ScopedMinimumRefreshRateOverride&) = delete;
    ScopedMinimumRefreshRateOverride& operator=(
        const ScopedMinimumRefreshRateOverride&) = delete;
};

} // namespace robotweax::srt::peer_auth_test
#endif

namespace robotweax::srt {

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
[[nodiscard]] inline std::uint32_t
effective_peer_auth_minimum_refresh_rate() noexcept
{
#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
    const std::uint32_t override_floor =
        peer_auth_test::minimum_refresh_rate_override.load(
            std::memory_order_acquire);
    if (override_floor >= 3U
        && override_floor < minimum_peer_auth_key_refresh_rate)
        return override_floor;
#endif
    return minimum_peer_auth_key_refresh_rate;
}
#endif

} // namespace robotweax::srt
