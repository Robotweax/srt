// SPDX-License-Identifier: MIT
#pragma once

#include "robotweax/srt/crypto.hpp"

#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
#include <atomic>
#include <cstdint>

// Test-only overrides for PEERAUTH refresh floors and AES-GCM receive-key
// failed-open bounds. Only robotweax_srt_tests compiles the overrides. The
// library always uses the fixed production bounds, and this header is never
// installed.
namespace robotweax::srt::peer_auth_test {

// Zero keeps the production floor (2^16 unicast / 2^20 GROUP_BOUND). A value
// in [3, floor) lowers the floor for deterministic rotation/ceiling tests.
inline std::atomic<std::uint32_t> minimum_refresh_rate_override {0};

// Zero keeps maximum_gcm_failed_opens_per_key (2^24). A value in
// [1, maximum_gcm_failed_opens_per_key) lowers the per-key cap for
// deterministic restoration and exhaustion tests.
inline std::atomic<std::uint64_t> maximum_gcm_failed_opens_override {0};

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

struct ScopedMaximumGcmFailedOpensOverride {
    std::uint64_t previous = 0;

    explicit ScopedMaximumGcmFailedOpensOverride(
        std::uint64_t maximum_failed_opens) noexcept
        : previous(maximum_gcm_failed_opens_override.exchange(
              maximum_failed_opens, std::memory_order_acq_rel))
    {
    }

    ~ScopedMaximumGcmFailedOpensOverride() noexcept
    {
        maximum_gcm_failed_opens_override.store(
            previous, std::memory_order_release);
    }

    ScopedMaximumGcmFailedOpensOverride(
        const ScopedMaximumGcmFailedOpensOverride&) = delete;
    ScopedMaximumGcmFailedOpensOverride& operator=(
        const ScopedMaximumGcmFailedOpensOverride&) = delete;
};

} // namespace robotweax::srt::peer_auth_test
#endif

namespace robotweax::srt {

[[nodiscard]] inline std::uint64_t
effective_maximum_gcm_failed_opens_per_key() noexcept
{
#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
    const std::uint64_t override_limit =
        peer_auth_test::maximum_gcm_failed_opens_override.load(
            std::memory_order_acquire);
    if (override_limit >= 1U
        && override_limit < maximum_gcm_failed_opens_per_key) {
        return override_limit;
    }
#endif
    return maximum_gcm_failed_opens_per_key;
}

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

[[nodiscard]] inline std::uint32_t
effective_group_bound_peer_auth_minimum_refresh_rate() noexcept
{
#ifdef ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS
    const std::uint32_t override_floor =
        peer_auth_test::minimum_refresh_rate_override.load(
            std::memory_order_acquire);
    if (override_floor >= 3U
        && override_floor < minimum_group_bound_peer_auth_key_refresh_rate)
        return override_floor;
#endif
    return minimum_group_bound_peer_auth_key_refresh_rate;
}
#endif

} // namespace robotweax::srt
