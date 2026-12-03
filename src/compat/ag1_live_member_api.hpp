// SPDX-License-Identifier: MIT
#pragma once

#include "compat/ag1_live_prepared.hpp"
#include "robotweax/srt/socket_options.hpp"
#include <cstdint>
#include <optional>

namespace robotweax::srt {
class CryptoSession;
namespace peer_authentication {
struct Ag1Binding;
}
}
namespace robotweax::srt::compat {
struct SocketRecord;

namespace ag1 {

// A live member never refreshes its key, so its life ends at the profile's
// key lifetime. A socket configured to refresh earlier than that is refused
// at setup instead of running longer on one key than it asked for.
[[nodiscard]] bool key_refresh_rate_allows_lifetime(
    const SocketOptions& options) noexcept;
// Non-installed entry used by the pinned synthetic caller fixture.
// When initial_sequence is supplied, connect uses it as the member's 31-bit ISN
// so a JOIN caller can align with the committed group's receive window.
[[nodiscard]] bool configure_live_caller(SRTSOCKET child,
    const peer_authentication::Ag1Binding& binding, bool create,
    std::optional<std::uint32_t> initial_sequence = std::nullopt) noexcept;

class LiveSelectionScope {
public:
    explicit LiveSelectionScope(SRTSOCKET child) noexcept;
    ~LiveSelectionScope();
    LiveSelectionScope(const LiveSelectionScope&) = delete;
    LiveSelectionScope& operator=(const LiveSelectionScope&) = delete;

private:
    SRTSOCKET previous_;
};

// Producer boundary for the live setup actor after verified proof and KM readiness.
[[nodiscard]] int32_t stage_live_ag1_prepared(
    const std::shared_ptr<SocketRecord>& child,
    const PreparedMember::Snapshot& snapshot,
    PreparedMember::Clock::time_point setup_expiry,
    SRTSOCKET listener = SRT_INVALID_SOCK,
    const std::shared_ptr<CryptoSession>& crypto = {}) noexcept;
[[nodiscard]] int32_t offer_live_ag1_prepared(
    const std::shared_ptr<SocketRecord>& child) noexcept;

} // namespace ag1
} // namespace robotweax::srt::compat
