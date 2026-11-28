// SPDX-License-Identifier: MIT
#pragma once

#include "compat/ag1_live_prepared.hpp"

namespace robotweax::srt::compat {
struct SocketRecord;

namespace ag1 {

class LiveSelectionScope {
public:
    explicit LiveSelectionScope(SRTSOCKET child) noexcept;
    ~LiveSelectionScope();
    LiveSelectionScope(const LiveSelectionScope&) = delete;
    LiveSelectionScope& operator=(const LiveSelectionScope&) = delete;

private:
    SRTSOCKET previous_;
};

// Producer boundary for the live setup actor after verified proof and KM
// readiness. Until that path is wired, only private fixtures call this.
[[nodiscard]] int32_t enqueue_live_ag1_prepared(
    const std::shared_ptr<SocketRecord>& child, const PreparedMember::Snapshot& snapshot,
    PreparedMember::Clock::time_point setup_expiry) noexcept;

} // namespace ag1
} // namespace robotweax::srt::compat
