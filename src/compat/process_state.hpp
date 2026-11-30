#pragma once

#include <cstdint>

namespace robotweax::srt::compat {

// Stateless identity check for process-owned teardown. Never claims runtime
// ownership or touches an inherited mutex. Non-POSIX processes use zero.
[[nodiscard]] std::uint32_t current_process_id() noexcept;

// Exit-time teardown requires the owning process and live runtime workers.
[[nodiscard]] bool can_destroy_process_state(std::uint32_t owner) noexcept;

// Set once when the owning process starts retiring process-wide state at
// exit. From then on nothing new is created: sockets, groups, poll sets and
// runtime workers are refused, because later static destructors (the crypto
// provider among them) may already have run.
void note_process_state_retiring() noexcept;
[[nodiscard]] bool process_state_retiring() noexcept;

// Claims process-wide runtime ownership on first use. Returns false in a
// POSIX child that inherited state owned by its parent. No at-fork handler or
// inherited lock is used. On non-POSIX platforms it always returns true.
[[nodiscard]] bool stateful_process_available() noexcept;

} // namespace robotweax::srt::compat
