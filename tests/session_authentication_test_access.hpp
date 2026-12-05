// SPDX-License-Identifier: MIT
#pragma once

#include "robotweax/srt/session_authentication.hpp"

namespace robotweax::srt {
// Test and fuzz access to private SessionAuthentication state. The library
// declares this type as a friend but never defines it, so no installed or
// shipped binary can rewind replay protection.
struct SessionAuthenticationTestAccess {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    // Returns the ACP1 control counters and replay window to their state right
    // after establishment while keeping the derived keys.
    static void reset_control_replay(SessionAuthentication& session) noexcept
    {
        session.control_sent_counter_ = 0;
        session.control_received_counter_ = 0;
        session.control_received_bitmap_ = 0;
    }
#endif
};
} // namespace robotweax::srt
