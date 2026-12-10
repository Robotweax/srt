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
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    static Error import_peer_key(SessionAuthentication& session, bool caller,
        std::span<const std::byte, 32> key, bool ag1,
        std::span<const std::byte> caller_control_key,
        std::span<const std::byte> listener_control_key) noexcept
    {
        return session.import_peer_key(
            caller, key, ag1, caller_control_key, listener_control_key);
    }
#endif
#endif
    // Returns the authenticated key-material and FEC counters and the FEC
    // replay window to their state right after establishment.
    static void reset_material_replay(SessionAuthentication& session) noexcept
    {
        session.sent_counter_ = 0;
        session.received_counter_ = 0;
        session.last_sent_size_ = 0;
        session.last_received_size_ = 0;
        session.fec_sent_counter_ = 0;
        session.fec_received_counter_ = 0;
        session.fec_received_bitmap_ = 0;
    }
};
} // namespace robotweax::srt
