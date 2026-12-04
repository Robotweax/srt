// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "peer_authentication.hpp"
#include "srt/srt.h"

namespace robotweax::srt::compat {

// Private, build-gated srt_setsockflag selectors. No installed header or
// protocol negotiation. The optional binding is present only for AG1.
inline constexpr auto private_ag1_profile_listener =
    static_cast<SRT_SOCKOPT>(0x01ff0001);
inline constexpr auto private_ag1_child_profile =
    static_cast<SRT_SOCKOPT>(0x01ff0002);

struct Ag1ChildProfile {
    std::uint8_t ag1 = 0;
    peer_authentication::Ag1Binding binding {};
};

} // namespace robotweax::srt::compat
#endif
