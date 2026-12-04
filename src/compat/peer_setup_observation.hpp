// SPDX-License-Identifier: MIT
#pragma once
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "peer_authentication_object_id.hpp"
namespace robotweax::srt::compat {
// Private synthetic fixture copy-out, never an admission/AG1 observer API.
// Installed explicitly by a test on its provisional SocketRecord. All accesses
// use that record's X mutex. No pointers to keys/Exchange/session are retained.
struct PeerSetupObservation {
    std::optional<std::array<std::byte, 32>> selected;
    std::optional<peer_authentication::ObjectId> exchange;
    std::optional<peer_authentication::ObjectId> crypto;
    bool gone = false;
    bool private_m3_verified = false;
    bool private_changed_m1_refused = false;
};
}
#endif
