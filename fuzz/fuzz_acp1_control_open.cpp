// SPDX-License-Identifier: MIT
#include "robotweax/srt/codec.hpp"
#include "../tests/session_authentication_test_access.hpp"
#include "robotweax/srt/session_authentication.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

using namespace robotweax::srt;
namespace {
struct EstablishedPair {
    SessionAuthentication caller {default_crypto_provider()};
    SessionAuthentication listener {default_crypto_provider()};
    bool valid = false;
};

// Setup costs two 2,048-iteration PBKDF2-HMAC-SHA1 derivations per pair (eight
// derivations across all four ACP1 versions), so the pairs derive and cache
// their session and control keys once while resetting their send and receive
// replay state before every fuzz input.
std::array<EstablishedPair, 4>& established_pairs()
{
    static std::array<EstablishedPair, 4> pairs {};
    static const bool initialized = [] {
        constexpr std::array<std::uint8_t, 4> versions {acp1_session_version,
            acp1_rendezvous_session_version, acp1_group_session_version,
            acp1_group_rendezvous_session_version};
        constexpr std::string_view secret = "synthetic-acp1-fuzz-password";
        const auto pass =
            std::as_bytes(std::span {secret.data(), secret.size()});
        std::array<std::byte, acp1_group_rendezvous_context_size> context {};
        for (std::size_t index = 0; index < versions.size(); ++index) {
            const auto version = versions[index];
            auto& pair = pairs[index];
            const bool rendezvous = version == acp1_rendezvous_session_version
                || version == acp1_group_rendezvous_session_version;
            const bool group = version == acp1_group_session_version
                || version == acp1_group_rendezvous_session_version;
            const auto binding = group
                ? std::span<const std::byte> {context}.first(
                      version == acp1_group_session_version
                          ? acp1_group_context_size
                          : acp1_group_rendezvous_context_size)
                : std::span<const std::byte> {};
            pair.valid = pair.caller.start(true, version) == Error::none
                && pair.listener.start(false, version) == Error::none
                && pair.listener.establish(pass, pair.caller.parameters(), 102,
                       101, rendezvous ? 100U : 0U, rendezvous ? 200U : 0U,
                       binding)
                    == Error::none
                && pair.caller.establish(pass, pair.listener.parameters(), 101,
                       102, rendezvous ? 200U : 0U, rendezvous ? 100U : 0U,
                       binding)
                    == Error::none;
        }
        return true;
    }();
    (void)initialized;
    return pairs;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    if (size > 1500)
        return 0;
    const auto input = std::as_bytes(std::span {data, size});
    for (auto& fixture : established_pairs()) {
        // A pair that cannot establish would leave nothing to fuzz, so fail
        // loudly instead of reporting a clean run.
        if (!fixture.valid)
            std::abort();
        SessionAuthenticationTestAccess::reset_control_replay(fixture.caller);
        SessionAuthenticationTestAccess::reset_control_replay(fixture.listener);
        PacketView opened;
        const auto raw = decode_packet(input);
        if (raw) {
            (void)fixture.listener.open_control(raw.packet, opened);
            SessionAuthenticationTestAccess::reset_control_replay(
                fixture.listener);
        }
        std::array<std::byte, 1500> wire {};
        std::size_t written = 0;
        if (fixture.caller.seal_control(input, wire, written) == Error::none) {
            const auto decoded = decode_packet(std::span {wire}.first(written));
            if (decoded) {
                (void)fixture.listener.open_control(decoded.packet, opened);
                (void)fixture.listener.open_control(decoded.packet, opened);
            }
        }
    }
    return 0;
}
