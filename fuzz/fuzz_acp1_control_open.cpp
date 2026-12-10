// SPDX-License-Identifier: MIT
#include "robotweax/srt/codec.hpp"
#include "../tests/session_authentication_test_access.hpp"
#include "robotweax/srt/session_authentication.hpp"

#include <algorithm>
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
// derivations across all four ACP1 versions, plus one PEERAUTH + ACP1 pair when
// PEERAUTH is enabled), so the pairs derive and cache their session and control
// keys once while resetting their send and receive replay state before every
// fuzz input.
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
constexpr std::size_t fuzz_pair_count = 5U;
#else
constexpr std::size_t fuzz_pair_count = 4U;
#endif
std::array<EstablishedPair, fuzz_pair_count>& established_pairs()
{
    static std::array<EstablishedPair, fuzz_pair_count> pairs {};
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
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        {
            std::array<std::byte, 32> key4 {}, key7 {}, key8 {};
            key4.fill(std::byte {0x44});
            key7.fill(std::byte {0x77});
            key8.fill(std::byte {0x88});
            auto& pair = pairs[4];
            pair.valid = SessionAuthenticationTestAccess::import_peer_key(
                             pair.caller, true, key4, false, key7, key8)
                    == Error::none
                && SessionAuthenticationTestAccess::import_peer_key(
                       pair.listener, false, key4, false, key7, key8)
                    == Error::none;
        }
#endif
        return true;
    }();
    (void)initialized;
    return pairs;
}
// The authenticated key-material (0x7f03 request, 0x7f04 response) and FEC
// parity paths: the raw input, then a genuine sealed record with one bit
// damaged, then the genuine record twice. A damaged record must not open,
// and what opens must be what was sealed.
void open_key_material_and_fec(
    EstablishedPair& fixture, std::span<const std::byte> input)
{
    SessionAuthenticationTestAccess::reset_material_replay(fixture.caller);
    SessionAuthenticationTestAccess::reset_material_replay(fixture.listener);
    std::span<const std::byte> opened;
    (void)fixture.listener.open(false, input, opened);
    (void)fixture.caller.open(true, input, opened);
    const auto raw = decode_packet(input);
    if (raw && raw.packet.kind == PacketKind::data) {
        (void)fixture.listener.open_fec(
            raw.packet.data, raw.packet.payload, opened);
    }
    SessionAuthenticationTestAccess::reset_material_replay(fixture.listener);
    SessionAuthenticationTestAccess::reset_material_replay(fixture.caller);
    if (input.size() < 2U) {
        return;
    }
    const auto damage = std::to_integer<std::size_t>(input[0]);
    const auto body =
        input.subspan(1, std::min<std::size_t>(input.size() - 1U, 1024U));
    std::array<std::byte, 1500> wire {};
    std::size_t written = 0;

    if (fixture.caller.seal(false, body, wire, written) == Error::none) {
        auto damaged = wire;
        damaged[damage % written] ^= std::byte {1};
        if (fixture.listener.open(
                false, std::span {damaged}.first(written), opened)) {
            std::abort();
        }
        const auto sealed = std::span<const std::byte> {wire}.first(written);
        if (!fixture.listener.open(false, sealed, opened)
            || !std::equal(
                opened.begin(), opened.end(), body.begin(), body.end())) {
            std::abort();
        }
        (void)fixture.listener.open(false, sealed, opened);
        std::array<std::byte, 1500> response {};
        std::size_t response_size = 0;
        if (fixture.listener.seal(true, body, response, response_size)
                != Error::none
            || !fixture.caller.open(
                true, std::span {response}.first(response_size), opened)
            || !std::equal(
                opened.begin(), opened.end(), body.begin(), body.end())) {
            std::abort();
        }
    }

    const DataHeader header {
        // Parity packets carry message number zero.
        .sequence = SequenceNumber {static_cast<std::uint32_t>(damage)},
        .message_number = 0,
        .timestamp = PacketTimestamp {7},
        .destination_socket_id = 102,
    };
    if (fixture.caller.seal_fec(header, body, wire, written) == Error::none) {
        auto damaged = wire;
        damaged[damage % written] ^= std::byte {1};
        if (fixture.listener.open_fec(
                header, std::span {damaged}.first(written), opened)) {
            std::abort();
        }
        const auto sealed = std::span<const std::byte> {wire}.first(written);
        if (!fixture.listener.open_fec(header, sealed, opened)
            || !std::equal(
                opened.begin(), opened.end(), body.begin(), body.end())) {
            std::abort();
        }
        // A replay of the same parity record is refused.
        if (fixture.listener.open_fec(header, sealed, opened)) {
            std::abort();
        }
    }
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
        open_key_material_and_fec(fixture, input);
    }
    return 0;
}
