// SPDX-License-Identifier: MIT
#include "connect_state_wait.hpp"
#include "test.hpp"
#include "listener_runtime_test_access.hpp"
#include "peer_authentication.hpp"
#include "peer_authentication_admission.hpp"
#include "peer_authentication_test_hooks.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "srt/srt.h"
#include "compat/socket_registry.hpp"
#include "compat/handshake_flight_assembler.hpp"
#include "compat/ag1_observer.hpp"
#include "compat/peer_authentication_handshake.hpp"
#include "compat/peer_credentials.hpp"
#include "compat/listener_connection_setup_sources.hpp"
#include "compat/listener_handshake_sources.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#include "robotweax/srt/private/ag1_live_member_v1.h"
#include "compat/group_registry.hpp"
#include "compat/ag1_live_member_api.hpp"
#include "ag1_r6_crypto_fixtures.hpp"
#include <poll.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <csignal>
#include <cstdio>
#include <sys/wait.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstring>
#include <fstream>
#include <vector>
#include <future>
#include <iostream>
#include <thread>
#if defined(__APPLE__)
#include <mach/mach.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

using namespace robotweax::srt;
namespace pa = robotweax::srt::peer_authentication;
namespace {
std::span<const std::byte> passphrase()
{
    static constexpr char text[] = "test exchange passphrase";
    return {reinterpret_cast<const std::byte*>(text), sizeof(text) - 1};
}
pa::Digest scalar(unsigned n)
{
    pa::Digest result {};
    result.back() = std::byte(n);
    return result;
}
std::array<std::byte, 64> public_key(unsigned n)
{
    std::unique_ptr<P256Key> key;
    const auto error =
        default_crypto_provider().import_p256_key(scalar(n), key);
    SKIP_UNLESS(error != Error::unsupported,
        "P-256 provider not implemented on this backend yet");
    REQUIRE_EQ(error, Error::none);
    std::array<std::byte, 64> result {};
    REQUIRE_EQ(key->public_key(result), Error::none);
    return result;
}
std::vector<std::byte> packet(const pa::Record& record)
{
    HandshakeAction action {.kind = HandshakeActionKind::send};
    action.packet.extension_field = handshake_extension_flag_config;
    action.packet.encryption_field = record.key_length / 8;
    action.packet.request = record.message == pa::Message::confirmation
        ? HandshakeRequest::agreement
        : HandshakeRequest::conclusion;
    action.has_peer_authentication = true;
    REQUIRE_EQ(pa::encode_record(record, action.peer_authentication.bytes,
                   action.peer_authentication.size),
        Error::none);
    std::array<std::byte, 1500> wire {};
    const auto encoded =
        encode_handshake_datagram(action, PacketTimestamp {7}, 123, wire);
    REQUIRE(encoded);
    const auto decoded = decode_handshake_datagram(
        std::span {wire}.first(encoded.bytes_written));
    REQUIRE(decoded);
    REQUIRE(decoded.message.has_peer_authentication);
    REQUIRE(!decoded.message.has_unknown_extension);
    const auto payload = decoded.message.peer_authentication_payload.view();
    return {payload.begin(), payload.end()};
}
std::optional<PacketView> inspect_control_packet(
    std::span<const std::byte> datagram, bool* wrapped = nullptr) noexcept
{
    if (wrapped != nullptr)
        *wrapped = false;
    const auto decoded = decode_packet(datagram);
    if (!decoded || decoded.packet.kind != PacketKind::control)
        return std::nullopt;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    if (decoded.packet.control.type == ControlType::user_defined
        && decoded.packet.control.subtype == authenticated_control_subtype
        && decoded.packet.payload.size()
            >= 12U + packet_header_size + 4U + 32U) {
        const auto inner_bytes = decoded.packet.payload.subspan(
            12U, decoded.packet.payload.size() - 44U);
        const auto inner = decode_packet(inner_bytes);
        if (inner && inner.packet.kind == PacketKind::control) {
            if (wrapped != nullptr)
                *wrapped = true;
            return inner.packet;
        }
    }
#endif
    return decoded.packet;
}
class TrackingProvider final : public CryptoProvider {
public:
    CryptoProvider& real = default_crypto_provider();
    unsigned operations = 0, fail_at = 0, handles = 0, derivations = 0,
             signatures = 0, agreements = 0, verifications = 0, generations = 0;
    unsigned fixed_ephemeral =
        0; // Test-only known ECDH scalar for active-attacker cases.
    std::byte fixed_nonce {}; // Only used by the synthetic FA-2 evidence case.
    std::byte fixed_create_id {};
    unsigned create_id_draws = 0;
    bool fault() noexcept
    {
        return ++operations == fail_at;
    }
    class Handle final : public P256Key {
    public:
        TrackingProvider& owner;
        std::unique_ptr<P256Key> key;
        Handle(TrackingProvider& p, std::unique_ptr<P256Key> k)
            : owner(p)
            , key(std::move(k))
        {
            ++owner.handles;
        }
        ~Handle() override
        {
            --owner.handles;
        }
        Error public_key(std::span<std::byte, 64> out) noexcept override
        {
            if (owner.fault()) {
                owner.secure_erase(out);
                return Error::cryptographic_failure;
            }
            return key->public_key(out);
        }
        Error agree(std::span<const std::byte, 64> p,
            std::span<std::byte, 32> out) noexcept override
        {
            ++owner.agreements;
            if (owner.fault()) {
                owner.secure_erase(out);
                return Error::cryptographic_failure;
            }
            return key->agree(p, out);
        }
        Error sign_sha256(std::span<const std::byte> m,
            std::span<std::byte, 64> out) noexcept override
        {
            ++owner.signatures;
            if (owner.fault()) {
                owner.secure_erase(out);
                return Error::cryptographic_failure;
            }
            return key->sign_sha256(m, out);
        }
    };
    Error generate_p256_key(std::unique_ptr<P256Key>& output) noexcept override
    {
        output.reset();
        ++generations;
        if (fault())
            return Error::cryptographic_failure;
        std::unique_ptr<P256Key> key;
        const auto e = fixed_ephemeral
            ? real.import_p256_key(scalar(fixed_ephemeral), key)
            : real.generate_p256_key(key);
        if (e == Error::none)
            output = std::make_unique<Handle>(*this, std::move(key));
        return e;
    }
    Error import_p256_key(std::span<const std::byte, 32> value,
        std::unique_ptr<P256Key>& output) noexcept override
    {
        output.reset();
        if (fault())
            return Error::cryptographic_failure;
        std::unique_ptr<P256Key> key;
        const auto e = real.import_p256_key(value, key);
        if (e == Error::none)
            output = std::make_unique<Handle>(*this, std::move(key));
        return e;
    }
    Error validate_p256_public_key(
        std::span<const std::byte, 64> key) noexcept override
    {
        return fault() ? Error::cryptographic_failure
                       : real.validate_p256_public_key(key);
    }
    Error verify_p256_sha256(std::span<const std::byte, 64> key,
        std::span<const std::byte> m,
        std::span<const std::byte, 64> s) noexcept override
    {
        ++verifications;
        return fault() ? Error::cryptographic_failure
                       : real.verify_p256_sha256(key, m, s);
    }
    Error random_bytes(std::span<std::byte> out) noexcept override
    {
        if (fault()) {
            secure_erase(out);
            return Error::cryptographic_failure;
        }
        if (out.size() == 16U) {
            ++create_id_draws;
            if (fixed_create_id != std::byte {}) {
                std::fill(out.begin(), out.end(), fixed_create_id);
                return Error::none;
            }
        }
        if (fixed_nonce != std::byte {} && out.size() == pa::Digest {}.size()) {
            std::fill(out.begin(), out.end(), fixed_nonce);
            return Error::none;
        }
        return real.random_bytes(out);
    }
    Error sha256(std::span<const std::byte> in,
        std::span<std::byte, 32> out) noexcept override
    {
        if (fault()) {
            secure_erase(out);
            return Error::cryptographic_failure;
        }
        return real.sha256(in, out);
    }
    Error hmac_sha256(std::span<const std::byte> key,
        std::span<const std::byte> in,
        std::span<std::byte, 32> out) noexcept override
    {
        if (fault()) {
            secure_erase(out);
            return Error::cryptographic_failure;
        }
        return real.hmac_sha256(key, in, out);
    }
    Error pbkdf2_hmac_sha1(std::span<const std::byte> p,
        std::span<const std::byte> s, std::uint32_t n,
        std::span<std::byte> out) noexcept override
    {
        ++derivations;
        if (fault()) {
            secure_erase(out);
            return Error::cryptographic_failure;
        }
        return real.pbkdf2_hmac_sha1(p, s, n, out);
    }
    Error wrap_key(std::span<const std::byte> k, std::span<const std::byte> in,
        std::span<std::byte> out, std::size_t& n) noexcept override
    {
        return real.wrap_key(k, in, out, n);
    }
    Error unwrap_key(std::span<const std::byte> k,
        std::span<const std::byte> in, std::span<std::byte> out,
        std::size_t& n) noexcept override
    {
        return real.unwrap_key(k, in, out, n);
    }
    Error make_aes_ctr_cipher(std::span<const std::byte> k,
        std::unique_ptr<PayloadCipher>& out) noexcept override
    {
        return real.make_aes_ctr_cipher(k, out);
    }
    bool supports_aes_gcm() const noexcept override
    {
        return real.supports_aes_gcm();
    }
    Error make_aes_gcm_cipher(std::span<const std::byte> k,
        std::unique_ptr<AuthenticatedPayloadCipher>& out) noexcept override
    {
        return real.make_aes_gcm_cipher(k, out);
    }
    // Contents of every 32-byte buffer handed to secure_erase, recorded
    // before it is cleared. Off unless a test asks for it.
    bool capture_erased = false;
    std::vector<std::array<std::byte, 32>> erased;
    void secure_erase(std::span<std::byte> out) noexcept override
    {
        if (capture_erased && out.size() == 32) {
            std::array<std::byte, 32> copy {};
            std::copy(out.begin(), out.end(), copy.begin());
            erased.push_back(copy);
        }
        real.secure_erase(out);
    }
    [[nodiscard]] bool erased_value(std::span<const std::byte> value) const
    {
        return std::any_of(erased.begin(), erased.end(), [&](const auto& item) {
            return value.size() == item.size()
                && std::equal(item.begin(), item.end(), value.begin());
        });
    }
};
struct Pair {
    TrackingProvider cp, lp;
    pa::Exchange caller {cp, true}, listener {lp, false};
    std::vector<std::byte> m1, m2, m3;
    void configure(unsigned listener_pin = 1)
    {
        REQUIRE_EQ(caller.configure(scalar(1), public_key(2)), Error::none);
        REQUIRE_EQ(listener.configure(scalar(2), public_key(listener_pin)),
            Error::none);
    }
    void offer(unsigned length = 16)
    {
        pa::Record r;
        REQUIRE_EQ(caller.prepare_offer(static_cast<std::uint8_t>(length), r),
            Error::none);
        m1 = packet(r);
        REQUIRE_EQ(caller.bind_offer(m1), Error::none);
    }
    void response(unsigned local_length = 0)
    {
        pa::Record r;
        REQUIRE_EQ(listener.prepare_response(
                       m1, static_cast<std::uint8_t>(local_length), r),
            Error::none);
        m2 = packet(r);
        REQUIRE_EQ(listener.seal_response(m2), Error::none);
    }
    void confirmation()
    {
        pa::Record r;
        REQUIRE_EQ(caller.prepare_confirmation(m2, r), Error::none);
        m3 = packet(r);
        REQUIRE_EQ(caller.seal_confirmation(m3, passphrase()), Error::none);
    }
};
bool equal(std::span<const std::byte> a, std::span<const std::byte> b)
{
    return std::equal(a.begin(), a.end(), b.begin(), b.end());
}
Error attempt(TrackingProvider& cp, TrackingProvider& lp)
{
    pa::Exchange c(cp, true), l(lp, false);
    pa::Record r;
    auto error = c.configure(scalar(1), public_key(2));
    if (error != Error::none)
        return error;
    error = l.configure(scalar(2), public_key(1));
    if (error != Error::none)
        return error;
    error = c.prepare_offer(16, r);
    if (error != Error::none)
        return error;
    auto m1 = packet(r);
    error = c.bind_offer(m1);
    if (error != Error::none)
        return error;
    error = l.prepare_response(m1, 0, r);
    if (error != Error::none)
        return error;
    auto m2 = packet(r);
    error = l.seal_response(m2);
    if (error != Error::none)
        return error;
    error = c.prepare_confirmation(m2, r);
    if (error != Error::none)
        return error;
    auto m3 = packet(r);
    error = c.seal_confirmation(m3, passphrase());
    if (error != Error::none)
        return error;
    return l.accept_confirmation(m3, passphrase());
}
}
TEST(peer_auth_exchange_mutual_identity_key_lengths_and_wrapping)
{
    for (unsigned length : {0U, 16U, 24U, 32U}) {
        Pair p;
        p.configure();
        p.offer(length);
        p.response(24);
        REQUIRE_EQ(p.cp.derivations, 0U);
        REQUIRE_EQ(p.lp.derivations, 0U);
        REQUIRE(!p.caller.ready_for_key_exchange());
        REQUIRE(!p.listener.ready_for_key_exchange());
        REQUIRE(p.listener.session_key().empty());
        REQUIRE_EQ(p.lp.handles, 0U);
        p.confirmation();
        REQUIRE_EQ(p.cp.derivations, 1U);
        REQUIRE_EQ(p.lp.derivations, 0U);
        REQUIRE_EQ(
            p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
        REQUIRE_EQ(p.lp.derivations, 1U);
        REQUIRE_EQ(p.cp.handles, 0U);
        REQUIRE_EQ(p.lp.handles, 0U);
        REQUIRE(p.caller.ready_for_key_exchange());
        REQUIRE(p.listener.ready_for_key_exchange());
        REQUIRE(equal(p.caller.peer_public_key(), public_key(2)));
        REQUIRE(equal(p.listener.peer_public_key(), public_key(1)));
        REQUIRE(equal(p.caller.session_key(), p.listener.session_key()));
        for (bool direction : {true, false}) {
            REQUIRE(equal(p.caller.wrapping_key(direction),
                p.listener.wrapping_key(direction)));
            REQUIRE_EQ(
                p.caller.wrapping_key(direction).size(), length ? length : 24U);
            std::array<std::byte, 32> plain {}, unwrapped {};
            plain.fill(std::byte {0x19});
            std::array<std::byte, 40> wrapped {};
            std::size_t n = 0;
            REQUIRE_EQ(p.cp.wrap_key(
                           p.caller.wrapping_key(direction), plain, wrapped, n),
                Error::none);
            REQUIRE_EQ(p.lp.unwrap_key(p.listener.wrapping_key(direction),
                           wrapped, unwrapped, n),
                Error::none);
            REQUIRE_EQ(plain, unwrapped);
        }
        REQUIRE(
            !equal(p.caller.wrapping_key(true), p.caller.wrapping_key(false)));
    }
}
TEST(peer_auth_exchange_retries_are_cached_without_new_crypto)
{
    Pair p;
    p.configure();
    p.offer();
    p.response();
    p.confirmation();
    REQUIRE_EQ(p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
    const auto caller_ops = p.cp.operations, listener_ops = p.lp.operations;
    pa::Record r;
    for (unsigned i = 0; i < 5; ++i) {
        REQUIRE_EQ(p.listener.prepare_response(p.m1, 0, r), Error::none);
        REQUIRE_EQ(p.listener.seal_response(p.m2), Error::none);
        REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, r), Error::none);
        REQUIRE_EQ(p.caller.seal_confirmation(p.m3, passphrase()), Error::none);
        REQUIRE_EQ(
            p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
        REQUIRE(equal(p.caller.cached(pa::Message::offer), p.m1));
        REQUIRE(equal(p.listener.cached(pa::Message::response), p.m2));
        REQUIRE(equal(p.caller.cached(pa::Message::confirmation), p.m3));
    }
    REQUIRE_EQ(p.cp.operations, caller_ops);
    REQUIRE_EQ(p.lp.operations, listener_ops);
    auto altered = p.m1;
    altered[47] ^= std::byte {1};
    REQUIRE_EQ(
        p.listener.prepare_response(altered, 0, r), Error::invalid_state);
    REQUIRE(p.listener.ready_for_key_exchange());
    REQUIRE(equal(p.listener.cached(pa::Message::offer), p.m1));
}
TEST(peer_auth_exchange_unpinned_identity_rejected_before_ephemeral_work)
{
    Pair p;
    p.configure(3);
    p.offer();
    pa::Record r;
    REQUIRE_EQ(
        p.listener.prepare_response(p.m1, 0, r), Error::authentication_failure);
    REQUIRE_EQ(p.lp.generations, 0U);
    REQUIRE_EQ(p.lp.agreements, 0U);
    REQUIRE_EQ(p.lp.derivations, 0U);
    REQUIRE_EQ(p.lp.handles, 0U);
    REQUIRE(p.listener.cached(pa::Message::offer).empty());
}
TEST(peer_auth_exchange_tampered_response_never_reaches_passphrase)
{
    // Header, nonce, share, identifier, signature and confirmation tag.
    for (unsigned offset : {24U, 60U, 92U, 156U, 188U, 252U}) {
        Pair p;
        p.configure();
        p.offer();
        p.response();
        pa::Record r;
        p.m2[offset] ^= std::byte {1};
        REQUIRE(p.caller.prepare_confirmation(p.m2, r) != Error::none);
        REQUIRE_EQ(p.cp.derivations, 0U);
        REQUIRE_EQ(p.cp.handles, 0U);
        REQUIRE(!p.caller.ready_for_key_exchange());
        REQUIRE(p.caller.session_key().empty());
    }
}
TEST(peer_auth_exchange_invalid_signature_budget_precedes_password_check)
{
    Pair p;
    p.configure();
    p.offer();
    p.response();
    p.confirmation();
    auto bad = p.m3;
    bad[60] ^= std::byte {1};
    for (unsigned i = 0; i < 4; ++i) {
        REQUIRE_EQ(p.listener.accept_confirmation(bad, passphrase()),
            Error::authentication_failure);
        REQUIRE_EQ(p.lp.derivations, 0U);
        REQUIRE(!p.listener.ready_for_key_exchange());
        REQUIRE_EQ(p.listener.failed(), i == 3);
    }
    REQUIRE(p.listener.cached(pa::Message::response).empty());
    REQUIRE_EQ(p.listener.accept_confirmation(p.m3, passphrase()),
        Error::invalid_state);
    Pair recover;
    recover.configure();
    recover.offer();
    recover.response();
    recover.confirmation();
    bad = recover.m3;
    bad[60] ^= std::byte {1};
    REQUIRE_EQ(recover.listener.accept_confirmation(bad, passphrase()),
        Error::authentication_failure);
    REQUIRE_EQ(recover.listener.accept_confirmation(recover.m3, passphrase()),
        Error::none);
}
TEST(peer_auth_exchange_valid_signature_bad_confirmation_ends_attempt)
{
    for (bool wrong_password : {true, false}) {
        Pair p;
        p.configure();
        p.offer();
        p.response();
        p.confirmation();
        auto wrong =
            std::vector<std::byte>(passphrase().begin(), passphrase().end());
        wrong[0] ^= std::byte {1};
        if (!wrong_password)
            p.m3.back() ^= std::byte {1};
        REQUIRE_EQ(p.listener.accept_confirmation(p.m3,
                       wrong_password ? std::span<const std::byte>(wrong)
                                      : passphrase()),
            Error::authentication_failure);
        REQUIRE_EQ(p.lp.derivations, 1U);
        REQUIRE(!p.listener.ready_for_key_exchange());
        REQUIRE(p.listener.session_key().empty());
        REQUIRE_EQ(p.listener.accept_confirmation(p.m3, passphrase()),
            Error::invalid_state);
    }
}
TEST(peer_auth_exchange_expected_confirmation_tags_are_erased)
{
    // Each side computes the tag it expects from its peer into a local
    // buffer. That buffer must be erased after the comparison, whether the
    // tags match or not. A matching expected tag equals the tag on the wire,
    // the last 32 bytes of the response and of the confirmation.
    const auto wire_tag = [](const std::vector<std::byte>& message) {
        return std::vector<std::byte>(message.end() - 32, message.end());
    };
    {
        Pair p;
        p.cp.capture_erased = p.lp.capture_erased = true;
        p.configure();
        p.offer();
        p.response();
        const auto listener_tag = wire_tag(p.m2);
        REQUIRE(!p.cp.erased_value(listener_tag));
        p.confirmation();
        REQUIRE(p.cp.erased_value(listener_tag));
        const auto caller_tag = wire_tag(p.m3);
        REQUIRE(!p.lp.erased_value(caller_tag));
        REQUIRE_EQ(
            p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
        REQUIRE(p.lp.erased_value(caller_tag));
    }
    {
        // A tampered tag: the listener still computes the correct one, which
        // depends on the passphrase, and must not leave it behind.
        Pair p;
        p.lp.capture_erased = true;
        p.configure();
        p.offer();
        p.response();
        p.confirmation();
        const auto expected = wire_tag(p.m3);
        p.m3.back() ^= std::byte {1};
        REQUIRE_EQ(p.listener.accept_confirmation(p.m3, passphrase()),
            Error::authentication_failure);
        REQUIRE(p.lp.erased_value(expected));
    }
}
TEST(peer_auth_exchange_old_confirmation_and_reflection_rejected)
{
    Pair first;
    first.configure();
    first.offer();
    first.response();
    first.confirmation();
    Pair second;
    second.configure();
    second.offer();
    second.response();
    second.confirmation();
    REQUIRE(first.m1 != second.m1);
    REQUIRE(first.m2 != second.m2);
    REQUIRE_EQ(second.listener.accept_confirmation(first.m3, passphrase()),
        Error::authentication_failure);
    auto reflection = second.m3;
    std::copy_n(second.m2.begin() + 188, 64, reflection.begin() + 60);
    REQUIRE_EQ(second.listener.accept_confirmation(reflection, passphrase()),
        Error::authentication_failure);
    REQUIRE_EQ(second.lp.derivations, 0U);
    REQUIRE_EQ(second.listener.accept_confirmation(second.m3, passphrase()),
        Error::none);
}
TEST(peer_auth_exchange_rejects_changed_local_record_and_negotiation)
{
    Pair p;
    p.configure();
    pa::Record r;
    REQUIRE_EQ(p.caller.prepare_offer(16, r), Error::none);
    r.nonce[0] ^= std::byte {1};
    auto m1 = packet(r);
    REQUIRE_EQ(p.caller.bind_offer(m1), Error::invalid_key_material);
    REQUIRE_EQ(p.cp.handles, 0U);
    Pair q;
    q.configure();
    q.offer();
    REQUIRE_EQ(q.listener.prepare_response(q.m1, 0, r), Error::none);
    auto m2 = packet(r);
    m2[5] = std::byte {4}; // 256-bit header vs 128-bit record.
    REQUIRE_EQ(q.listener.seal_response(m2), Error::invalid_handshake_value);
    REQUIRE_EQ(q.lp.derivations, 0U);
    REQUIRE_EQ(q.lp.handles, 0U);
}
TEST(peer_auth_exchange_pin_rotation_limits_and_abort_cleanup)
{
    TrackingProvider p;
    const auto one = public_key(1), two = public_key(2);
    std::vector<std::byte> pins(one.begin(), one.end());
    pins.insert(pins.end(), two.begin(), two.end());
    pa::Exchange c(p, true);
    REQUIRE_EQ(c.configure(scalar(1), pins), Error::none);
    pa::Record r;
    REQUIRE_EQ(c.prepare_offer(0, r), Error::none);
    REQUIRE_EQ(p.handles, 2U);
    c.abort();
    REQUIRE_EQ(p.handles, 0U);
    REQUIRE(!c.ready_for_key_exchange());
    REQUIRE(c.session_key().empty());
    for (std::size_t count : {0U, 1U, 63U, 65U, 1088U}) {
        pa::Exchange bad(p, true);
        pins.resize(count);
        REQUIRE_EQ(bad.configure(scalar(1), pins), Error::invalid_key_material);
        REQUIRE_EQ(p.handles, 0U);
    }
}
TEST(peer_auth_exchange_each_provider_failure_releases_all_handles)
{
    TrackingProvider baseline_c, baseline_l;
    REQUIRE_EQ(attempt(baseline_c, baseline_l), Error::none);
    for (bool caller : {true, false}) {
        const auto count =
            caller ? baseline_c.operations : baseline_l.operations;
        for (unsigned failure = 1; failure <= count; ++failure) {
            TrackingProvider cp, lp;
            (caller ? cp : lp).fail_at = failure;
            REQUIRE(attempt(cp, lp) != Error::none);
            REQUIRE_EQ(cp.handles, 0U);
            REQUIRE_EQ(lp.handles, 0U);
        }
    }
}

TEST(peer_auth_exchange_selects_rotated_pin_and_accepts_sixteen_keys)
{
    Pair p;
    auto pins = std::vector<std::byte>();
    for (unsigned i = 3; i < 18; ++i) {
        const auto key = public_key(i);
        pins.insert(pins.end(), key.begin(), key.end());
    }
    const auto l = public_key(2);
    pins.insert(pins.end(), l.begin(), l.end());
    REQUIRE_EQ(p.caller.configure(scalar(1), pins), Error::none);
    REQUIRE_EQ(p.listener.configure(scalar(2), public_key(1)), Error::none);
    p.offer();
    p.response();
    p.confirmation();
    REQUIRE_EQ(p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
    REQUIRE(equal(p.caller.peer_public_key(), l));
}
TEST(peer_auth_exchange_provider_defaults_fail_closed)
{
    // Explicit base calls exercise the defaults custom providers inherit.
    (void)public_key(
        1); // Skip only when this backend has no P-256 implementation.
    TrackingProvider p;
    std::unique_ptr<P256Key> key;
    REQUIRE_EQ(p.real.generate_p256_key(key), Error::none);
    REQUIRE_EQ(p.CryptoProvider::generate_p256_key(key), Error::unsupported);
    REQUIRE(!key);
    REQUIRE_EQ(
        p.CryptoProvider::import_p256_key(scalar(1), key), Error::unsupported);
    REQUIRE(!key);
    REQUIRE_EQ(p.CryptoProvider::validate_p256_public_key(public_key(1)),
        Error::unsupported);
    std::array<std::byte, 64> signature {};
    REQUIRE_EQ(p.CryptoProvider::verify_p256_sha256(
                   public_key(1), passphrase(), signature),
        Error::unsupported);
}

TEST(peer_auth_exchange_every_transcript_byte_tamper_blocks_completion)
{
    for (unsigned flight = 0; flight < 3; ++flight) {
        const auto size =
            52 + pa::content_size(static_cast<pa::Message>(flight + 1));
        for (std::size_t offset = 0; offset < size; ++offset) {
            Pair p;
            p.configure();
            p.offer();
            pa::Record r;
            if (flight == 0) {
                p.m1[offset] ^= std::byte {1};
                auto error = p.listener.prepare_response(p.m1, 0, r);
                if (error == Error::none) {
                    p.m2 = packet(r);
                    error = p.listener.seal_response(p.m2);
                }
                if (error == Error::none)
                    error = p.caller.prepare_confirmation(p.m2, r);
                REQUIRE(error != Error::none);
                REQUIRE_EQ(p.cp.derivations, 0U);
            } else {
                p.response();
                if (flight == 1) {
                    p.m2[offset] ^= std::byte {1};
                    REQUIRE(
                        p.caller.prepare_confirmation(p.m2, r) != Error::none);
                    REQUIRE_EQ(p.cp.derivations, 0U);
                } else {
                    p.confirmation();
                    p.m3[offset] ^= std::byte {1};
                    REQUIRE(p.listener.accept_confirmation(p.m3, passphrase())
                        != Error::none);
                }
            }
            REQUIRE(!p.listener.ready_for_key_exchange());
            REQUIRE(p.listener.session_key().empty());
        }
    }
}

TEST(peer_auth_exchange_valid_ephemeral_mac_cannot_replace_identity_signature)
{
    Pair p;
    p.lp.fixed_ephemeral = 4;
    p.configure();
    p.offer();
    p.response();
    pa::Record offer, response;
    REQUIRE_EQ(
        pa::decode_record(std::span {p.m1}.subspan(52), offer), Error::none);
    REQUIRE_EQ(
        pa::decode_record(std::span {p.m2}.subspan(52), response), Error::none);
    response.signature[0] ^= std::byte {1};
    std::unique_ptr<P256Key> attacker;
    REQUIRE_EQ(p.lp.real.import_p256_key(scalar(4), attacker), Error::none);
    pa::Digest shared {}, hash {};
    REQUIRE_EQ(attacker->agree(offer.public_key, shared), Error::none);
    REQUIRE_EQ(
        pa::listener_transcript(p.lp.real, p.m1, p.m2, hash), Error::none);
    pa::KeySchedule attack(p.lp.real);
    REQUIRE_EQ(attack.start(shared, hash), Error::none);
    REQUIRE_EQ(
        attack.listener_confirmation(response.signature, response.confirmation),
        Error::none);
    std::size_t n = 0;
    REQUIRE_EQ(pa::encode_record(response, std::span {p.m2}.subspan(52), n),
        Error::none);
    pa::Record confirmation;
    REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, confirmation),
        Error::authentication_failure);
    REQUIRE_EQ(p.cp.verifications, 1U);
    REQUIRE_EQ(p.cp.derivations, 0U);
    REQUIRE(!p.caller.ready_for_key_exchange());
    REQUIRE_EQ(p.cp.handles, 0U);
}

namespace {
// NIST P-256 group order, independent of the implementation's constant.
constexpr std::array<unsigned char, 32> p256_order {0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
    0xfc, 0x63, 0x25, 0x51};
// Replace s with n - s: the other encoding of the same ECDSA signature.
void negate_s(std::span<std::byte, 64> signature)
{
    unsigned borrow = 0;
    for (std::size_t i = 64; i-- > 32;) {
        const unsigned value = std::to_integer<unsigned>(signature[i]) + borrow;
        borrow = p256_order[i - 32] < value ? 1U : 0U;
        signature[i] = std::byte(
            static_cast<unsigned char>(p256_order[i - 32] + 256U - value));
    }
}
}

TEST(peer_auth_signature_canonical_form_boundaries)
{
    std::array<std::byte, 64> signature {};
    signature[63] = std::byte {1}; // s = 1
    REQUIRE(pa::canonical_signature(signature));
    auto negated = signature;
    negate_s(negated); // s = n - 1
    REQUIRE(!pa::canonical_signature(negated));
    REQUIRE_EQ(std::to_integer<unsigned>(negated[63]), 0x50U);
    pa::canonicalize_signature(negated);
    REQUIRE_EQ(negated, signature);
    pa::canonicalize_signature(negated); // idempotent
    REQUIRE_EQ(negated, signature);
    // floor(n / 2) is the largest canonical s; n - floor(n / 2) is one more.
    std::array<std::byte, 64> half {};
    unsigned carry = 0;
    for (std::size_t i = 0; i < 32; ++i) {
        const unsigned value = carry * 256U + p256_order[i];
        half[32 + i] = std::byte(static_cast<unsigned char>(value / 2U));
        carry = value % 2U;
    }
    REQUIRE(pa::canonical_signature(half));
    auto above = half;
    negate_s(above);
    REQUIRE(!pa::canonical_signature(above));
    pa::canonicalize_signature(above);
    REQUIRE_EQ(above, half);
    // Plain ECDSA accepts both encodings of one signature; exactly one of
    // them is canonical. This is what the wire rule removes.
    const auto verifying_key = public_key(1);
    std::unique_ptr<P256Key> key;
    REQUIRE_EQ(
        default_crypto_provider().import_p256_key(scalar(1), key), Error::none);
    std::array<std::byte, 64> first {};
    REQUIRE_EQ(key->sign_sha256(passphrase(), first), Error::none);
    auto second = first;
    negate_s(second);
    for (const auto& encoding : {first, second})
        REQUIRE_EQ(default_crypto_provider().verify_p256_sha256(
                       verifying_key, passphrase(), encoding),
            Error::none);
    REQUIRE(pa::canonical_signature(first) != pa::canonical_signature(second));
    // r is not touched, and an out-of-range s is never canonical.
    std::array<std::byte, 64> filled {};
    filled.fill(std::byte {0xff});
    REQUIRE(!pa::canonical_signature(filled));
    pa::canonicalize_signature(filled);
    for (std::size_t i = 0; i < 32; ++i)
        REQUIRE_EQ(filled[i], std::byte {0xff});
}

TEST(peer_auth_exchange_emits_only_canonical_signatures)
{
    // Random nonces vary the signed transcripts, so both raw forms occur.
    for (unsigned round = 0; round < 24; ++round) {
        Pair p;
        p.configure();
        p.offer();
        p.response();
        p.confirmation();
        REQUIRE(pa::canonical_signature(
            std::span<const std::byte, 64>(p.m2.data() + 188, 64)));
        REQUIRE(pa::canonical_signature(
            std::span<const std::byte, 64>(p.m3.data() + 60, 64)));
        REQUIRE_EQ(
            p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
    }
}

TEST(peer_auth_exchange_negated_caller_signature_is_an_invalid_signature)
{
    Pair p;
    p.configure();
    p.offer();
    p.response();
    p.confirmation();
    auto negated = p.m3;
    negate_s(std::span<std::byte, 64>(negated.data() + 60, 64));
    // The other encoding verifies under plain ECDSA. It must be rejected as
    // an invalid signature: no verification, no passphrase work, and the
    // pending attempt survives for the genuine M3.
    const auto verifications = p.lp.verifications;
    for (unsigned i = 0; i < 3; ++i) {
        REQUIRE_EQ(p.listener.accept_confirmation(negated, passphrase()),
            Error::authentication_failure);
        REQUIRE(!p.listener.failed());
    }
    REQUIRE_EQ(p.lp.verifications, verifications);
    REQUIRE_EQ(p.lp.derivations, 0U);
    REQUIRE_EQ(p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
    REQUIRE(p.listener.ready_for_key_exchange());
}

TEST(peer_auth_exchange_negated_listener_signature_is_rejected_unverified)
{
    // An attacker who knows the listener's ephemeral scalar can recompute the
    // confirmation tag over the negated signature, so only the canonical-form
    // rule stands between this M2 and a successful verification.
    Pair p;
    p.lp.fixed_ephemeral = 4;
    p.configure();
    p.offer();
    p.response();
    pa::Record offer, response;
    REQUIRE_EQ(
        pa::decode_record(std::span {p.m1}.subspan(52), offer), Error::none);
    REQUIRE_EQ(
        pa::decode_record(std::span {p.m2}.subspan(52), response), Error::none);
    negate_s(response.signature);
    REQUIRE(!pa::canonical_signature(response.signature));
    std::unique_ptr<P256Key> attacker;
    REQUIRE_EQ(p.lp.real.import_p256_key(scalar(4), attacker), Error::none);
    pa::Digest shared {}, hash {};
    REQUIRE_EQ(attacker->agree(offer.public_key, shared), Error::none);
    REQUIRE_EQ(
        pa::listener_transcript(p.lp.real, p.m1, p.m2, hash), Error::none);
    pa::KeySchedule attack(p.lp.real);
    REQUIRE_EQ(attack.start(shared, hash), Error::none);
    REQUIRE_EQ(
        attack.listener_confirmation(response.signature, response.confirmation),
        Error::none);
    std::size_t n = 0;
    REQUIRE_EQ(pa::encode_record(response, std::span {p.m2}.subspan(52), n),
        Error::none);
    pa::Record confirmation;
    REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, confirmation),
        Error::authentication_failure);
    REQUIRE_EQ(p.cp.verifications, 0U);
    REQUIRE_EQ(p.cp.derivations, 0U);
    REQUIRE(p.caller.failed());
}

TEST(peer_auth_runtime_directional_keys_and_authenticated_controls)
{
    for (unsigned length : {16U, 24U, 32U}) {
        Pair p;
        p.configure();
        p.offer(length);
        p.response();
        p.confirmation();
        REQUIRE_EQ(
            p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
        const CryptoConfiguration config {
            .passphrase = "runtime test passphrase",
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true};
        CryptoSession c(config, p.cp), l(config, p.lp);
        REQUIRE_EQ(c.start_peer_authentication(p.caller), Error::none);
        REQUIRE_EQ(l.start_peer_authentication(p.listener), Error::none);
        REQUIRE_EQ(c.key_length(), length);
        REQUIRE_EQ(c.start_peer_authentication(p.caller), Error::invalid_state);
        REQUIRE_EQ(c.sender_state(), CryptoState::securing);
        REQUIRE(!c.ready_to_send_data());
        REQUIRE(!l.ready_to_send_data());
        REQUIRE(!c.allows_plaintext_fallback());
        REQUIRE_EQ(c.continue_without_peer_key(CryptoState::no_secret),
            Error::invalid_state);
        REQUIRE(!equal(c.pending_key_material(), l.pending_key_material()));
        const auto c_pbkdf = p.cp.derivations, l_pbkdf = p.lp.derivations;
        for (bool caller : {true, false}) {
            auto& sender = caller ? c : l;
            auto& receiver = caller ? l : c;
            auto& auth = *sender.session_authentication();
            auto& peer = *receiver.session_authentication();
            std::array<std::byte, 256> wire {}, reply {};
            std::size_t n = 0, m = 0;
            std::span<const std::byte> material;
            REQUIRE_EQ(auth.seal(false, sender.pending_key_material(), wire, n),
                Error::none);
            const auto body = sender.pending_key_material();
            std::vector<std::byte> mac_input(28 + body.size());
            constexpr std::string_view label = "RWSRT-PEERAUTH-1";
            for (std::size_t i = 0; i < label.size(); ++i)
                mac_input[i] = std::byte(label[i]);
            mac_input[16] = std::byte {2}; // request domain
            mac_input[17] = std::byte(caller ? 1 : 2);
            mac_input[25] = std::byte {1}; // first request counter
            mac_input[26] = std::byte(body.size() >> 8);
            mac_input[27] = std::byte(body.size());
            std::copy(body.begin(), body.end(), mac_input.begin() + 28);
            pa::Digest expected;
            REQUIRE_EQ(p.cp.real.hmac_sha256(
                           p.caller.session_key(), mac_input, expected),
                Error::none);
            REQUIRE(equal(expected, std::span {wire}.first(n).last<32>()));
            REQUIRE(!auth.open(
                false, std::span {wire}.first(n), material)); // role reflection
            wire[n - 1] ^= std::byte {1};
            REQUIRE(!peer.open(false, std::span {wire}.first(n), material));
            wire[n - 1] ^= std::byte {1};
            REQUIRE(peer.open(false, std::span {wire}.first(n), material));
            REQUIRE(!receiver.needs_receive_key_derivation(material));
            REQUIRE_EQ(receiver.accept_key_material(material, true),
                Error::invalid_state);
            REQUIRE_EQ(
                receiver.accept_key_material(material, false), Error::none);
            REQUIRE_EQ(
                peer.seal(true, receiver.key_material_response(), reply, m),
                Error::none);
            REQUIRE(auth.open(true, std::span {reply}.first(m), material));
            REQUIRE_EQ(
                sender.acknowledge_key_material(material, false), Error::none);
            REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
            REQUIRE(sender.ready_to_send_data());
            DataHeader data {.sequence = SequenceNumber {1},
                .message_number = 1,
                .boundary = MessageBoundary::solo,
                .encryption_key = sender.active_sender_key()};
            std::array<std::byte, 3> plaintext {
                std::byte {7}, std::byte {8}, std::byte {9}};
            std::array<std::byte, 3> ciphertext {}, opened {};
            std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
            EncryptionKey key = EncryptionKey::none;
            REQUIRE_EQ(sender.seal(data, plaintext, ciphertext, tag, key),
                Error::none);
            REQUIRE_EQ(
                receiver.open(data, ciphertext, tag, opened), Error::none);
            REQUIRE_EQ(opened, plaintext);
            tag[0] ^= std::byte {1};
            REQUIRE(
                receiver.open(data, ciphertext, tag, opened) != Error::none);

            SessionAuthenticationParameters legacy;
            REQUIRE_EQ(
                auth.handshake_proof(caller, {}, legacy), Error::invalid_state);
            DataHeader header;
            std::array<std::byte, 3> parity {
                std::byte {1}, std::byte {2}, std::byte {3}};
            REQUIRE_EQ(auth.seal_fec(header, parity, wire, n), Error::none);
            REQUIRE(
                !auth.open_fec(header, std::span {wire}.first(n), material));
            REQUIRE(peer.open_fec(header, std::span {wire}.first(n), material));
            REQUIRE(equal(material, parity));
            REQUIRE(
                !peer.open_fec(header, std::span {wire}.first(n), material));
        }
        // A newly generated salt still uses the same directional KEK.
        CryptoSession fresh(config, p.cp);
        REQUIRE_EQ(fresh.start_peer_authentication(p.caller), Error::none);
        REQUIRE(!l.needs_receive_key_derivation(fresh.pending_key_material()));
        REQUIRE_EQ(l.accept_key_material(fresh.pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(p.cp.derivations, c_pbkdf);
        REQUIRE_EQ(p.lp.derivations, l_pbkdf);
    }
}

TEST(peer_auth_runtime_rejects_incomplete_and_incompatible_sessions)
{
    Pair p;
    const CryptoConfiguration config {.passphrase = "runtime test passphrase",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true};
    CryptoSession fresh(config);
    REQUIRE_EQ(fresh.start_peer_authentication(p.caller), Error::invalid_state);
    p.configure();
    p.offer();
    p.response();
    p.confirmation();
    CryptoSession legacy({.passphrase = "runtime test passphrase"});
    REQUIRE_EQ(
        legacy.start_peer_authentication(p.caller), Error::invalid_state);
    CryptoSession active(config);
    REQUIRE_EQ(active.start_initiator(), Error::none);
    REQUIRE_EQ(
        active.start_peer_authentication(p.caller), Error::invalid_state);
    CryptoSession session_auth(config);
    REQUIRE_EQ(session_auth.start_session_authentication(true), Error::none);
    REQUIRE_EQ(
        session_auth.start_peer_authentication(p.caller), Error::invalid_state);
    auto rendezvous = config;
    rendezvous.negotiation_context = CryptoNegotiationContext::rendezvous;
    CryptoSession simultaneous(rendezvous);
    REQUIRE_EQ(
        simultaneous.start_peer_authentication(p.caller), Error::invalid_state);
}

TEST(peer_auth_runtime_initialization_failure_is_terminal)
{
    Pair p;
    p.configure();
    p.offer();
    p.response();
    p.confirmation();
    CryptoSession c({.passphrase = "runtime test passphrase",
                        .mode = CryptoMode::aes_gcm,
                        .enable_aes_gcm = true},
        p.cp);
    p.cp.fail_at = p.cp.operations + 1; // initial runtime randomness
    REQUIRE_EQ(
        c.start_peer_authentication(p.caller), Error::cryptographic_failure);
    REQUIRE(c.session_authentication() == nullptr);
    REQUIRE(c.pending_key_material().empty());
    REQUIRE_EQ(c.start_peer_authentication(p.caller), Error::invalid_state);
    REQUIRE_EQ(c.start_initiator(), Error::cryptographic_failure);
    REQUIRE_EQ(c.continue_without_peer_key(CryptoState::no_secret),
        Error::invalid_state);
}

TEST(
    peer_auth_datagram_preserves_opaque_extensions_and_outer_header_independence)
{
    Pair p;
    p.configure();
    pa::Record record;
    REQUIRE_EQ(p.caller.prepare_offer(16, record), Error::none);
    p.m1 = packet(record);
    const std::array<std::byte, 8> opaque {std::byte {0x7e}, std::byte {0x01},
        std::byte {0}, std::byte {1}, std::byte {1}, std::byte {2},
        std::byte {3}, std::byte {4}};
    // An unknown record before PEERAUTH must keep its exact position and bytes.
    p.m1.insert(p.m1.begin() + handshake_size, opaque.begin(), opaque.end());
    auto roundtrip = [](const std::vector<std::byte>& payload) {
        std::array<std::byte, 1500> wire {};
        const auto encoded = encode_peer_authentication_datagram(
            payload, PacketTimestamp {99}, 456, wire);
        REQUIRE(encoded);
        auto decoded = decode_handshake_datagram(
            std::span {wire}.first(encoded.bytes_written));
        REQUIRE(decoded);
        REQUIRE_EQ(decoded.control.destination_socket_id, 456U);
        REQUIRE(
            equal(decoded.message.peer_authentication_payload.view(), payload));
        const auto copy = decoded.message;
        std::fill(wire.begin(), wire.end(), std::byte {0});
        REQUIRE(equal(
            copy.peer_authentication_payload.view(), payload)); // owned bytes
        const auto retry = encode_peer_authentication_datagram(
            copy.peer_authentication_payload.view(), PacketTimestamp {100}, 789,
            wire);
        REQUIRE(retry);
        REQUIRE(
            equal(std::span {wire}.subspan(packet_header_size, payload.size()),
                payload));
        return copy;
    };
    const auto offer = roundtrip(p.m1);
    REQUIRE(offer.has_unknown_extension);
    REQUIRE_EQ(p.caller.bind_offer(offer.peer_authentication_payload.view()),
        Error::none);
    REQUIRE_EQ(p.listener.prepare_response(
                   offer.peer_authentication_payload.view(), 16, record),
        Error::none);
    p.m2 = packet(record);
    p.m2.insert(p.m2.end(), opaque.begin(), opaque.end());
    REQUIRE_EQ(p.listener.seal_response(p.m2), Error::none);
    auto response = roundtrip(p.m2);
    REQUIRE_EQ(p.caller.prepare_confirmation(
                   response.peer_authentication_payload.view(), record),
        Error::none);
    p.m3 = packet(record);
    p.m3.insert(p.m3.end(), opaque.begin(), opaque.end());
    REQUIRE_EQ(p.caller.seal_confirmation(p.m3, passphrase()), Error::none);
    auto confirmation = roundtrip(p.m3);
    REQUIRE_EQ(
        p.listener.accept_confirmation(
            confirmation.peer_authentication_payload.view(), passphrase()),
        Error::none);
    REQUIRE(equal(p.caller.session_key(), p.listener.session_key()));
    HandshakeMachine machine({.role = ConnectionRole::listener});
    const auto actions = machine.receive(offer);
    REQUIRE_EQ(actions.size, 1U);
    REQUIRE_EQ(actions.values[0].kind, HandshakeActionKind::failed);
}

TEST(peer_auth_datagram_rejects_malformed_mixed_and_oversized_payloads)
{
    Pair p;
    p.configure();
    p.offer();
    auto reject = [](std::span<const std::byte> payload) {
        std::array<std::byte, 2048> wire {};
        const auto retry =
            encode_peer_authentication_datagram(payload, {}, 1, wire);
        REQUIRE(!retry);
        REQUIRE_EQ(retry.bytes_written, 0U);
        MutablePacketView packet;
        packet.kind = PacketKind::control;
        packet.control.type = ControlType::handshake;
        packet.payload = payload;
        REQUIRE(encode_packet(packet, wire));
        REQUIRE(!decode_handshake_datagram(
            std::span {wire}.first(packet_header_size + payload.size())));
    };
    for (std::size_t offset : {0U, 4U, 20U, 52U, 53U, 54U, 56U}) {
        auto damaged = p.m1;
        damaged[offset] ^= std::byte {0x80};
        reject(damaged);
    }
    auto missing_config = p.m1;
    missing_config[7] = std::byte {};
    reject(missing_config);
    auto duplicate = p.m1;
    duplicate.insert(
        duplicate.end(), p.m1.begin() + handshake_size, p.m1.end());
    reject(duplicate);
    auto mixed = p.m1;
    mixed.insert(mixed.end(),
        {std::byte {0x7f}, std::byte {0x10}, std::byte {0}, std::byte {0}});
    reject(mixed);
    auto oversized = p.m1;
    oversized.insert(oversized.end(),
        {std::byte {0x7e}, std::byte {1}, std::byte {1}, std::byte {0x40}});
    oversized.resize(oversized.size() + 1280);
    reject(oversized);
    std::array<std::byte, 8> tiny {};
    REQUIRE(!encode_peer_authentication_datagram(p.m1, {}, 1, tiny));
    for (std::size_t size = handshake_size + 1; size < p.m1.size(); ++size)
        reject(std::span {p.m1}.first(size));
}

TEST(peer_auth_datagram_encoder_rejects_inconsistent_actions)
{
    Pair p;
    p.configure();
    pa::Record record;
    REQUIRE_EQ(p.caller.prepare_offer(16, record), Error::none);
    HandshakeAction valid {.kind = HandshakeActionKind::send};
    valid.packet.extension_field = handshake_extension_flag_config;
    valid.packet.encryption_field = 2;
    valid.packet.request = HandshakeRequest::conclusion;
    valid.has_peer_authentication = true;
    REQUIRE_EQ(pa::encode_record(record, valid.peer_authentication.bytes,
                   valid.peer_authentication.size),
        Error::none);
    std::array<std::byte, 1500> wire {};
    REQUIRE(encode_handshake_datagram(valid, {}, 1, wire));
    for (unsigned test = 0; test < 8; ++test) {
        auto action = valid;
        switch (test) {
        case 0:
            action.has_session_authentication = true;
            break;
        case 1:
            action.has_key_material_extension = true;
            break;
        case 2:
            action.packet.extension_field = 0;
            break;
        case 3:
            action.packet.encryption_field = 4;
            break;
        case 4:
            action.packet.request = HandshakeRequest::agreement;
            break;
        case 5:
            action.packet.maximum_transmission_unit = 511;
            break;
        case 6:
            action.peer_authentication.size = 233;
            break;
        case 7:
            action.packet.version = handshake_version_4;
            break;
        }
        const auto encoded = encode_handshake_datagram(action, {}, 1, wire);
        REQUIRE(!encoded);
        REQUIRE_EQ(encoded.bytes_written, 0U);
    }
}

TEST(peer_auth_configuration_credentials_are_validated_and_copied_independently)
{
    PeerAuthenticationCredentials credentials;
    const auto pin = public_key(2);
    REQUIRE_EQ(credentials.set_identity(scalar(1)), Error::none);
    REQUIRE_EQ(credentials.set_trusted(pin), Error::none);
    REQUIRE(credentials.complete());
    REQUIRE(credentials.set_identity(scalar(0)) != Error::none);
    REQUIRE(
        credentials.set_identity(std::span<const std::byte> {}) != Error::none);
    std::array<std::byte, 64> invalid {};
    REQUIRE(credentials.set_trusted(invalid) != Error::none);
    REQUIRE(equal(credentials.trusted(), pin));
    REQUIRE(
        credentials.set_trusted(std::span<const std::byte> {}) != Error::none);
    std::vector<std::byte> pins;
    for (unsigned i = 0; i < 16; ++i)
        pins.insert(pins.end(), pin.begin(), pin.end());
    REQUIRE_EQ(credentials.set_trusted(pins), Error::none);
    pins.insert(pins.end(), pin.begin(), pin.end());
    REQUIRE(credentials.set_trusted(pins) != Error::none);
    auto copy = credentials;
    PeerAuthenticationCredentials assigned;
    REQUIRE_EQ(assigned.set_identity(scalar(3)), Error::none);
    assigned = credentials;
    credentials.clear();
    REQUIRE(!credentials.complete());
    REQUIRE(credentials.trusted().empty());
    for (auto* saved : {&copy, &assigned}) {
        REQUIRE_EQ(
            saved->set_trusted(saved->trusted().subspan(64, 64)), Error::none);
        pa::Exchange exchange(default_crypto_provider(), true);
        REQUIRE_EQ(saved->configure(exchange), Error::none);
        pa::Record record;
        REQUIRE_EQ(exchange.prepare_offer(16, record), Error::none);
        pa::Digest expected;
        REQUIRE_EQ(default_crypto_provider().sha256(public_key(1), expected),
            Error::none);
        REQUIRE_EQ(record.key_identifier, expected);
    }
}

TEST(peer_auth_configuration_dependency_order_and_missing_credentials)
{
    (void)public_key(1); // skip backends without P-256
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::peer_authentication_policy, 1),
        Error::invalid_state);
    REQUIRE_EQ(
        options.set_passphrase("configuration test passphrase"), Error::none);
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::session_authentication, 1), Error::none);
    REQUIRE_EQ(options.set(SocketOption::peer_authentication_policy, 2),
        Error::invalid_state);
    REQUIRE_EQ(
        options.set(SocketOption::peer_authentication_policy, 1), Error::none);
    pa::Exchange missing(default_crypto_provider(), true);
    REQUIRE_EQ(
        options.configure_peer_authentication(missing), Error::invalid_state);
    REQUIRE_EQ(options.set_peer_authentication_key(scalar(1)), Error::none);
    REQUIRE_EQ(
        options.set_peer_authentication_trusted(public_key(2)), Error::none);
    auto copied = options;
    options.clear_peer_authentication();
    REQUIRE_EQ(copied.configure_peer_authentication(missing), Error::none);
    for (auto [option, value] :
        {std::pair {SocketOption::enforced_encryption, 0},
            {SocketOption::crypto_mode, 0}, {SocketOption::crypto_mode, 1},
            {SocketOption::maximum_segment_size, 511},
            {SocketOption::rendezvous, 1},
            {SocketOption::experimental_acp1, 1}}) {
        REQUIRE_EQ(copied.set(option, value), Error::invalid_state);
        auto reverse = copied;
        REQUIRE_EQ(reverse.set(SocketOption::peer_authentication_policy, 0),
            Error::none);
        if (reverse.set(option, value) == Error::none)
            REQUIRE_EQ(reverse.set(SocketOption::peer_authentication_policy, 1),
                Error::invalid_state);
    }
    // Setting order between SESSIONAUTH, PASSPHRASE, and MODE is deferred to
    // atomic setup validation so callers and listener callbacks can switch to
    // PASSWORDLESS in either order while HYBRID_PSK still rejects missing
    // prerequisites.
    {
        auto no_session_auth = copied;
        REQUIRE_EQ(no_session_auth.set(SocketOption::session_authentication, 0),
            Error::none);
        REQUIRE_EQ(
            no_session_auth.validate_peer_authentication_setup(false, false),
            Error::invalid_state);
        pa::Exchange rejected(default_crypto_provider(), true);
        REQUIRE_EQ(no_session_auth.configure_peer_authentication(rejected),
            Error::invalid_state);
    }
    {
        auto empty_passphrase = copied;
        REQUIRE_EQ(empty_passphrase.set_passphrase({}), Error::none);
        REQUIRE_EQ(
            empty_passphrase.validate_peer_authentication_setup(false, false),
            Error::invalid_state);
        pa::Exchange rejected(default_crypto_provider(), true);
        REQUIRE_EQ(empty_passphrase.configure_peer_authentication(rejected),
            Error::invalid_state);
        REQUIRE_EQ(empty_passphrase.set(SocketOption::peer_authentication_mode,
                       ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS),
            Error::none);
        REQUIRE_EQ(
            empty_passphrase.validate_peer_authentication_setup(false, false),
            Error::none);
        REQUIRE_EQ(
            empty_passphrase.set(SocketOption::session_authentication, 0),
            Error::none);
        REQUIRE_EQ(
            empty_passphrase.validate_peer_authentication_setup(false, false),
            Error::none);
    }
    copied.clear_peer_authentication();
    REQUIRE_EQ(copied.set_passphrase({}), Error::none);
    REQUIRE(!copied.encryption_enabled());
}

TEST(peer_auth_socket_options_and_close_erase_credentials)
{
    const auto pin = public_key(2);
    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        ~Cleanup()
        {
            (void)srt_cleanup();
        }
    } cleanup;
    const auto socket = srt_create_socket();
    auto retained = compat::SocketRegistry::instance().find(socket);
    REQUIRE(retained != nullptr);
    REQUIRE(socket != SRT_INVALID_SOCK);
    struct Close {
        SRTSOCKET id;
        ~Close()
        {
            (void)srt_close(id);
        }
    } close {socket};
    const std::int32_t required = 1, off = 0, gcm = 2;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        SRT_ERROR);
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_PASSPHRASE, "configuration passphrase", 24),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH, &required,
                   sizeof(required)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_ROBOTWEAX_PEERAUTH_KEY, scalar(1).data(), 32),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED, pin.data(), 64),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        0);
    std::array<std::byte, 64> returned {};
    int size = 64;
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_ROBOTWEAX_PEERAUTH_KEY, returned.data(), &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   returned.data(), &size),
        0);
    REQUIRE_EQ(returned, pin);
    REQUIRE_EQ(size, 64);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_GROUPCONNECT, &required, sizeof(required)),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                   &required, sizeof(required)),
        SRT_ERROR);
    const char mcast_group[] = "239.0.0.1:9000";
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_MCAST_GROUP, mcast_group,
                   static_cast<int>(sizeof(mcast_group) - 1)),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_GROUPCONNECT, &off, sizeof(off)), 0);
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &off, sizeof(off)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_GROUPCONNECT, &required, sizeof(required)),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_GROUPCONNECT, &off, sizeof(off)), 0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(socket, reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)),
        0);

    REQUIRE_EQ(srt_listen(socket, 8), 0);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE(!retained->native_options.peer_authentication_required());
    REQUIRE(retained->native_options.peer_authentication_trusted().empty());
    REQUIRE(!retained->native_options.encryption_enabled());
    pa::Exchange erased(default_crypto_provider(), true);
    REQUIRE_EQ(retained->native_options.configure_peer_authentication(erased),
        Error::invalid_state);
}

TEST(peer_auth_group_policy_cannot_be_enabled_through_option_template)
{
    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        ~Cleanup()
        {
            (void)srt_cleanup();
        }
    } cleanup;
    const auto group = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(group != SRT_INVALID_SOCK);
    const auto multicast = srt_create_group(ROBOTWEAX_SRT_GTYPE_MULTICAST);
    REQUIRE(multicast != SRT_INVALID_SOCK);
    struct Close {
        SRTSOCKET id;
        SRTSOCKET second;
        ~Close()
        {
            (void)srt_close(id);
            (void)srt_close(second);
        }
    } close {group, multicast};
    const int required = 1, gcm = 2;
    REQUIRE_EQ(
        srt_setsockflag(group, SRTO_PASSPHRASE, "configuration passphrase", 24),
        0);
    REQUIRE_EQ(srt_setsockflag(group, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_SESSIONAUTH, &required,
                   sizeof(required)),
        0);
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                   &required, sizeof(required)),
        SRT_ERROR);
    REQUIRE_EQ(srt_setsockflag(
                   multicast, SRTO_PASSPHRASE, "configuration passphrase", 24),
        0);
    REQUIRE_EQ(
        srt_setsockflag(multicast, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(srt_setsockflag(multicast, SRTO_ROBOTWEAX_SESSIONAUTH, &required,
                   sizeof(required)),
        0);
    REQUIRE_EQ(srt_setsockflag(multicast, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        SRT_ERROR);
}

namespace {
struct AdmissionPair {
    TrackingProvider cp, lp;
    pa::Admission caller {cp, true}, listener {lp, false};
    pa::Admission::Time now {};
    pa::Admission::Time deadline = now + std::chrono::seconds {1};
    std::vector<std::byte> m1, m2, m3;
    void configure(bool wrong_password = false)
    {
        for (bool calling : {true, false}) {
            SocketOptions options;
            REQUIRE_EQ(options.set_passphrase(calling && wrong_password
                               ? "different test passphrase"
                               : "admission test passphrase"),
                Error::none);
            REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
            REQUIRE_EQ(options.set(SocketOption::session_authentication, 1),
                Error::none);
            REQUIRE_EQ(
                options.set_peer_authentication_key(scalar(calling ? 1 : 2)),
                Error::none);
            REQUIRE_EQ(options.set_peer_authentication_trusted(
                           public_key(calling ? 2 : 1)),
                Error::none);
            REQUIRE_EQ(options.set(SocketOption::peer_authentication_policy, 1),
                Error::none);
            REQUIRE_EQ(
                (calling ? caller : listener).configure(options, deadline, now),
                Error::none);
        } // The coordinator must own every borrowed configuration byte now.
    }
    void offer(unsigned length = 16)
    {
        pa::Record record;
        REQUIRE_EQ(caller.prepare_offer(length, record, now), Error::none);
        m1 = packet(record);
        REQUIRE_EQ(caller.bind_offer(m1, now), Error::none);
    }
    void response()
    {
        pa::Record record;
        REQUIRE_EQ(listener.prepare_response(m1, 16, record, now), Error::none);
        m2 = packet(record);
        REQUIRE_EQ(listener.seal_response(m2, now), Error::none);
    }
    void confirmation()
    {
        pa::Record record;
        REQUIRE_EQ(caller.prepare_confirmation(m2, record, now), Error::none);
        m3 = packet(record);
        REQUIRE_EQ(caller.seal_confirmation(m3, now), Error::none);
    }
    void proofs(unsigned length = 16)
    {
        configure();
        offer(length);
        response();
        confirmation();
        REQUIRE_EQ(listener.accept_confirmation(m3, now), Error::none);
    }
    void confirm_direction(bool calling)
    {
        auto& sender = calling ? caller : listener;
        auto& receiver = calling ? listener : caller;
        std::array<std::byte, 256> request {}, retry {}, response {},
            duplicate {};
        std::size_t n = 0, m = 0, r = 0, d = 0;
        REQUIRE_EQ(sender.key_request(request, n, now), Error::none);
        REQUIRE(n > authenticated_key_overhead);
        REQUIRE_EQ(sender.key_request(retry, r, now), Error::none);
        REQUIRE(
            equal(std::span {request}.first(n), std::span {retry}.first(r)));
        REQUIRE_EQ(receiver.accept_key_control(
                       false, std::span {request}.first(n), response, m, now),
            Error::none);
        REQUIRE_EQ(receiver.accept_key_control(
                       false, std::span {request}.first(n), duplicate, d, now),
            Error::none);
        REQUIRE(equal(
            std::span {response}.first(m), std::span {duplicate}.first(d)));
        REQUIRE_EQ(sender.accept_key_control(
                       true, std::span {response}.first(m), {}, r, now),
            Error::none);
        REQUIRE_EQ(r, 0U);
    }
};
}

TEST(peer_auth_admission_publishes_only_after_both_runtime_directions_confirm)
{
    for (unsigned length : {16U, 24U, 32U}) {
        for (bool listener_first : {false, true}) {
            AdmissionPair p;
            p.configure();
            p.offer(length);
            p.response();
            p.confirmation();
            REQUIRE(!p.caller.ready_to_publish(p.now));
            REQUIRE(!p.caller.release_crypto(p.now));
            REQUIRE(p.caller.peer_public_key(p.now).empty());
            REQUIRE(!p.listener.release_crypto(p.now));
            REQUIRE_EQ(
                p.listener.accept_confirmation(p.m3, p.now), Error::none);
            REQUIRE_EQ(p.cp.handles, 0U);
            REQUIRE_EQ(p.lp.handles, 0U);
            const auto c_derivations = p.cp.derivations,
                       l_derivations = p.lp.derivations;
            p.confirm_direction(!listener_first);
            REQUIRE(!p.caller.ready_to_publish(p.now));
            REQUIRE(!p.listener.ready_to_publish(p.now));
            p.confirm_direction(listener_first);
            REQUIRE(p.caller.ready_to_publish(p.now));
            REQUIRE(p.listener.ready_to_publish(p.now));
            REQUIRE(equal(p.caller.peer_public_key(p.now), public_key(2)));
            REQUIRE(equal(p.listener.peer_public_key(p.now), public_key(1)));
            REQUIRE_EQ(p.cp.derivations, c_derivations);
            REQUIRE_EQ(p.lp.derivations, l_derivations);
            auto caller = p.caller.release_crypto(p.now);
            auto listener = p.listener.release_crypto(p.now);
            REQUIRE(caller && listener);
            REQUIRE(!p.caller.release_crypto(p.now));
            REQUIRE(!p.listener.release_crypto(p.now));
            REQUIRE_EQ(caller->key_length(), length);
            REQUIRE(
                equal(p.caller.cached(pa::Message::confirmation, p.now), p.m3));
            p.caller.abort();
            p.listener.abort(); // transferred keys survive owner cleanup
            DataHeader header {.sequence = SequenceNumber {1},
                .message_number = 1,
                .boundary = MessageBoundary::solo,
                .encryption_key = caller->active_sender_key()};
            std::array<std::byte, 3> plaintext {
                std::byte {1}, std::byte {2}, std::byte {3}};
            std::array<std::byte, 3> ciphertext {}, opened {};
            std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
            EncryptionKey key = EncryptionKey::none;
            REQUIRE_EQ(caller->seal(header, plaintext, ciphertext, tag, key),
                Error::none);
            REQUIRE_EQ(
                listener->open(header, ciphertext, tag, opened), Error::none);
            REQUIRE_EQ(opened, plaintext);
        }
    }
}

TEST(peer_auth_admission_loss_retries_and_invalid_envelopes_do_not_publish)
{
    AdmissionPair p;
    p.configure();
    p.offer();
    p.response();
    p.confirmation();
    // The first M3 was lost. Its exact cached retry completes the listener proof.
    REQUIRE_EQ(p.listener.accept_confirmation(
                   p.caller.cached(pa::Message::confirmation, p.now), p.now),
        Error::none);
    const auto derivations = p.lp.derivations;
    REQUIRE_EQ(p.listener.accept_confirmation(p.m3, p.now), Error::none);
    REQUIRE_EQ(p.lp.derivations, derivations);
    auto changed = p.m3;
    changed.back() ^= std::byte {1};
    REQUIRE_EQ(
        p.listener.accept_confirmation(changed, p.now), Error::invalid_state);
    std::array<std::byte, 256> request {}, response {};
    std::size_t n = 0, m = 0;
    REQUIRE_EQ(p.caller.key_request(request, n, p.now), Error::none);
    REQUIRE_EQ(p.caller.accept_key_control(
                   false, std::span {request}.first(n), response, m, p.now),
        Error::authentication_failure);
    REQUIRE_EQ(p.listener.accept_key_control(
                   false, std::span {request}.first(n), {}, m, p.now),
        Error::buffer_too_small);
    for (std::size_t i = 0; i < n; ++i) {
        request[i] ^= std::byte {1};
        REQUIRE_EQ(p.listener.accept_key_control(
                       false, std::span {request}.first(n), response, m, p.now),
            Error::authentication_failure);
        REQUIRE(!p.listener.ready_to_publish(p.now));
        request[i] ^= std::byte {1};
    }
    AdmissionPair other;
    other.proofs();
    REQUIRE_EQ(other.listener.accept_key_control(
                   false, std::span {request}.first(n), response, m, other.now),
        Error::authentication_failure);
    p.confirm_direction(true);
    p.confirm_direction(false);
    REQUIRE(p.caller.ready_to_publish(p.now));
    REQUIRE(p.listener.ready_to_publish(p.now));
}

TEST(peer_auth_admission_timeout_and_cancel_erase_each_pending_stage)
{
    for (unsigned stage = 0; stage < 6; ++stage) {
        for (bool cancel : {true, false}) {
            AdmissionPair p;
            p.configure();
            if (stage >= 1)
                p.offer();
            if (stage >= 2)
                p.response();
            if (stage >= 3)
                p.confirmation();
            if (stage >= 4)
                REQUIRE_EQ(
                    p.listener.accept_confirmation(p.m3, p.now), Error::none);
            if (stage >= 5) {
                p.confirm_direction(true);
                p.confirm_direction(false);
            }
            if (cancel) {
                p.caller.abort();
                p.listener.abort();
            } else {
                REQUIRE(p.caller.expire(p.deadline));
                REQUIRE(p.listener.expire(p.deadline));
            }
            REQUIRE(p.caller.failed());
            REQUIRE(p.listener.failed());
            REQUIRE(!p.caller.release_crypto(p.now));
            REQUIRE(!p.listener.release_crypto(p.now));
            REQUIRE_EQ(p.cp.handles, 0U);
            REQUIRE_EQ(p.lp.handles, 0U);
            REQUIRE(p.caller.cached(pa::Message::confirmation, p.now).empty());
            REQUIRE(p.listener.cached(pa::Message::response, p.now).empty());
        }
    }
}

TEST(
    peer_auth_admission_wrong_password_and_invalid_signature_budget_fail_closed)
{
    AdmissionPair wrong;
    wrong.configure(true);
    wrong.offer();
    wrong.response();
    wrong.confirmation();
    REQUIRE_EQ(wrong.listener.accept_confirmation(wrong.m3, wrong.now),
        Error::authentication_failure);
    REQUIRE(wrong.listener.failed());
    REQUIRE(!wrong.caller.ready_to_publish(wrong.now));
    REQUIRE(!wrong.caller.release_crypto(wrong.now));
    REQUIRE(wrong.caller.expire(wrong.deadline));
    AdmissionPair p;
    p.configure();
    p.offer();
    p.response();
    p.confirmation();
    p.m3[60] ^= std::byte {1};
    for (unsigned i = 0; i < 4; ++i) {
        REQUIRE_EQ(p.listener.accept_confirmation(p.m3, p.now),
            Error::authentication_failure);
        REQUIRE_EQ(p.listener.failed(), i == 3);
        REQUIRE_EQ(p.lp.derivations, 0U);
        REQUIRE(!p.listener.release_crypto(p.now));
    }
    REQUIRE_EQ(p.lp.handles, 0U);
}

TEST(peer_auth_admission_authenticated_invalid_key_material_aborts)
{
    AdmissionPair p;
    p.proofs();
    p.confirm_direction(true);
    p.confirm_direction(false);
    auto caller = p.caller.release_crypto(p.now);
    REQUIRE(caller != nullptr);
    std::array<std::byte, 3> invalid {
        std::byte {1}, std::byte {2}, std::byte {3}};
    std::array<std::byte, 256> request {}, response {};
    std::size_t n = 0, m = 0;
    REQUIRE_EQ(
        caller->session_authentication()->seal(false, invalid, request, n),
        Error::none);
    REQUIRE(p.listener.accept_key_control(
                false, std::span {request}.first(n), response, m, p.now)
        != Error::none);
    REQUIRE(p.listener.failed());
    REQUIRE(!p.listener.release_crypto(p.now));
}

TEST(
    peer_auth_listen_callback_sees_only_claimed_identity_after_cookie_validation)
{
    for (bool choose_required : {false, true}) {
        const auto pin = public_key(2);
        REQUIRE_EQ(srt_startup(), 0);
        struct Cleanup {
            ~Cleanup()
            {
                (void)srt_cleanup();
            }
        } cleanup;
        const auto listener = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        struct Close {
            SRTSOCKET id;
            ~Close()
            {
                (void)srt_close(id);
            }
        } close {listener};
        struct Offered {
            std::array<std::byte, 32> identifier {};
            std::atomic<bool> called {false};
            bool valid = false;
            bool choose_required = false;
            std::array<std::byte, 64> pin {};
            std::shared_ptr<compat::SocketRecord> child;
        } offered;
        offered.choose_required = choose_required;
        offered.pin = public_key(1);
        auto callback = +[](void* opaque, SRTSOCKET child, int, const sockaddr*,
                             const char*) -> int {
            auto& seen = *static_cast<Offered*>(opaque);
            int size = 31;
            const bool short_rejected =
                srt_getsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_OFFERED,
                    seen.identifier.data(), &size)
                == SRT_ERROR;
            size = 32;
            seen.valid = short_rejected
                && srt_getsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_OFFERED,
                       seen.identifier.data(), &size)
                    == 0
                && size == 32;
            std::array<std::byte, 64> authenticated {};
            size = 64;
            seen.valid = seen.valid
                && srt_getsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       authenticated.data(), &size)
                    == SRT_ERROR;
            seen.child = compat::SocketRegistry::instance().find(child);
            if (seen.choose_required) {
                const int enabled = 1, gcm = 2;
                std::array<std::byte, 32> identity {};
                identity.back() = std::byte {2};
                seen.valid = seen.valid
                    && srt_setsockflag(child, SRTO_PASSPHRASE,
                           "callback test passphrase", 24)
                        == 0
                    && srt_setsockflag(
                           child, SRTO_CRYPTOMODE, &gcm, sizeof(gcm))
                        == 0
                    && srt_setsockflag(child, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &enabled, sizeof(enabled))
                        == 0
                    && srt_setsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                           identity.data(), 32)
                        == 0
                    && srt_setsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                           seen.pin.data(), 64)
                        == 0
                    && srt_setsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                           &enabled, sizeof(enabled))
                        == 0;
            }
            seen.called.store(true);
            return seen.choose_required && seen.valid ? 0 : -1;
        };
        REQUIRE_EQ(srt_listen_callback(listener, callback, &offered), 0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener, 8), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        const auto destination = IpEndpoint::loopback(ntohs(address.sin_port));
        UdpSocket udp;
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
        HandshakeMachine machine({.role = ConnectionRole::caller,
            .local_socket_id = 123,
            .initial_sequence = SequenceNumber {1},
            .encryption_field = 2});
        const auto induction = machine.start();
        std::array<std::byte, 1500> wire {};
        const auto initial =
            encode_handshake_datagram(induction.values[0], {}, 0, wire);
        REQUIRE(initial);
        REQUIRE(udp.send_to(
            std::span {wire}.first(initial.bytes_written), destination));
        REQUIRE(udp.wait_readable(1000).ready);
        const auto received = udp.receive_from(wire);
        REQUIRE(received);
        const auto response = decode_handshake_datagram(
            std::span {wire}.first(received.bytes_transferred));
        REQUIRE(response);
        REQUIRE(!offered.called.load());
        auto actions = machine.receive(response.message);
        auto action = actions.values[0];
        REQUIRE_EQ(action.kind, HandshakeActionKind::send);
        pa::Exchange exchange(default_crypto_provider(), true);
        REQUIRE_EQ(
            exchange.configure(scalar(1), pin, {}, pa::flag_acp1_controls),
            Error::none);
        pa::Record record;
        REQUIRE_EQ(exchange.prepare_offer(16, record), Error::none);
        action.has_peer_authentication = true;
        action.packet.extension_field |= handshake_extension_flag_config;
        REQUIRE_EQ(pa::encode_record(record, action.peer_authentication.bytes,
                       action.peer_authentication.size),
            Error::none);
        const auto encoded = encode_handshake_datagram(
            action, {}, response.message.packet.socket_id, wire);
        REQUIRE(encoded);
        REQUIRE(udp.send_to(
            std::span {wire}.first(encoded.bytes_written), destination));
        REQUIRE(udp.wait_readable(1000).ready);
        const auto rejected = udp.receive_from(wire);
        REQUIRE(rejected);
        const auto rejection = decode_handshake_datagram(
            std::span {wire}.first(rejected.bytes_transferred));
        REQUIRE(rejection);
        if (choose_required) {
            REQUIRE_EQ(
                rejection.message.packet.request, HandshakeRequest::conclusion);
            REQUIRE(rejection.message.has_peer_authentication);
            std::lock_guard lock(offered.child->mutex);
            REQUIRE_EQ(offered.child->state, SRTS_CONNECTING);
            REQUIRE(!offered.child->has_authenticated_peer);
        }
        REQUIRE(offered.called.load());
        REQUIRE(offered.valid);
        REQUIRE_EQ(offered.identifier, record.key_identifier);
        REQUIRE(offered.child != nullptr);
        {
            std::lock_guard lock(offered.child->mutex);
            REQUIRE(!offered.child->has_incoming_peer_authentication);
            REQUIRE(!offered.child->listen_callback_active);
        }
    }
}

TEST(peer_auth_admission_enforces_deadlines_on_entry_and_runtime_import_failure)
{
    AdmissionPair p;
    p.configure();
    p.offer();
    p.response();
    pa::Record record;
    REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, record, p.deadline),
        Error::invalid_state);
    REQUIRE(p.caller.failed());
    REQUIRE_EQ(p.cp.handles, 0U);
    AdmissionPair ready;
    ready.proofs();
    ready.confirm_direction(true);
    ready.confirm_direction(false);
    REQUIRE(!ready.caller.release_crypto(ready.deadline));
    REQUIRE(ready.caller.failed());
    REQUIRE(ready.caller.peer_public_key(ready.now).empty());
    // Fault the runtime's first random draw after a successfully signed M3.
    AdmissionPair failed;
    failed.configure();
    failed.offer();
    failed.response();
    REQUIRE_EQ(
        failed.caller.prepare_confirmation(failed.m2, record, failed.now),
        Error::none);
    auto m3 = packet(record);
    // Use a successful run to count the sealing/import operations, then fail
    // each operation in that transition on a fresh exchange.
    const auto before = failed.cp.operations;
    REQUIRE_EQ(failed.caller.seal_confirmation(m3, failed.now), Error::none);
    const auto count = failed.cp.operations - before;
    for (unsigned operation = 1; operation <= count; ++operation) {
        AdmissionPair faulted;
        faulted.configure();
        faulted.offer();
        faulted.response();
        REQUIRE_EQ(faulted.caller.prepare_confirmation(
                       faulted.m2, record, faulted.now),
            Error::none);
        auto payload = packet(record);
        faulted.cp.fail_at = faulted.cp.operations + operation;
        REQUIRE(faulted.caller.seal_confirmation(payload, faulted.now)
            != Error::none);
        REQUIRE(faulted.caller.failed());
        REQUIRE_EQ(faulted.cp.handles, 0U);
        REQUIRE(!faulted.caller.release_crypto(faulted.now));
        REQUIRE(faulted.caller.cached(pa::Message::confirmation, faulted.now)
                .empty());
    }
}

namespace {
using PeerHandshake = compat::PeerAuthenticationHandshake;
SocketOptions peer_handshake_options(bool caller, unsigned length = 16)
{
    SocketOptions options;
    REQUIRE_EQ(
        options.set_passphrase("packet adapter test passphrase"), Error::none);
    REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::session_authentication, 1), Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::encryption_key_length, length), Error::none);
    REQUIRE_EQ(options.set_peer_authentication_key(scalar(caller ? 1 : 2)),
        Error::none);
    REQUIRE_EQ(
        options.set_peer_authentication_trusted(public_key(caller ? 2 : 1)),
        Error::none);
    REQUIRE_EQ(
        options.set(SocketOption::peer_authentication_policy, 1), Error::none);
    return options;
}
HandshakeMachine::Configuration peer_handshake_configuration(
    bool caller, const SocketOptions& options)
{
    HandshakeMachine::Configuration configuration;
    configuration.role =
        caller ? ConnectionRole::caller : ConnectionRole::listener;
    configuration.local_socket_id = caller ? 123 : 456;
    configuration.initial_sequence = SequenceNumber {1};
    configuration.extension_parameters = options.handshake_parameters();
    configuration.minimum_peer_srt_version = 0x010000;
    configuration.cookie_generator = +[](const Handshake&, void*) noexcept {
        return 0x12345678U;
    };
    return configuration;
}
struct PacketAdmissionPair {
    SocketOptions co, lo;
    TrackingProvider cp, lp;
    PeerHandshake caller, listener;
    PeerHandshake::Time now {};
    PeerHandshake::Time deadline = now + std::chrono::seconds {5};
    PeerHandshake::Result offer, response, confirmation, listener_keys;
    explicit PacketAdmissionPair(
        unsigned caller_length = 16, unsigned listener_length = 16)
        : co(peer_handshake_options(true, caller_length))
        , lo(peer_handshake_options(false, listener_length))
        , caller(peer_handshake_configuration(true, co), co, cp)
        , listener(peer_handshake_configuration(false, lo), lo, lp)
    {
    }
    void discovery()
    {
        REQUIRE(!listener.start(now, deadline).failed);
        auto initial = caller.start(now, deadline);
        REQUIRE_EQ(initial.size, 1U);
        auto cookie = listener.receive(initial.outgoing[0].view(), now);
        REQUIRE_EQ(cookie.size, 1U);
        REQUIRE_EQ(cp.operations, 0U);
        REQUIRE_EQ(lp.operations, 0U);
        offer = caller.receive(cookie.outgoing[0].view(), now);
        REQUIRE(!offer.failed);
        REQUIRE_EQ(offer.size, 1U);
        REQUIRE_EQ(lp.operations, 0U);
    }
    void proofs()
    {
        discovery();
        response = listener.receive(offer.outgoing[0].view(), now);
        REQUIRE(!response.failed);
        REQUIRE_EQ(response.size, 1U);
        REQUIRE(listener.transport(now) == nullptr);
        REQUIRE(!listener.ready(now));
        REQUIRE(!listener.release_crypto(now));
        confirmation = caller.receive(response.outgoing[0].view(), now);
        REQUIRE(!confirmation.failed);
        REQUIRE_EQ(confirmation.size, 2U);
        REQUIRE(caller.transport(now) == nullptr);
        REQUIRE(!caller.ready(now));
        REQUIRE(!caller.release_crypto(now));
        listener_keys = listener.receive(confirmation.outgoing[0].view(), now);
        REQUIRE(!listener_keys.failed);
        REQUIRE_EQ(listener_keys.size, 1U);
    }
    void confirm_keys()
    {
        auto listener_ack =
            listener.receive(confirmation.outgoing[1].view(), now);
        REQUIRE(!listener_ack.failed);
        REQUIRE_EQ(listener_ack.size, 1U);
        auto caller_ack = caller.receive(listener_keys.outgoing[0].view(), now);
        REQUIRE(!caller_ack.failed);
        REQUIRE_EQ(caller_ack.size, 1U);
        REQUIRE(!caller.ready(now));
        REQUIRE(!listener.ready(now));
        REQUIRE(caller.receive(listener_ack.outgoing[0].view(), now).ready);
        REQUIRE(listener.receive(caller_ack.outgoing[0].view(), now).ready);
    }
};
}

TEST(peer_auth_transport_adapter_negotiates_and_gates_publication)
{
    for (unsigned length : {0U, 16U, 24U, 32U}) {
        PacketAdmissionPair p(length, 24);
        p.proofs();
        p.confirm_keys();
        REQUIRE(p.caller.transport(p.now) != nullptr);
        REQUIRE(p.listener.transport(p.now) != nullptr);
        REQUIRE_EQ(
            p.caller.transport(p.now)->state(), HandshakeState::connected);
        REQUIRE_EQ(p.caller.peer_socket_id(), 456U);
        REQUIRE_EQ(p.listener.peer_socket_id(), 123U);
        REQUIRE(equal(p.caller.peer_public_key(p.now), public_key(2)));
        REQUIRE(equal(p.listener.peer_public_key(p.now), public_key(1)));
        auto caller = p.caller.release_crypto(p.now),
             listener = p.listener.release_crypto(p.now);
        REQUIRE(caller && listener);
        REQUIRE_EQ(caller->key_length(), length == 0 ? 24U : length);
        REQUIRE_EQ(listener->key_length(), caller->key_length());
        REQUIRE(!p.caller.release_crypto(p.now));
        DataHeader header {.sequence = SequenceNumber {1},
            .message_number = 1,
            .boundary = MessageBoundary::solo,
            .encryption_key = caller->active_sender_key()};
        std::array<std::byte, 1> plain {std::byte {42}}, cipher {}, opened {};
        std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
        EncryptionKey key;
        REQUIRE_EQ(caller->seal(header, plain, cipher, tag, key), Error::none);
        REQUIRE_EQ(listener->open(header, cipher, tag, opened), Error::none);
        REQUIRE_EQ(opened, plain);
    }
}

TEST(peer_auth_transport_adapter_retries_lost_proofs_and_reordered_key_controls)
{
    PacketAdmissionPair p;
    p.discovery();
    p.response = p.listener.receive(p.offer.outgoing[0].view(), p.now);
    REQUIRE_EQ(p.response.size, 1U); // drop first response
    const auto operations = p.lp.operations;
    auto retry = p.caller.retry(p.now + std::chrono::milliseconds {10});
    REQUIRE_EQ(retry.size, 1U);
    REQUIRE(equal(retry.outgoing[0].view().subspan(packet_header_size),
        p.offer.outgoing[0].view().subspan(packet_header_size)));
    auto response = p.listener.receive(retry.outgoing[0].view(), p.now);
    REQUIRE_EQ(response.size, 1U);
    REQUIRE_EQ(p.lp.operations, operations);
    REQUIRE(equal(response.outgoing[0].view().subspan(packet_header_size),
        p.response.outgoing[0].view().subspan(packet_header_size)));
    p.confirmation = p.caller.receive(response.outgoing[0].view(), p.now);
    REQUIRE_EQ(p.confirmation.size, 2U);
    auto reordered =
        p.listener.receive(p.confirmation.outgoing[1].view(), p.now);
    REQUIRE(!reordered.failed);
    REQUIRE_EQ(reordered.size, 0U);
    auto caller_retry = p.caller.retry(p.now + std::chrono::milliseconds {20});
    REQUIRE_EQ(caller_retry.size, 2U);
    p.listener_keys =
        p.listener.receive(caller_retry.outgoing[0].view(), p.now);
    REQUIRE_EQ(p.listener_keys.size, 1U);
    p.confirm_keys();
}

TEST(peer_auth_transport_adapter_rejects_downgrade_and_bad_cookie_before_crypto)
{
    PacketAdmissionPair p;
    p.discovery();
    auto bad_cookie = p.offer.outgoing[0];
    bad_cookie.bytes[packet_header_size + 28] ^= std::byte {1};
    auto rejected = p.listener.receive(bad_cookie.view(), p.now);
    REQUIRE(!rejected.ready);
    REQUIRE_EQ(p.lp.operations, 0U);
    PacketAdmissionPair stripped;
    stripped.discovery();
    const auto decoded =
        decode_handshake_datagram(stripped.offer.outgoing[0].view());
    REQUIRE(decoded);
    HandshakeAction action {.kind = HandshakeActionKind::send,
        .packet = decoded.message.packet,
        .has_handshake_extension = true,
        .extension_type = HandshakeExtensionType::handshake_request,
        .extension_parameters = decoded.message.extension_parameters};
    std::array<std::byte, 1500> bytes {};
    const auto encoded = encode_handshake_datagram(action, {}, 456, bytes);
    REQUIRE(encoded);
    REQUIRE(stripped.listener
            .receive(
                std::span {bytes}.first(encoded.bytes_written), stripped.now)
            .failed);
    REQUIRE_EQ(stripped.lp.operations, 0U);
}

TEST(
    peer_auth_transport_adapter_rejects_wrong_routes_and_unauthenticated_runtime_keys)
{
    PacketAdmissionPair p;
    p.proofs();
    auto wrong_route = p.confirmation.outgoing[1];
    wrong_route.bytes[15] ^= std::byte {1};
    auto result = p.listener.receive(wrong_route.view(), p.now);
    REQUIRE(result.error != Error::none);
    REQUIRE(!result.failed);
    REQUIRE(!result.ready);
    auto invalid_tag = p.confirmation.outgoing[1];
    invalid_tag.bytes[invalid_tag.size - 1] ^= std::byte {1};
    result = p.listener.receive(invalid_tag.view(), p.now);
    REQUIRE_EQ(result.error, Error::authentication_failure);
    REQUIRE(!result.failed);
    auto legacy = p.confirmation.outgoing[1];
    legacy.bytes[2] = std::byte {};
    legacy.bytes[3] = std::byte {3};
    result = p.listener.receive(legacy.view(), p.now);
    REQUIRE(result.error != Error::none);
    REQUIRE(!result.failed);
    p.confirm_keys();
}

TEST(peer_auth_transport_adapter_deadline_and_m3_transport_binding)
{
    PacketAdmissionPair p;
    p.discovery();
    p.response = p.listener.receive(p.offer.outgoing[0].view(), p.now);
    p.confirmation = p.caller.receive(p.response.outgoing[0].view(), p.now);
    REQUIRE_EQ(p.confirmation.size, 2U);
    auto changed = p.confirmation.outgoing[0];
    changed.bytes[packet_header_size + 12] ^= std::byte {1}; // MSS
    // An M3 whose header differs from M1 is unauthenticated: it is dropped
    // without public-key work and without ending the pending attempt.
    const auto verifications = p.lp.verifications;
    for (unsigned i = 0; i < 8; ++i) {
        const auto dropped = p.listener.receive(changed.view(), p.now);
        REQUIRE(dropped.error != Error::none);
        REQUIRE(!dropped.failed);
        REQUIRE_EQ(dropped.size, 0U);
    }
    REQUIRE_EQ(p.lp.verifications, verifications);
    REQUIRE_EQ(p.lp.derivations, 0U);
    p.listener_keys =
        p.listener.receive(p.confirmation.outgoing[0].view(), p.now);
    REQUIRE(!p.listener_keys.failed);
    REQUIRE_EQ(p.listener_keys.size, 1U);
    REQUIRE_EQ(p.lp.derivations, 1U);
    p.confirm_keys();
    PacketAdmissionPair expired;
    expired.discovery();
    REQUIRE(expired.listener.retry(expired.deadline).failed);
    REQUIRE_EQ(expired.lp.handles, 0U);
    REQUIRE(p.caller.retry(p.deadline).failed);
    REQUIRE_EQ(p.cp.handles, 0U);
    REQUIRE(!p.caller.release_crypto(p.now));
}

TEST(peer_auth_transport_adapter_pending_child_drops_unauthenticated_flights)
{
    PacketAdmissionPair p;
    p.discovery();
    p.response = p.listener.receive(p.offer.outgoing[0].view(), p.now);
    REQUIRE_EQ(p.response.size, 1U);
    p.confirmation = p.caller.receive(p.response.outgoing[0].view(), p.now);
    REQUIRE_EQ(p.confirmation.size, 2U);
    // A conclusion from the caller's socket without the proof record must not
    // end the child that already answered M1.
    const auto decoded = decode_handshake_datagram(p.offer.outgoing[0].view());
    REQUIRE(decoded);
    HandshakeAction action {.kind = HandshakeActionKind::send,
        .packet = decoded.message.packet,
        .has_handshake_extension = true,
        .extension_type = HandshakeExtensionType::handshake_request,
        .extension_parameters = decoded.message.extension_parameters};
    std::array<std::byte, 1500> bytes {};
    const auto encoded = encode_handshake_datagram(action, {}, 456, bytes);
    REQUIRE(encoded);
    const auto operations = p.lp.operations;
    for (unsigned i = 0; i < 8; ++i) {
        const auto dropped = p.listener.receive(
            std::span {bytes}.first(encoded.bytes_written), p.now);
        REQUIRE_EQ(dropped.error, Error::authentication_failure);
        REQUIRE(!dropped.failed);
        REQUIRE_EQ(dropped.size, 0U);
    }
    REQUIRE_EQ(p.lp.operations, operations);
    p.listener_keys =
        p.listener.receive(p.confirmation.outgoing[0].view(), p.now);
    REQUIRE(!p.listener_keys.failed);
    REQUIRE_EQ(p.listener_keys.size, 1U);
    p.confirm_keys();
    // The same flight still fails a caller that is waiting for M2: a reply
    // without the record is the listener declining peer authentication.
    PacketAdmissionPair declined;
    declined.discovery();
    const auto reply = encode_handshake_datagram(action, {}, 123, bytes);
    REQUIRE(reply);
    REQUIRE(declined.caller
            .receive(std::span {bytes}.first(reply.bytes_written), declined.now)
            .failed);
}

TEST(peer_auth_transport_adapter_reports_explicit_listener_rejection)
{
    for (const bool after_response : {false, true}) {
        PacketAdmissionPair p;
        p.discovery();
        if (after_response) {
            p.response = p.listener.receive(p.offer.outgoing[0].view(), p.now);
            p.confirmation =
                p.caller.receive(p.response.outgoing[0].view(), p.now);
            REQUIRE_EQ(p.confirmation.size, 2U);
        }
        const auto decoded =
            decode_handshake_datagram(p.offer.outgoing[0].view());
        REQUIRE(decoded);
        HandshakeAction action {.kind = HandshakeActionKind::send,
            .packet = decoded.message.packet};
        action.packet.extension_field = 0;
        action.packet.request = static_cast<HandshakeRequest>(1'000 + 1403);
        std::array<std::byte, 1500> bytes {};
        const auto encoded = encode_handshake_datagram(action, {}, 123, bytes);
        REQUIRE(encoded);
        const auto rejected = p.caller.receive(
            std::span {bytes}.first(encoded.bytes_written), p.now);
        REQUIRE(rejected.failed);
        REQUIRE_EQ(rejected.rejection_reason, 1403);
        REQUIRE_EQ(p.cp.handles, 0U);
        // The same datagram does not end a pending listener child and never
        // carries a reason there.
        if (after_response) {
            const auto readdressed =
                encode_handshake_datagram(action, {}, 456, bytes);
            REQUIRE(readdressed);
            const auto dropped = p.listener.receive(
                std::span {bytes}.first(readdressed.bytes_written), p.now);
            REQUIRE(!dropped.failed);
            REQUIRE_EQ(dropped.rejection_reason, -1);
        }
    }
}

TEST(peer_auth_transport_adapter_rejects_unpinned_identifier_without_crypto)
{
    auto co = peer_handshake_options(true), lo = peer_handshake_options(false);
    REQUIRE_EQ(lo.set_peer_authentication_trusted(public_key(3)), Error::none);
    TrackingProvider cp, lp;
    PeerHandshake caller(peer_handshake_configuration(true, co), co, cp);
    PeerHandshake listener(peer_handshake_configuration(false, lo), lo, lp);
    const PeerHandshake::Time now {};
    const auto deadline = now + std::chrono::seconds {5};
    REQUIRE(!listener.start(now, deadline).failed);
    auto initial = caller.start(now, deadline);
    auto cookie = listener.receive(initial.outgoing[0].view(), now);
    auto offer = caller.receive(cookie.outgoing[0].view(), now);
    REQUIRE_EQ(offer.size, 1U);
    const auto rejected = listener.receive(offer.outgoing[0].view(), now);
    REQUIRE(rejected.failed);
    REQUIRE_EQ(rejected.size, 0U);
    // No identity import, pin validation, hashing or ephemeral work.
    REQUIRE_EQ(lp.operations, 0U);
    REQUIRE_EQ(lp.handles, 0U);
}

TEST(peer_auth_exchange_prevalidated_pins_skip_per_attempt_validation)
{
    PeerAuthenticationCredentials credentials;
    std::vector<std::byte> pins;
    for (unsigned i = 2; i < 18; ++i) {
        const auto key = public_key(i);
        pins.insert(pins.end(), key.begin(), key.end());
    }
    REQUIRE_EQ(credentials.set_identity(scalar(1)), Error::none);
    REQUIRE_EQ(credentials.set_trusted(pins), Error::none);
    pa::Digest identifier {};
    REQUIRE_EQ(default_crypto_provider().sha256(public_key(17), identifier),
        Error::none);
    REQUIRE(credentials.trusts(identifier));
    REQUIRE_EQ(default_crypto_provider().sha256(public_key(18), identifier),
        Error::none);
    REQUIRE(!credentials.trusts(identifier));
    TrackingProvider validating, prevalidated;
    pa::Exchange slow(validating, true), fast(prevalidated, true);
    REQUIRE_EQ(slow.configure(scalar(1), pins), Error::none);
    REQUIRE_EQ(credentials.configure(fast), Error::none);
    // Sixteen validations and sixteen hashes are no longer paid per attempt.
    REQUIRE_EQ(validating.operations, prevalidated.operations + 32U);
    pa::Record record;
    REQUIRE_EQ(fast.prepare_offer(16, record), Error::none);
    pa::Exchange mismatched(prevalidated, true);
    const std::array<pa::Digest, 2> wrong_count {};
    REQUIRE_EQ(mismatched.configure(scalar(1), pins, wrong_count),
        Error::invalid_key_material);
    // Forgetting the scalar keeps the pinned set but ends signing ability.
    credentials.forget_identity();
    REQUIRE(!credentials.complete());
    REQUIRE(equal(credentials.trusted(), pins));
    pa::Exchange forgotten(default_crypto_provider(), true);
    REQUIRE_EQ(credentials.configure(forgotten), Error::invalid_state);
}

TEST(peer_auth_exchange_unverified_confirmations_share_one_allowance)
{
    Pair p;
    p.configure();
    p.offer(16);
    p.response();
    p.confirmation();
    // Wrong key length in both header and record: structurally valid, never
    // signed. It consumes the allowance exactly like an invalid signature.
    auto resized = p.m3;
    resized[5] = std::byte {4};
    resized[57] = std::byte {32};
    auto forged = p.m3;
    forged[60] ^= std::byte {1};
    for (const auto* bad : {&resized, &forged, &resized}) {
        REQUIRE(
            p.listener.accept_confirmation(*bad, passphrase()) != Error::none);
        REQUIRE(!p.listener.failed());
        REQUIRE_EQ(p.lp.derivations, 0U);
    }
    Pair exhausted;
    exhausted.configure();
    exhausted.offer(16);
    exhausted.response();
    exhausted.confirmation();
    resized = exhausted.m3;
    resized[5] = std::byte {4};
    resized[57] = std::byte {32};
    for (unsigned i = 0; i < 4; ++i) {
        REQUIRE(exhausted.listener.accept_confirmation(resized, passphrase())
            != Error::none);
        REQUIRE_EQ(exhausted.listener.failed(), i == 3);
    }
    REQUIRE_EQ(exhausted.lp.handles, 0U);
    REQUIRE_EQ(p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
    REQUIRE(p.listener.ready_for_key_exchange());
}

TEST(
    peer_auth_transport_adapter_accepts_stateless_cookie_admission_on_child_route)
{
    auto co = peer_handshake_options(true, 0),
         lo = peer_handshake_options(false, 24);
    TrackingProvider cp, lp;
    PeerHandshake caller(peer_handshake_configuration(true, co), co, cp);
    const PeerHandshake::Time now {};
    const auto deadline = now + std::chrono::seconds {5};
    auto initial = caller.start(now, deadline);
    REQUIRE_EQ(initial.size, 1U);
    compat::StatelessListenerHandshakeRouter router(
        {.listener_socket_id = 999, .cookie_secret = {std::byte {42}}});
    const auto peer = IpEndpoint::loopback(40000);
    const auto decoded_initial =
        decode_handshake_datagram(initial.outgoing[0].view());
    REQUIRE(decoded_initial);
    auto induction = router.route(decoded_initial.message, peer, 7);
    REQUIRE_EQ(induction.kind,
        compat::ListenerHandshakeRouteKind::send_induction_response);
    std::array<std::byte, 1500> wire {};
    const auto encoded =
        encode_handshake_datagram(induction.response, {}, 123, wire);
    REQUIRE(encoded);
    auto offer =
        caller.receive(std::span {wire}.first(encoded.bytes_written), now);
    REQUIRE_EQ(offer.size, 1U);
    const auto decoded_offer =
        decode_handshake_datagram(offer.outgoing[0].view());
    REQUIRE(decoded_offer);
    auto route = router.route(decoded_offer.message, peer, 7);
    REQUIRE_EQ(
        route.kind, compat::ListenerHandshakeRouteKind::admit_conclusion);
    compat::ListenerHandshakeAdmission admitted {
        .initial = {.message = route.reconstructed_induction, .peer = peer},
        .conclusion = {.message = decoded_offer.message,
            .control = decoded_offer.control,
            .peer = peer},
        .protocol = route.protocol,
        .validated_cookie = route.validated_cookie};
    auto configuration = peer_handshake_configuration(false, lo);
    configuration.cookie_generator =
        +[](const Handshake&, void* cookie) noexcept {
            return *static_cast<std::uint32_t*>(cookie);
        };
    configuration.cookie_context = &route.validated_cookie;
    PeerHandshake listener(configuration, lo, lp);
    auto response = listener.start_admitted_listener(admitted, now, deadline);
    REQUIRE(!response.failed);
    REQUIRE_EQ(response.size, 1U);
    auto confirmation = caller.receive(response.outgoing[0].view(), now);
    REQUIRE(!confirmation.failed);
    REQUIRE_EQ(confirmation.size, 2U);
    REQUIRE_EQ(
        caller.peer_socket_id(), 456U); // child, not stateless listener 999
    auto keys = listener.receive(confirmation.outgoing[0].view(), now);
    REQUIRE_EQ(keys.size, 1U);
    auto caller_ack = caller.receive(keys.outgoing[0].view(), now);
    auto listener_ack = listener.receive(confirmation.outgoing[1].view(), now);
    REQUIRE_EQ(caller_ack.size, 1U);
    REQUIRE_EQ(listener_ack.size, 1U);
    REQUIRE(caller.receive(listener_ack.outgoing[0].view(), now).ready);
    REQUIRE(listener.receive(caller_ack.outgoing[0].view(), now).ready);
    REQUIRE(caller.release_crypto(now) != nullptr);
    REQUIRE(listener.release_crypto(now) != nullptr);
    TrackingProvider rejected_provider;
    PeerHandshake rejected(configuration, lo, rejected_provider);
    admitted.validated_cookie ^= 1;
    REQUIRE(rejected.start_admitted_listener(admitted, now, deadline).failed);
    REQUIRE_EQ(rejected_provider.operations, 0U);
}

TEST(peer_auth_transport_adapter_listener_bounds_the_wait_for_the_proof)
{
    // Returns the listener after it answered the caller's claim, and the
    // caller's confirmation flight.
    struct Exchange {
        SocketOptions co = peer_handshake_options(true, 0),
                      lo = peer_handshake_options(false, 24);
        TrackingProvider cp, lp;
        PeerHandshake caller {peer_handshake_configuration(true, co), co, cp};
        compat::StatelessListenerHandshakeRouter router {
            {.listener_socket_id = 999, .cookie_secret = {std::byte {42}}}};
        compat::ListenerHandshakeRoute route;
        std::unique_ptr<PeerHandshake> listener;
        PeerHandshake::Result confirmation;
        const PeerHandshake::Time now {};
        const PeerHandshake::Time deadline = now + std::chrono::seconds {5};

        Exchange()
        {
            auto initial = caller.start(now, deadline);
            REQUIRE_EQ(initial.size, 1U);
            const auto peer = IpEndpoint::loopback(40000);
            const auto decoded_initial =
                decode_handshake_datagram(initial.outgoing[0].view());
            REQUIRE(decoded_initial);
            auto induction = router.route(decoded_initial.message, peer, 7);
            std::array<std::byte, 1500> wire {};
            const auto encoded =
                encode_handshake_datagram(induction.response, {}, 123, wire);
            REQUIRE(encoded);
            auto offer = caller.receive(
                std::span {wire}.first(encoded.bytes_written), now);
            REQUIRE_EQ(offer.size, 1U);
            const auto decoded_offer =
                decode_handshake_datagram(offer.outgoing[0].view());
            REQUIRE(decoded_offer);
            route = router.route(decoded_offer.message, peer, 7);
            REQUIRE_EQ(route.kind,
                compat::ListenerHandshakeRouteKind::admit_conclusion);
            compat::ListenerHandshakeAdmission admitted {
                .initial = {.message = route.reconstructed_induction,
                    .peer = peer},
                .conclusion = {.message = decoded_offer.message,
                    .control = decoded_offer.control,
                    .peer = peer},
                .protocol = route.protocol,
                .validated_cookie = route.validated_cookie};
            auto configuration = peer_handshake_configuration(false, lo);
            configuration.cookie_generator =
                +[](const Handshake&, void* cookie) noexcept {
                    return *static_cast<std::uint32_t*>(cookie);
                };
            configuration.cookie_context = &route.validated_cookie;
            listener = std::make_unique<PeerHandshake>(configuration, lo, lp);
            auto response =
                listener->start_admitted_listener(admitted, now, deadline);
            REQUIRE(!response.failed);
            REQUIRE_EQ(response.size, 1U);
            confirmation = caller.receive(response.outgoing[0].view(), now);
            REQUIRE(!confirmation.failed);
            REQUIRE_EQ(confirmation.size, 2U);
        }
    };
    using std::chrono::milliseconds;
    // Half the connection timeout, kept between one and three seconds.
    REQUIRE_EQ(PeerHandshake::listener_proof_wait(milliseconds {500}),
        milliseconds {1000});
    REQUIRE_EQ(PeerHandshake::listener_proof_wait(milliseconds {3000}),
        milliseconds {1500});
    REQUIRE_EQ(PeerHandshake::listener_proof_wait(milliseconds {5000}),
        milliseconds {2500});
    REQUIRE_EQ(PeerHandshake::listener_proof_wait(milliseconds {30000}),
        milliseconds {3000});
    // The exchanges below run with a connection timeout of five seconds.
    const auto wait = PeerHandshake::listener_proof_wait(milliseconds {5000});

    // A caller that stays silent releases the listener at the proof wait, long
    // before the connection deadline.
    Exchange silent;
    REQUIRE(!silent.listener
            ->retry(silent.now + wait - std::chrono::milliseconds {1})
            .failed);
    REQUIRE(silent.listener->retry(silent.now + wait).failed);
    REQUIRE_EQ(silent.lp.handles, 0U);

    // A proof that arrives after the wait is refused as well.
    Exchange late;
    REQUIRE(late.listener
            ->receive(late.confirmation.outgoing[0].view(), late.now + wait)
            .failed);

    // Once the proof is verified, the overall deadline applies again.
    Exchange proven;
    const auto before = proven.now + wait - std::chrono::milliseconds {1};
    REQUIRE_EQ(
        proven.listener->receive(proven.confirmation.outgoing[0].view(), before)
            .size,
        1U);
    REQUIRE(!proven.listener->retry(proven.now + wait + milliseconds {1500})
            .failed);
    REQUIRE(proven.listener->retry(proven.deadline).failed);

    // A caller whose proof came too late starts again and succeeds: the
    // listener keeps nothing from the failed attempt.
    Exchange again;
    REQUIRE_EQ(
        again.listener->receive(again.confirmation.outgoing[0].view(), before)
            .size,
        1U);
}

TEST(peer_auth_transport_adapter_retry_budget_cleans_pending_secrets)
{
    auto options = peer_handshake_options(true);
    auto configuration = peer_handshake_configuration(true, options);
    configuration.maximum_retries = 1;
    TrackingProvider provider;
    PeerHandshake caller(configuration, options, provider);
    const PeerHandshake::Time now {};
    auto first = caller.start(now, now + std::chrono::seconds {5});
    REQUIRE_EQ(first.size, 1U);
    REQUIRE(!caller.retry(now).failed);
    REQUIRE(caller.retry(now).failed);
    REQUIRE(caller.transport(now) == nullptr);
    REQUIRE(!caller.release_crypto(now));
    REQUIRE_EQ(provider.handles, 0U);
}

TEST(peer_auth_transport_adapter_recovers_lost_runtime_ack_after_peer_is_ready)
{
    PacketAdmissionPair p;
    p.proofs();
    auto lost = p.listener.receive(p.confirmation.outgoing[1].view(), p.now);
    REQUIRE_EQ(lost.size, 1U); // drop caller's key acknowledgement
    auto caller_ack =
        p.caller.receive(p.listener_keys.outgoing[0].view(), p.now);
    REQUIRE_EQ(caller_ack.size, 1U);
    REQUIRE(p.listener.receive(caller_ack.outgoing[0].view(), p.now).ready);
    REQUIRE(!p.caller.ready(p.now));
    REQUIRE(!p.caller.release_crypto(p.now));
    const auto derivations = p.lp.derivations;
    auto retry = p.caller.retry(p.now + std::chrono::milliseconds {50});
    REQUIRE_EQ(retry.size, 2U);
    auto repeated_confirmation =
        p.listener.receive(retry.outgoing[0].view(), p.now);
    REQUIRE(!repeated_confirmation.failed);
    auto ack = p.listener.receive(retry.outgoing[1].view(), p.now);
    REQUIRE_EQ(ack.size, 1U);
    REQUIRE(p.caller.receive(ack.outgoing[0].view(), p.now).ready);
    REQUIRE_EQ(p.lp.derivations, derivations);
}

TEST(peer_auth_public_listener_waits_for_both_keys_and_retains_early_data)
{
    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        ~Cleanup()
        {
            (void)srt_cleanup();
        }
    } cleanup;
    const auto listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    struct Close {
        SRTSOCKET id;
        ~Close()
        {
            (void)srt_close(id);
        }
    } close {listener};
    const int enabled = 1, gcm = 2, key_length = 16, timeout = 2000;
    const bool asynchronous = false;
    constexpr std::string_view password = "packet adapter test passphrase";
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_PASSPHRASE, password.data(), password.size()),
        0);
    REQUIRE_EQ(
        srt_setsockflag(listener, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_PBKEYLEN, &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled,
                   sizeof(enabled)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &enabled, sizeof(enabled)),
        0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)),
        0);
    REQUIRE_EQ(srt_listen(listener, 8), SRT_ERROR); // incomplete credentials
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_ROBOTWEAX_PEERAUTH_KEY, scalar(2).data(), 32),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   public_key(1).data(), 64),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_RCVSYN, &asynchronous, sizeof(asynchronous)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(listener, SRTO_RCVTIMEO, &timeout, sizeof(timeout)), 0);
    REQUIRE_EQ(srt_listen(listener, 8), 0);
    int size = sizeof(address);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size),
        0);
    const auto destination = IpEndpoint::loopback(ntohs(address.sin_port));
    UdpSocket udp;
    REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
    auto options = peer_handshake_options(true);
    PeerHandshake caller(peer_handshake_configuration(true, options), options);
    const auto now = std::chrono::steady_clock::now();
    const auto deadline = now + std::chrono::seconds {5};
    auto initial = caller.start(now, deadline);
    REQUIRE_EQ(initial.size, 1U);
    REQUIRE(udp.send_to(initial.outgoing[0].view(), destination));
    PeerHandshake::Datagram held_ack;
    std::array<std::byte, 1500> wire {};
    while (!caller.ready(std::chrono::steady_clock::now())) {
        REQUIRE(std::chrono::steady_clock::now() < deadline);
        REQUIRE(udp.wait_readable(1000).ready);
        const auto received = udp.receive_from(wire);
        REQUIRE(received);
        auto result =
            caller.receive(std::span {wire}.first(received.bytes_transferred),
                std::chrono::steady_clock::now());
        REQUIRE(!result.failed);
        for (std::size_t i = 0; i < result.size; ++i) {
            bool wrapped = false;
            const auto packet =
                inspect_control_packet(result.outgoing[i].view(), &wrapped);
            REQUIRE(packet.has_value());
            if (packet->control.type == ControlType::user_defined
                && packet->control.subtype == 0x7f04) {
                REQUIRE(wrapped);
                held_ack = result.outgoing[i];
            } else {
                if (packet->control.type == ControlType::user_defined
                    && packet->control.subtype == 0x7f03)
                    REQUIRE(wrapped);
                REQUIRE(udp.send_to(result.outgoing[i].view(), destination));
            }
        }
    }
    REQUIRE(held_ack.size != 0);
    REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    auto crypto = caller.release_crypto(std::chrono::steady_clock::now());
    REQUIRE(crypto != nullptr);
    DataHeader header {.sequence = SequenceNumber {1},
        .message_number = 1,
        .boundary = MessageBoundary::solo,
        .encryption_key = crypto->active_sender_key(),
        .destination_socket_id = caller.peer_socket_id()};
    const std::array<std::byte, 3> plain {
        std::byte {7}, std::byte {8}, std::byte {9}};
    std::array<std::byte, 3 + srt_gcm_authentication_tag_size>
        protected_data {};
    EncryptionKey selected {};
    REQUIRE_EQ(
        crypto->seal(header, plain, std::span {protected_data}.first<3>(),
            std::span {protected_data}.subspan<3>(), selected),
        Error::none);
    const auto encoded = encode_packet(
        {.kind = PacketKind::data, .data = header, .payload = protected_data},
        wire);
    REQUIRE(encoded);
    wire[encoded.bytes_written - 1] ^= std::byte {1};
    REQUIRE(udp.send_to(
        std::span {wire}.first(encoded.bytes_written), destination));
    wire[encoded.bytes_written - 1] ^= std::byte {1};
    REQUIRE(udp.send_to(
        std::span {wire}.first(encoded.bytes_written), destination));
    REQUIRE(udp.send_to(held_ack.view(), destination));
    // Restore blocking accept only after proving no child was published early.
    const bool synchronous = true;
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_RCVSYN, &synchronous, sizeof(synchronous)),
        0);
    const auto child = srt_accept(listener, nullptr, nullptr);
    REQUIRE(child != SRT_INVALID_SOCK);
    Close close_child {child};
    std::array<std::byte, 64> authenticated {};
    size = authenticated.size();
    REQUIRE_EQ(srt_getsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                   authenticated.data(), &size),
        0);
    REQUIRE_EQ(authenticated, public_key(1));
    REQUIRE_EQ(
        srt_setsockflag(child, SRTO_RCVSYN, &synchronous, sizeof(synchronous)),
        0);
    std::array<char, 1500> received {};
    REQUIRE_EQ(srt_recvmsg(child, received.data(), received.size()), 3);
    REQUIRE(std::equal(plain.begin(), plain.end(),
        reinterpret_cast<const std::byte*>(received.data())));
    SRT_TRACEBSTATS stats {};
    REQUIRE_EQ(srt_bstats(child, &stats, 0), 0);
    REQUIRE_EQ(stats.pktRcvUndecryptTotal, 1);
    REQUIRE_EQ(srt_sendmsg(child, "reply", 5, -1, 0), 5);
    bool got_reply = false;
    while (!got_reply && std::chrono::steady_clock::now() < deadline) {
        REQUIRE(udp.wait_readable(1000).ready);
        const auto datagram = udp.receive_from(wire);
        REQUIRE(datagram);
        const auto packet =
            decode_packet(std::span {wire}.first(datagram.bytes_transferred));
        REQUIRE(packet);
        if (packet.packet.kind != PacketKind::data)
            continue;
        REQUIRE_EQ(
            packet.packet.payload.size(), 5 + srt_gcm_authentication_tag_size);
        std::array<std::byte, 5> reply {};
        REQUIRE_EQ(
            crypto->open(packet.packet.data, packet.packet.payload.first<5>(),
                packet.packet.payload.subspan<5>(), reply),
            Error::none);
        REQUIRE(std::equal(reply.begin(), reply.end(),
            reinterpret_cast<const std::byte*>("reply")));
        got_reply = true;
    }
    REQUIRE(got_reply);
    const auto retained = compat::SocketRegistry::instance().find(child);
    REQUIRE(retained != nullptr);
    REQUIRE_EQ(srt_close(child), 0);
    std::lock_guard lock(retained->mutex);
    REQUIRE(!retained->has_authenticated_peer);
    REQUIRE(std::all_of(retained->authenticated_peer.begin(),
        retained->authenticated_peer.end(), [](std::byte b) {
            return b == std::byte {};
        }));
}

namespace {
// A public listener that requires peer authentication, and callers driven by
// hand over UDP so that a test decides when, or whether, the proof is sent.
struct ProofWaitListener {
    using Clock = std::chrono::steady_clock;
    using milliseconds = std::chrono::milliseconds;
    enum class Outcome { proof_withheld, completed, unanswered, rejected };
    struct Cleanup {
        Cleanup()
        {
            REQUIRE_EQ(srt_startup(), 0);
        }
        ~Cleanup()
        {
            (void)srt_cleanup();
        }
    } cleanup;
    SRTSOCKET listener = SRT_INVALID_SOCK;
    std::vector<SRTSOCKET> children;
    IpEndpoint destination {};
    // The listener runs with the default connection timeout.
    static constexpr milliseconds connection_timeout {3000};
    static constexpr milliseconds wait =
        PeerHandshake::listener_proof_wait(connection_timeout);
    // The wait is checked on the listener's 250 ms retry tick. Everything
    // below is far from the connection timeout, which is what a held slot
    // cost before.
    static constexpr milliseconds bound = wait + milliseconds {1000};

    ProofWaitListener()
    {
        listener = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        const int enabled = 1, gcm = 2, key_length = 16, timeout = 8000;
        constexpr std::string_view password = "packet adapter test passphrase";
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE, password.data(),
                       password.size()),
            0);
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_PBKEYLEN, &key_length,
                       sizeof(key_length)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_SESSIONAUTH,
                       &enabled, sizeof(enabled)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &enabled, sizeof(enabled)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       scalar(2).data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       public_key(1).data(), 64),
            0);
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
            0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener, 8), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        destination = IpEndpoint::loopback(ntohs(address.sin_port));
    }
    ~ProofWaitListener()
    {
        for (const auto child : children)
            (void)srt_close(child);
        (void)srt_close(listener);
    }
    // Drives one caller. It answers the listener's proof after `proof_delay`,
    // or never when `complete` is false. `patience` bounds the whole attempt.
    Outcome attempt(UdpSocket& udp, bool complete, milliseconds patience,
        milliseconds proof_delay = milliseconds {0})
    {
        std::array<std::byte, 1500> wire {};
        // A reused socket still holds the listener's answers to an earlier
        // attempt: repeated proofs and the final rejection.
        while (udp.wait_readable(0).ready)
            REQUIRE(udp.receive_from(wire));
        auto options = peer_handshake_options(true);
        auto caller_config = peer_handshake_configuration(true, options);
        caller_config.maximum_retries = static_cast<std::uint32_t>(
            std::max<long long>(1, patience.count() / 250 + 2));
        PeerHandshake caller(caller_config, options);
        const auto started = Clock::now();
        const auto deadline = started + patience;
        auto initial = caller.start(started, deadline);
        REQUIRE_EQ(initial.size, 1U);
        REQUIRE(udp.send_to(initial.outgoing[0].view(), destination));
        bool proof_sent = false;
        while (!caller.ready(Clock::now())) {
            const auto left = std::chrono::duration_cast<milliseconds>(
                deadline - Clock::now());
            if (left.count() <= 0)
                return Outcome::unanswered;
            const auto wait_ms = std::min<long long>(left.count(), 250);
            if (!udp.wait_readable(static_cast<int>(wait_ms)).ready) {
                const auto retried = caller.retry(Clock::now());
                if (retried.failed)
                    return Outcome::rejected;
                for (std::size_t i = 0; i < retried.size; ++i)
                    REQUIRE(
                        udp.send_to(retried.outgoing[i].view(), destination));
                continue;
            }
            const auto received = udp.receive_from(wire);
            REQUIRE(received);
            auto result = caller.receive(
                std::span {wire}.first(received.bytes_transferred),
                Clock::now());
            if (result.failed)
                return Outcome::rejected;
            // Two flights answer the listener's proof: the caller's own proof
            // and its key request. The listener repeats its proof meanwhile;
            // the caller answers those repeats with nothing new.
            if (result.size == 2U && !proof_sent) {
                if (!complete)
                    return Outcome::proof_withheld;
                std::this_thread::sleep_for(proof_delay);
                proof_sent = true;
            }
            for (std::size_t i = 0; i < result.size; ++i)
                REQUIRE(udp.send_to(result.outgoing[i].view(), destination));
        }
        return Outcome::completed;
    }
    void accept_one()
    {
        const auto child = srt_accept(listener, nullptr, nullptr);
        REQUIRE(child != SRT_INVALID_SOCK);
        children.push_back(child);
    }
    [[nodiscard]] static milliseconds since(Clock::time_point start)
    {
        return std::chrono::duration_cast<milliseconds>(Clock::now() - start);
    }
};
}

TEST(
    peer_auth_public_listener_admits_an_honest_caller_while_a_silent_claim_waits)
{
    ProofWaitListener test;
    using Outcome = ProofWaitListener::Outcome;
    using std::chrono::milliseconds;
    UdpSocket silent, honest;
    REQUIRE_EQ(silent.bind(IpEndpoint::loopback(0)), Error::none);
    REQUIRE_EQ(honest.bind(IpEndpoint::loopback(0)), Error::none);
    // A cookie-valid caller names the pinned key and never proves it.
    REQUIRE(test.attempt(silent, false, milliseconds {1000})
        == Outcome::proof_withheld);
    const auto held = ProofWaitListener::Clock::now();
    // The honest caller arrives while that claim holds a pending setup entry.
    // With the bounded parallel pending-setup table (#476), it enters a second
    // slot and completes immediately without waiting for the silent claim's
    // proof wait to expire.
    REQUIRE(
        test.attempt(honest, true, milliseconds {6000}) == Outcome::completed);
    const auto waited = ProofWaitListener::since(held);
    REQUIRE(waited < ProofWaitListener::bound);
    REQUIRE(ProofWaitListener::bound < ProofWaitListener::connection_timeout);
    REQUIRE(waited < milliseconds {800});
    test.accept_one();
}

TEST(
    peer_auth_public_listener_bounds_each_repeated_silent_claim_from_one_source)
{
    ProofWaitListener test;
    using Outcome = ProofWaitListener::Outcome;
    using std::chrono::milliseconds;
    // One source repeats silent claims; each time an honest caller arriving
    // behind it is admitted within the proof-wait bound, even when the
    // per-source cap of two pending setups is reached.
    for (unsigned round = 0; round < 3; ++round) {
        UdpSocket silent;
        REQUIRE_EQ(silent.bind(IpEndpoint::loopback(0)), Error::none);
        const auto silent_outcome =
            test.attempt(silent, false, milliseconds {3000});
        REQUIRE(silent_outcome == Outcome::proof_withheld
            || silent_outcome == Outcome::unanswered);
        const auto held = ProofWaitListener::Clock::now();
        UdpSocket honest;
        REQUIRE_EQ(honest.bind(IpEndpoint::loopback(0)), Error::none);
        REQUIRE(test.attempt(honest, true, milliseconds {6000})
            == Outcome::completed);
        REQUIRE(ProofWaitListener::since(held) < ProofWaitListener::bound);
        test.accept_one();
    }
}

TEST(
    peer_auth_public_listener_takes_a_proof_inside_the_wait_and_lets_a_late_caller_retry)
{
    ProofWaitListener test;
    using Outcome = ProofWaitListener::Outcome;
    using std::chrono::milliseconds;
    // A proof that arrives shortly before the wait ends is accepted.
    UdpSocket slow;
    REQUIRE_EQ(slow.bind(IpEndpoint::loopback(0)), Error::none);
    REQUIRE(test.attempt(slow, true, milliseconds {6000},
                ProofWaitListener::wait - milliseconds {400})
        == Outcome::completed);
    test.accept_one();
    // A proof that arrives after the wait is too late. The caller is told so
    // by a rejection; it is not left to run into its own timeout.
    UdpSocket late;
    REQUIRE_EQ(late.bind(IpEndpoint::loopback(0)), Error::none);
    const auto started = ProofWaitListener::Clock::now();
    REQUIRE(test.attempt(late, true, milliseconds {6000},
                ProofWaitListener::wait + milliseconds {700})
        == Outcome::rejected);
    REQUIRE(ProofWaitListener::since(started)
        < ProofWaitListener::connection_timeout);
    REQUIRE_EQ(srt_getsockstate(test.listener), SRTS_LISTENING);
    // The same caller connects on its next attempt, at once.
    const auto again = ProofWaitListener::Clock::now();
    REQUIRE(
        test.attempt(late, true, milliseconds {6000}) == Outcome::completed);
    REQUIRE(ProofWaitListener::since(again) < milliseconds {1000});
    test.accept_one();
}

TEST(parallel_listener_setup_honest_caller_not_delayed_by_silent_claims)
{
    ProofWaitListener test;
    using Outcome = ProofWaitListener::Outcome;
    using std::chrono::milliseconds;
    // A silent cookie-valid claim holds one pending entry for the 1.5 s proof
    // wait, while an honest caller arriving right behind it enters a parallel
    // slot and completes well below the proof wait.
    UdpSocket silent;
    REQUIRE_EQ(silent.bind(IpEndpoint::loopback(0)), Error::none);
    REQUIRE(test.attempt(silent, false, milliseconds {3000})
        == Outcome::proof_withheld);
    const auto started = ProofWaitListener::Clock::now();
    UdpSocket honest;
    REQUIRE_EQ(honest.bind(IpEndpoint::loopback(0)), Error::none);
    REQUIRE(
        test.attempt(honest, true, milliseconds {3000}) == Outcome::completed);
    REQUIRE(ProofWaitListener::since(started) < milliseconds {800});
    test.accept_one();
}

TEST(parallel_listener_setup_per_source_cap_and_terminal_cleanup)
{
    ProofWaitListener test;
    using Outcome = ProofWaitListener::Outcome;
    using std::chrono::milliseconds;
    // Two silent cookie-valid claims from the same source fill the per-source
    // cap of 2 concurrent pending setups.
    UdpSocket silent1, silent2;
    REQUIRE_EQ(silent1.bind(IpEndpoint::loopback(0)), Error::none);
    REQUIRE_EQ(silent2.bind(IpEndpoint::loopback(0)), Error::none);
    REQUIRE(test.attempt(silent1, false, milliseconds {3000})
        == Outcome::proof_withheld);
    REQUIRE(test.attempt(silent2, false, milliseconds {3000})
        == Outcome::proof_withheld);

    // A third claim from the same source is dropped while both per-source
    // slots are occupied, so it cannot consume a third table slot.
    UdpSocket third;
    REQUIRE_EQ(third.bind(IpEndpoint::loopback(0)), Error::none);
    const auto third_outcome = test.attempt(third, false, milliseconds {400});
    REQUIRE(third_outcome == Outcome::unanswered
        || third_outcome == Outcome::rejected);

    // Closing the listener with active pending setups retires every entry
    // cleanly through the single terminal cleanup path.
    REQUIRE_EQ(srt_close(test.listener), 0);
    test.listener = SRT_INVALID_SOCK;
}

TEST(parallel_listener_setup_configurable_per_ip_quota_and_rss_budget)
{
    using Clock = std::chrono::steady_clock;
    using std::chrono::milliseconds;
    (void)public_key(1); // skip backends without P-256

    const auto current_rss_bytes = []() -> std::size_t {
#if defined(__APPLE__)
        mach_task_basic_info info {};
        mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
        if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                reinterpret_cast<task_info_t>(&info), &count)
            == KERN_SUCCESS) {
            return static_cast<std::size_t>(info.resident_size);
        }
#elif defined(__linux__)
        std::ifstream statm("/proc/self/statm");
        std::size_t total_pages = 0;
        std::size_t resident_pages = 0;
        if (statm >> total_pages >> resident_pages) {
            const long page_size = sysconf(_SC_PAGESIZE);
            if (page_size > 0) {
                return resident_pages * static_cast<std::size_t>(page_size);
            }
        }
#endif
        return 0U;
    };

    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        ~Cleanup()
        {
            (void)srt_cleanup();
        }
    } cleanup;

    const auto listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    struct SocketGuard {
        SRTSOCKET s = SRT_INVALID_SOCK;
        ~SocketGuard()
        {
            if (s != SRT_INVALID_SOCK) {
                (void)srt_close(s);
            }
        }
    } guard {listener};

    // Default per-IP quota is 2; bounds are 1..64.
    std::int32_t quota = 0;
    int quota_size = static_cast<int>(sizeof(quota));
    REQUIRE_EQ(
        srt_getsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP,
            &quota, &quota_size),
        0);
    REQUIRE_EQ(quota, 2);

    for (const std::int32_t invalid : {0, -1, 65}) {
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP,
                &invalid, sizeof(invalid)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    }

    const std::int32_t max_quota = 64;
    REQUIRE_EQ(
        srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP,
            &max_quota, sizeof(max_quota)),
        0);
    quota = 0;
    quota_size = static_cast<int>(sizeof(quota));
    REQUIRE_EQ(
        srt_getsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP,
            &quota, &quota_size),
        0);
    REQUIRE_EQ(quota, 64);

    constexpr std::string_view password = "packet adapter test passphrase";
    const int gcm = 2;
    const int key_length = 16;
    const int enabled = 1;
    const int conntimeo = 6000;
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE, password.data(),
                   static_cast<int>(password.size())),
        0);
    REQUIRE_EQ(
        srt_setsockflag(listener, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_PBKEYLEN, &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled,
                   sizeof(enabled)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &enabled, sizeof(enabled)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_ROBOTWEAX_PEERAUTH_KEY, scalar(2).data(), 32),
        0);
    REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   public_key(1).data(), 64),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   listener, SRTO_CONNTIMEO, &conntimeo, sizeof(conntimeo)),
        0);

    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)),
        0);
    REQUIRE_EQ(srt_listen(listener, 64), 0);
    int addr_size = sizeof(address);
    REQUIRE_EQ(srt_getsockname(
                   listener, reinterpret_cast<sockaddr*>(&address), &addr_size),
        0);
    const IpEndpoint destination =
        IpEndpoint::loopback(ntohs(address.sin_port));

    // Open 64 concurrent pending silent setups (32 burst + 16 + 16 respecting
    // the per-source crypto admission token bucket while staying inside the
    // 3 s proof wait) and verify process RSS growth stays <= 16 MiB.
    const std::size_t rss_before = current_rss_bytes();
    std::vector<UdpSocket> silent_sockets(64);
    for (auto& udp : silent_sockets) {
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
    }
    const auto open_silent_batch = [&](std::size_t begin, std::size_t end) {
        std::array<std::byte, 1500> wire {};
        for (std::size_t i = begin; i < end; ++i) {
            auto options = peer_handshake_options(true);
            PeerHandshake caller(
                peer_handshake_configuration(true, options), options);
            const auto started = Clock::now();
            const auto deadline = started + milliseconds {2500};
            auto initial = caller.start(started, deadline);
            REQUIRE_EQ(initial.size, 1U);
            REQUIRE(silent_sockets[i].send_to(
                initial.outgoing[0].view(), destination));
            bool got_m2 = false;
            while (!got_m2 && Clock::now() < deadline) {
                if (!silent_sockets[i].wait_readable(200).ready) {
                    const auto retried = caller.retry(Clock::now());
                    for (std::size_t k = 0; k < retried.size; ++k) {
                        REQUIRE(silent_sockets[i].send_to(
                            retried.outgoing[k].view(), destination));
                    }
                    continue;
                }
                const auto received = silent_sockets[i].receive_from(wire);
                REQUIRE(received);
                const auto step = caller.receive(
                    std::span {wire}.first(received.bytes_transferred),
                    Clock::now());
                REQUIRE(!step.failed);
                if (step.size == 2U) {
                    got_m2 = true;
                    break;
                }
                for (std::size_t k = 0; k < step.size; ++k) {
                    REQUIRE(silent_sockets[i].send_to(
                        step.outgoing[k].view(), destination));
                }
            }
            REQUIRE(got_m2);
        }
    };

    open_silent_batch(0, 32);
    std::this_thread::sleep_for(milliseconds {1100});
    open_silent_batch(32, 48);
    std::this_thread::sleep_for(milliseconds {1100});
    open_silent_batch(48, 64);

    const std::size_t rss_after = current_rss_bytes();
    // AddressSanitizer retains freed transient allocations in quarantine, so
    // enforce the strict 16 MiB process RSS budget on non-ASan builds.
#if defined(__SANITIZE_ADDRESS__)
    constexpr bool asan_enabled = true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
    constexpr bool asan_enabled = true;
#else
    constexpr bool asan_enabled = false;
#endif
#else
    constexpr bool asan_enabled = false;
#endif
    if (!asan_enabled && rss_before != 0U && rss_after > rss_before) {
        constexpr std::size_t budget_bytes = 16U * 1024U * 1024U;
        REQUIRE(rss_after - rss_before <= budget_bytes);
    }

    REQUIRE_EQ(srt_close(guard.s), 0);
    guard.s = SRT_INVALID_SOCK;
}

TEST(parallel_listener_setup_flight_assembler_and_credentials_seams)
{
    (void)public_key(1); // skip backends without P-256

    // 1. Opaque PeerCredentials handle (shared_ptr<const PeerCredentials>).
    std::shared_ptr<const compat::PeerCredentials> creds;
    REQUIRE_EQ(compat::MemoryP256PeerCredentials::create(
                   default_crypto_provider(), scalar(1), creds),
        Error::none);
    REQUIRE(creds != nullptr);
    REQUIRE_EQ(creds->public_key().size(), 64U);
    REQUIRE_EQ(creds->key_identifier().size(), 32U);
    std::array<std::byte, 64> signature {};
    const std::array<std::byte, 4> msg {
        std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
    REQUIRE_EQ(creds->sign_p256_sha256(msg, signature), Error::none);
    std::array<std::byte, 64> pub {};
    std::copy(
        creds->public_key().begin(), creds->public_key().end(), pub.begin());
    REQUIRE_EQ(
        default_crypto_provider().verify_p256_sha256(pub, msg, signature),
        Error::none);
    std::array<std::byte, 32> secret {};
    std::size_t written = 1U;
    REQUIRE_EQ(
        creds->decapsulate_static(msg, secret, written), Error::unsupported);
    REQUIRE_EQ(written, 0U);

    // 2. HandshakeFlightAssembler: contiguous multi-slice reassembly,
    //    byte-identical slice-0 envelope check, overlap/gap/limit rejection.
    using Assembler = compat::HandshakeFlightAssembler;
    using Status = Assembler::IngestStatus;
    Assembler assembler;
    std::array<std::byte, 6> slice0 {std::byte {10}, std::byte {11},
        std::byte {12}, std::byte {13}, std::byte {14}, std::byte {15}};
    std::array<std::byte, 4> slice1 {
        std::byte {20}, std::byte {21}, std::byte {22}, std::byte {23}};
    std::array<std::byte, 4> env0 {
        std::byte {0xaa}, std::byte {0xbb}, std::byte {0xcc}, std::byte {0xdd}};
    compat::HandshakeSliceHeader h0 {
        .version = 2,
        .suite_id = 1,
        .slice_idx = 0,
        .slice_count = 2,
        .mode_flags = compat::peer_auth_mode_flag_group_profile,
        .total_body_len = 10,
        .slice_offset = 0,
    };
    compat::HandshakeSliceHeader h1 = h0;
    h1.slice_idx = 1;
    h1.slice_offset = 6;

    REQUIRE_EQ(assembler.ingest(h0, slice0, env0), Status::accepted);
    // Byte-identical slice-0 retransmit is accepted as duplicate.
    REQUIRE_EQ(assembler.ingest(h0, slice0, env0), Status::duplicate);
    // Mutated outer HSv5 envelope on slice-0 retransmit is rejected.
    auto bad_env = env0;
    bad_env[0] ^= std::byte {0x01};
    REQUIRE_EQ(assembler.ingest(h0, slice0, bad_env), Status::invalid);
    // Non-zero slice carrying companion HSv5 envelope is rejected.
    REQUIRE_EQ(assembler.ingest(h1, slice1, env0), Status::invalid);
    // Overlapping slice is rejected.
    auto overlap_h1 = h1;
    overlap_h1.slice_offset = 5;
    REQUIRE_EQ(assembler.ingest(overlap_h1, slice1), Status::invalid);
    // Valid slice 1 completes the flight.
    REQUIRE_EQ(assembler.ingest(h1, slice1), Status::complete);
    REQUIRE(assembler.complete());
    REQUIRE_EQ(assembler.received_bitmap(), 0x03U);
    REQUIRE_EQ(assembler.assembled_body().size(), 10U);
    REQUIRE_EQ(assembler.assembled_body()[0], std::byte {10});
    REQUIRE_EQ(assembler.assembled_body()[9], std::byte {23});

    // Gap between slices is rejected.
    assembler.reset();
    auto gap_h0 = h0;
    gap_h0.total_body_len = 11;
    auto gap_h1 = h1;
    gap_h1.total_body_len = 11;
    gap_h1.slice_offset = 7;
    REQUIRE_EQ(assembler.ingest(gap_h0, slice0, env0), Status::accepted);
    REQUIRE_EQ(assembler.ingest(gap_h1, slice1), Status::invalid);

    // > 8 slices rejected.
    assembler.reset();
    auto too_many = h0;
    too_many.slice_count = 9;
    REQUIRE_EQ(assembler.ingest(too_many, slice0, env0), Status::invalid);
}

TEST(peer_auth_public_listener_rejects_wrong_password_and_untrusted_identity)
{
    for (const bool wrong_password : {false, true}) {
        REQUIRE_EQ(srt_startup(), 0);
        struct Cleanup {
            ~Cleanup()
            {
                (void)srt_cleanup();
            }
        } cleanup;
        const auto listener = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);
        struct Close {
            SRTSOCKET id;
            ~Close()
            {
                (void)srt_close(id);
            }
        } close {listener};
        const int enabled = 1, gcm = 2, timeout = 2000;
        constexpr std::string_view password = "packet adapter test passphrase";
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE, password.data(),
                       password.size()),
            0);
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_SESSIONAUTH,
                       &enabled, sizeof(enabled)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       scalar(2).data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       public_key(wrong_password ? 1 : 3).data(), 64),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &enabled, sizeof(enabled)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
            0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        const bool asynchronous = false;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN, &asynchronous,
                       sizeof(asynchronous)),
            0);
        REQUIRE_EQ(srt_listen(listener, 8), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        const auto destination = IpEndpoint::loopback(ntohs(address.sin_port));
        UdpSocket udp;
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
        auto options = peer_handshake_options(true);
        if (wrong_password)
            REQUIRE_EQ(
                options.set_passphrase("wrong packet adapter passphrase"),
                Error::none);
        PeerHandshake caller(
            peer_handshake_configuration(true, options), options);
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {5};
        auto result = caller.start(std::chrono::steady_clock::now(), deadline);
        bool rejected = false;
        std::array<std::byte, 1500> wire {};
        while (!rejected && std::chrono::steady_clock::now() < deadline) {
            for (std::size_t i = 0; i < result.size; ++i)
                REQUIRE(udp.send_to(result.outgoing[i].view(), destination));
            REQUIRE(udp.wait_readable(1000).ready);
            const auto received = udp.receive_from(wire);
            REQUIRE(received);
            const auto bytes =
                std::span {wire}.first(received.bytes_transferred);
            const auto handshake = decode_handshake_datagram(bytes);
            if (handshake
                && static_cast<int>(handshake.message.packet.request) >= 1000) {
                REQUIRE_EQ(static_cast<int>(handshake.message.packet.request),
                    1000 + SRT_REJ_UNSECURE);
                rejected = true;
            } else {
                result =
                    caller.receive(bytes, std::chrono::steady_clock::now());
                REQUIRE(!result.failed);
                REQUIRE(!result.ready);
            }
        }
        REQUIRE(rejected);
        REQUIRE_EQ(srt_accept(listener, nullptr, nullptr), SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
        REQUIRE(!caller.release_crypto(std::chrono::steady_clock::now()));
    }
}

namespace {
struct PublicPeerSockets {
    SRTSOCKET listener = SRT_INVALID_SOCK, caller = SRT_INVALID_SOCK,
              child = SRT_INVALID_SOCK;
    sockaddr_in address {};
    PublicPeerSockets()
    {
        (void)public_key(
            1); // Skip before owning sockets on providers without P-256.
        REQUIRE_EQ(srt_startup(), 0);
        listener = srt_create_socket();
        caller = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK && caller != SRT_INVALID_SOCK);
        configure(listener, false);
        configure(caller, true);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    ~PublicPeerSockets()
    {
        if (child != SRT_INVALID_SOCK)
            (void)srt_close(child);
        (void)srt_close(caller);
        (void)srt_close(listener);
        (void)srt_cleanup();
    }
    static void configure(SRTSOCKET socket, bool calling)
    {
        const int enabled = 1, gcm = 2, timeout = 1500;
        constexpr std::string_view password =
            "public peer socket test passphrase";
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, password.data(),
                       password.size()),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled,
                       sizeof(enabled)),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       scalar(calling ? 1 : 2).data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       public_key(calling ? 2 : 1).data(), 64),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &enabled, sizeof(enabled)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_SNDTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
    }
    void listen()
    {
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener, 8), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
    }
    int connect()
    {
        return srt_connect(caller, reinterpret_cast<const sockaddr*>(&address),
            sizeof(address));
    }
};
struct PublicPeerCallback {
    struct Result {
        int error;
        bool authenticated;
    };
    std::promise<Result> promise;
    static void observe(
        void* opaque, SRTSOCKET socket, int error, const sockaddr*, int)
    {
        std::array<std::byte, 64> key {};
        int size = key.size();
        const bool authenticated = srt_getsockstate(socket) == SRTS_CONNECTED
            && srt_getsockflag(
                   socket, SRTO_ROBOTWEAX_PEERAUTH_PEER, key.data(), &size)
                == 0
            && key == public_key(2);
        static_cast<PublicPeerCallback*>(opaque)->promise.set_value(
            {error, authenticated});
    }
};
}

TEST(peer_auth_public_sockets_blocking_and_async_bidirectional_data)
{
    for (const bool asynchronous : {false, true}) {
        PublicPeerCallback callback;
        PublicPeerSockets sockets;
        auto future = callback.promise.get_future();
        REQUIRE_EQ(srt_connect_callback(
                       sockets.caller, PublicPeerCallback::observe, &callback),
            0);
        const bool synchronous = !asynchronous;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN, &synchronous,
                       sizeof(synchronous)),
            0);
        sockets.listen();
        REQUIRE_EQ(sockets.connect(), 0);
        REQUIRE(wait_for_connected_state(sockets.caller));
        REQUIRE(future.wait_for(std::chrono::seconds {0})
            == std::future_status::timeout);
        const bool blocking_receive = true;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN,
                       &blocking_receive, sizeof(blocking_receive)),
            0);
        sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
        REQUIRE(sockets.child != SRT_INVALID_SOCK);
        for (const auto socket : {sockets.caller, sockets.child}) {
            std::array<std::byte, 64> key {};
            int size = key.size();
            REQUIRE_EQ(srt_getsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                           key.data(), &size),
                0);
            REQUIRE_EQ(key, public_key(socket == sockets.caller ? 2 : 1));
            // Connected endpoints keep policy and pins but not the scalar.
            const auto record = compat::SocketRegistry::instance().find(socket);
            REQUIRE(record != nullptr);
            std::lock_guard lock(record->mutex);
            REQUIRE(record->native_options.peer_authentication_required());
            REQUIRE(!record->native_options.peer_authentication_configured());
            REQUIRE(
                !record->native_options.peer_authentication_trusted().empty());
        }
        {
            const auto record =
                compat::SocketRegistry::instance().find(sockets.listener);
            REQUIRE(record != nullptr);
            std::lock_guard lock(record->mutex);
            REQUIRE(record->native_options.peer_authentication_configured());
        }
        for (const bool from_caller : {true, false}) {
            const auto sender = from_caller ? sockets.caller : sockets.child;
            const auto receiver = from_caller ? sockets.child : sockets.caller;
            REQUIRE_EQ(
                srt_sendmsg(sender, "authenticated data", 18, -1, 0), 18);
            std::array<char, 1500> received {};
            REQUIRE_EQ(
                srt_recvmsg(receiver, received.data(), received.size()), 18);
            REQUIRE_EQ(std::string_view(received.data(), 18),
                std::string_view("authenticated data"));
        }
    }
}

TEST(peer_auth_public_caller_rejection_never_publishes_authenticated_peer)
{
    for (const bool nonblocking : {false, true})
        for (const int scenario : {0, 1, 2, 3}) {
            PublicPeerCallback callback;
            PublicPeerSockets sockets;
            auto future = callback.promise.get_future();
            REQUIRE_EQ(srt_connect_callback(sockets.caller,
                           PublicPeerCallback::observe, &callback),
                0);
            if (scenario == 0)
                REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_PASSPHRASE,
                               "wrong public passphrase", 23),
                    0);
            else if (scenario == 1)
                REQUIRE_EQ(srt_setsockflag(sockets.caller,
                               SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                               public_key(3).data(), 64),
                    0);
            else if (scenario == 2)
                REQUIRE_EQ(srt_setsockflag(sockets.listener,
                               SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                               public_key(3).data(), 64),
                    0);
            else {
                const int off = 0;
                REQUIRE_EQ(
                    srt_setsockflag(sockets.listener,
                        SRTO_ROBOTWEAX_PEERAUTH_POLICY, &off, sizeof(off)),
                    0);
            }
            const bool asynchronous = false;
            REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_RCVSYN,
                           &asynchronous, sizeof(asynchronous)),
                0);
            const bool synchronous = !nonblocking;
            REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN,
                           &synchronous, sizeof(synchronous)),
                0);
            sockets.listen();
            REQUIRE_EQ(sockets.connect(), nonblocking ? 0 : SRT_ERROR);
            if (!nonblocking)
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
            if (nonblocking) {
                REQUIRE(future.wait_for(std::chrono::seconds {3})
                    == std::future_status::ready);
                const auto result = future.get();
                REQUIRE_EQ(result.error, SRT_ESECFAIL);
                REQUIRE(!result.authenticated);
            } else {
                REQUIRE(future.wait_for(std::chrono::seconds {0})
                    == std::future_status::timeout);
            }
            REQUIRE_EQ(srt_accept(sockets.listener, nullptr, nullptr),
                SRT_INVALID_SOCK);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
            std::array<char, 64> key {};
            int size = key.size();
            REQUIRE_EQ(srt_getsockflag(sockets.caller,
                           SRTO_ROBOTWEAX_PEERAUTH_PEER, key.data(), &size),
                SRT_ERROR);
            REQUIRE_EQ(
                srt_sendmsg(sockets.caller, "blocked", 7, -1, 0), SRT_ERROR);
        }
}

TEST(peer_auth_public_caller_reports_listener_application_rejection)
{
    for (const bool nonblocking : {false, true}) {
        PublicPeerCallback callback;
        PublicPeerSockets sockets;
        auto future = callback.promise.get_future();
        REQUIRE_EQ(srt_connect_callback(
                       sockets.caller, PublicPeerCallback::observe, &callback),
            0);
        REQUIRE_EQ(
            srt_listen_callback(
                sockets.listener,
                +[](void*, SRTSOCKET child, int, const sockaddr*, const char*) {
                    (void)srt_setrejectreason(child, SRT_REJC_PREDEFINED + 403);
                    return -1;
                },
                nullptr),
            0);
        const bool synchronous = !nonblocking;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN, &synchronous,
                       sizeof(synchronous)),
            0);
        sockets.listen();
        REQUIRE_EQ(sockets.connect(), nonblocking ? 0 : SRT_ERROR);
        if (!nonblocking)
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNREJ);
        if (nonblocking) {
            REQUIRE(future.wait_for(std::chrono::seconds {3})
                == std::future_status::ready);
            const auto result = future.get();
            REQUIRE_EQ(result.error, SRT_ECONNREJ);
            REQUIRE(!result.authenticated);
        } else {
            REQUIRE(future.wait_for(std::chrono::seconds {0})
                == std::future_status::timeout);
        }
        REQUIRE_EQ(
            srt_getrejectreason(sockets.caller), SRT_REJC_PREDEFINED + 403);
    }
}

TEST(peer_auth_public_caller_timeout_and_close_cancel_pending_setup)
{
    for (const bool cancel : {false, true}) {
        PublicPeerCallback callback;
        PublicPeerSockets sockets;
        auto future = callback.promise.get_future();
        UdpSocket blackhole;
        REQUIRE_EQ(blackhole.bind(IpEndpoint::loopback(0)), Error::none);
        // Bind a destination owned by us without answering discovery.
        const auto endpoint = blackhole.local_endpoint();
        REQUIRE(endpoint);
        sockets.address.sin_port = htons(endpoint.endpoint.port);
        const bool synchronous = false;
        const int timeout = 200;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN, &synchronous,
                       sizeof(synchronous)),
            0);
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_CONNTIMEO, &timeout,
                       sizeof(timeout)),
            0);
        REQUIRE_EQ(srt_connect_callback(
                       sockets.caller, PublicPeerCallback::observe, &callback),
            0);
        REQUIRE_EQ(sockets.connect(), 0);
        REQUIRE(blackhole.wait_readable(1000).ready);
        if (cancel)
            REQUIRE_EQ(srt_close(sockets.caller), 0);
        if (cancel) {
            REQUIRE(future.wait_for(std::chrono::seconds {0})
                == std::future_status::timeout);
        } else {
            REQUIRE(future.wait_for(std::chrono::seconds {3})
                == std::future_status::ready);
            REQUIRE_EQ(future.get().error, SRT_ENOSERVER);
        }
    }
}

TEST(
    peer_auth_public_sockets_recover_loss_duplicates_and_reordered_confirmation)
{
    PublicPeerSockets sockets;
    const int timeout = 4000;
    REQUIRE_EQ(srt_setsockflag(
                   sockets.caller, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   sockets.listener, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
        0);
    sockets.listen();
    const auto listener = IpEndpoint::loopback(ntohs(sockets.address.sin_port));
    UdpSocket relay;
    REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
    const auto endpoint = relay.local_endpoint();
    REQUIRE(endpoint);
    sockets.address.sin_port = htons(endpoint.endpoint.port);
    std::atomic<unsigned> faults {0};
    std::atomic<bool> io_failed {false};
    std::jthread forwarding([&](std::stop_token stop) {
        IpEndpoint caller {};
        bool have_caller = false, dropped_response = false, reordered = false;
        bool dropped_ack[2] {};
        std::vector<std::byte> held_confirmation;
        std::array<std::byte, 1500> wire {};
        while (!stop.stop_requested()) {
            if (!relay.wait_readable(10).ready)
                continue;
            const auto received = relay.receive_from(wire);
            if (!received) {
                io_failed = true;
                return;
            }
            const bool from_listener = received.peer == listener;
            if (!from_listener) {
                caller = received.peer;
                have_caller = true;
            }
            if (!have_caller)
                continue;
            const auto destination = from_listener ? caller : listener;
            const auto bytes =
                std::span {wire}.first(received.bytes_transferred);
            const auto packet = decode_packet(bytes);
            if (!packet)
                continue;
            const auto handshake = decode_handshake_datagram(bytes);
            if (from_listener && handshake
                && handshake.message.has_peer_authentication
                && !dropped_response) {
                dropped_response = true;
                ++faults;
                continue;
            }
            if (!from_listener && handshake
                && handshake.message.packet.request
                    == HandshakeRequest::agreement
                && !reordered) {
                held_confirmation.assign(bytes.begin(), bytes.end());
                continue;
            }
            bool wrapped = false;
            const auto control = inspect_control_packet(bytes, &wrapped);
            const bool key_request = control.has_value()
                && control->control.type == ControlType::user_defined
                && control->control.subtype == 0x7f03;
            const bool key_response = control.has_value()
                && control->control.type == ControlType::user_defined
                && control->control.subtype == 0x7f04;
            if ((key_request || key_response) && !wrapped) {
                io_failed = true;
                return;
            }
            if (key_response && !dropped_ack[from_listener]) {
                dropped_ack[from_listener] = true;
                ++faults;
                continue;
            }
            if (!relay.send_to(bytes, destination)) {
                io_failed = true;
                return;
            }
            if (!from_listener && key_request && !held_confirmation.empty()) {
                // Deliver the caller's KMREQ before M3, then duplicate M3.
                if (!relay.send_to(held_confirmation, listener)
                    || !relay.send_to(held_confirmation, listener)) {
                    io_failed = true;
                    return;
                }
                held_confirmation.clear();
                reordered = true;
                ++faults;
            }
        }
    });
    REQUIRE_EQ(sockets.connect(), 0);
    // A caller may send before the listener receives its final KMRSP retry.
    REQUIRE_EQ(srt_sendmsg(sockets.caller, "after retries", 13, -1, 0), 13);
    sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
    REQUIRE(sockets.child != SRT_INVALID_SOCK);
    std::array<char, 1500> received {};
    REQUIRE_EQ(
        srt_recvmsg(sockets.child, received.data(), received.size()), 13);
    REQUIRE_EQ(std::string_view(received.data(), 13),
        std::string_view("after retries"));
    REQUIRE_EQ(srt_sendmsg(sockets.child, "reply", 5, -1, 0), 5);
    REQUIRE_EQ(
        srt_recvmsg(sockets.caller, received.data(), received.size()), 5);
    REQUIRE_EQ(std::string_view(received.data(), 5), std::string_view("reply"));
    REQUIRE_EQ(faults.load(), 4U);
    REQUIRE(!io_failed.load());
}

TEST(peer_auth_public_caller_gates_publication_without_shifting_receive_clock)
{
    for (const bool cancel : {false, true}) {
        PublicPeerCallback callback;
        PublicPeerSockets sockets;
        auto future = callback.promise.get_future();
        const bool asynchronous = false;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN, &asynchronous,
                       sizeof(asynchronous)),
            0);
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_SNDSYN, &asynchronous,
                       sizeof(asynchronous)),
            0);
        REQUIRE_EQ(srt_connect_callback(
                       sockets.caller, PublicPeerCallback::observe, &callback),
            0);
        sockets.listen();
        const auto listener =
            IpEndpoint::loopback(ntohs(sockets.address.sin_port));
        UdpSocket relay;
        REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
        const auto endpoint = relay.local_endpoint();
        REQUIRE(endpoint);
        sockets.address.sin_port = htons(endpoint.endpoint.port);
        std::promise<void> withheld, early_data;
        auto withheld_future = withheld.get_future();
        auto early_data_future = early_data.get_future();
        std::atomic<bool> release {false};
        std::atomic<bool> io_failed {false};
        std::jthread forwarding([&](std::stop_token stop) {
            IpEndpoint caller {};
            bool have_caller = false, notified = false, data_notified = false;
            std::vector<std::byte> held_ack;
            std::array<std::byte, 1500> wire {};
            while (!stop.stop_requested()) {
                if (release && !held_ack.empty()) {
                    if (!relay.send_to(held_ack, caller)) {
                        io_failed = true;
                        return;
                    }
                    held_ack.clear();
                }
                if (!relay.wait_readable(10).ready)
                    continue;
                const auto received = relay.receive_from(wire);
                if (!received) {
                    io_failed = true;
                    return;
                }
                const bool from_listener = received.peer == listener;
                if (!from_listener) {
                    caller = received.peer;
                    have_caller = true;
                }
                if (!have_caller)
                    continue;
                const auto bytes =
                    std::span {wire}.first(received.bytes_transferred);
                const auto packet = decode_packet(bytes);
                bool wrapped = false;
                const auto control = inspect_control_packet(bytes, &wrapped);
                if (from_listener && control.has_value() && wrapped
                    && control->control.type == ControlType::user_defined
                    && control->control.subtype == 0x7f04 && !release) {
                    held_ack.assign(bytes.begin(), bytes.end());
                    if (!notified) {
                        notified = true;
                        withheld.set_value();
                    }
                    continue;
                }
                if (!relay.send_to(bytes, from_listener ? caller : listener)) {
                    io_failed = true;
                    return;
                }
                if (from_listener && packet
                    && packet.packet.kind == PacketKind::data
                    && !data_notified) {
                    data_notified = true;
                    early_data.set_value();
                }
            }
        });
        REQUIRE_EQ(sockets.connect(), 0);
        REQUIRE(withheld_future.wait_for(std::chrono::seconds {2})
            == std::future_status::ready);
        REQUIRE_EQ(srt_getsockstate(sockets.caller), SRTS_CONNECTING);
        REQUIRE(future.wait_for(std::chrono::milliseconds {0})
            == std::future_status::timeout);
        std::array<std::byte, 64> identity {};
        int size = identity.size();
        REQUIRE_EQ(srt_getsockflag(sockets.caller, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       identity.data(), &size),
            SRT_ERROR);
        REQUIRE_EQ(
            srt_sendmsg(sockets.caller, "too soon", 8, -1, 0), SRT_ERROR);
        const auto retained =
            compat::SocketRegistry::instance().find(sockets.caller);
        REQUIRE(retained != nullptr);
        {
            std::lock_guard lock(retained->mutex);
            REQUIRE(retained->crypto == nullptr);
            REQUIRE(retained->runtime == nullptr);
        }
        sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
        REQUIRE(sockets.child != SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_sendmsg(sockets.child, "early reply", 11, -1, 0), 11);
        REQUIRE(early_data_future.wait_for(std::chrono::seconds {2})
            == std::future_status::ready);
        std::array<char, 1500> received {};
        REQUIRE_EQ(
            srt_recvmsg(sockets.caller, received.data(), received.size()),
            SRT_ERROR);
        if (cancel)
            REQUIRE_EQ(srt_close(sockets.caller), 0);
        else {
            // Keep M2 and final key confirmation far enough apart to expose
            // pairing M2's timestamp with the later publication time.
            std::this_thread::sleep_for(std::chrono::milliseconds {700});
            release = true;
        }
        if (!cancel)
            REQUIRE(wait_for_connected_state(sockets.caller));
        REQUIRE(future.wait_for(std::chrono::seconds {0})
            == std::future_status::timeout);
        REQUIRE(!io_failed);
        if (!cancel) {
            const bool synchronous = true;
            REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN,
                           &synchronous, sizeof(synchronous)),
                0);
            REQUIRE_EQ(
                srt_recvmsg(sockets.caller, received.data(), received.size()),
                11);
            REQUIRE_EQ(std::string_view(received.data(), 11),
                std::string_view("early reply"));
            // Fresh DATA should retain the default 120 ms delivery delay.
            // A clock initialized at publication adds the 700 ms hold above;
            // use a bounded receive with ample scheduling margin to catch it.
            const int receive_timeout = 400;
            REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVTIMEO,
                           &receive_timeout, sizeof(receive_timeout)),
                0);
            REQUIRE_EQ(srt_sendmsg(sockets.child, "fresh", 5, -1, 0), 5);
            REQUIRE_EQ(
                srt_recvmsg(sockets.caller, received.data(), received.size()),
                5);
            REQUIRE_EQ(std::string_view(received.data(), 5),
                std::string_view("fresh"));
        }
        if (cancel) {
            std::lock_guard lock(retained->mutex);
            REQUIRE(!retained->has_authenticated_peer);
            REQUIRE(!retained->native_options.peer_authentication_required());
            REQUIRE(
                retained->native_options.peer_authentication_trusted().empty());
        }
    }
}

TEST(peer_auth_public_rotation_and_authenticated_fec_recover_loss)
{
    const peer_auth_test::ScopedMinimumRefreshRateOverride refresh_override {
        16};
    for (const int key_length : {16, 24, 32}) {
        for (const bool fec : {false, true}) {
            PublicPeerSockets sockets;
            for (const auto socket : {sockets.caller, sockets.listener}) {
                const int refresh = 16, preannounce = 4, latency = 80;
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_PBKEYLEN, &key_length,
                               sizeof(key_length)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_KMPREANNOUNCE,
                               &preannounce, sizeof(preannounce)),
                    0);
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_KMREFRESHRATE, &refresh,
                               sizeof(refresh)),
                    0);
                REQUIRE_EQ(srt_setsockflag(
                               socket, SRTO_LATENCY, &latency, sizeof(latency)),
                    0);
                if (fec) {
                    constexpr std::string_view filter =
                        "fec,cols:4,rows:1,arq:never";
                    REQUIRE_EQ(srt_setsockflag(socket, SRTO_PACKETFILTER,
                                   filter.data(), filter.size()),
                        0);
                }
            }
            sockets.listen();
            const auto listener =
                IpEndpoint::loopback(ntohs(sockets.address.sin_port));
            UdpSocket relay;
            REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
            const auto endpoint = relay.local_endpoint();
            REQUIRE(endpoint);
            sockets.address.sin_port = htons(endpoint.endpoint.port);
            std::array<std::atomic<unsigned>, 2> source {}, parity {},
                dropped {}, transitions {};
            std::atomic<bool> io_failed {false};
            std::jthread forwarding([&](std::stop_token stop) {
                IpEndpoint caller {};
                bool have_caller = false;
                std::array<EncryptionKey, 2> previous {
                    EncryptionKey::none, EncryptionKey::none};
                std::array<bool, 2> corrupted {};
                std::array<std::byte, 1500> wire {};
                while (!stop.stop_requested()) {
                    if (!relay.wait_readable(10).ready)
                        continue;
                    const auto received = relay.receive_from(wire);
                    if (!received) {
                        io_failed = true;
                        return;
                    }
                    const bool from_listener = received.peer == listener;
                    const auto direction = static_cast<unsigned>(from_listener);
                    if (!from_listener) {
                        caller = received.peer;
                        have_caller = true;
                    }
                    if (!have_caller)
                        continue;
                    const auto bytes =
                        std::span {wire}.first(received.bytes_transferred);
                    const auto packet = decode_packet(bytes);
                    const auto destination = from_listener ? caller : listener;
                    if (packet && packet.packet.kind == PacketKind::data) {
                        if (packet.packet.data.message_number != 0
                            && !packet.packet.data.retransmitted) {
                            const auto count = ++source[direction];
                            if (previous[direction]
                                != packet.packet.data.encryption_key) {
                                if (previous[direction] != EncryptionKey::none)
                                    ++transitions[direction];
                                previous[direction] =
                                    packet.packet.data.encryption_key;
                            }
                            if (fec && count % 8 == 2) {
                                ++dropped[direction];
                                continue;
                            }
                        } else if (packet.packet.data.message_number == 0) {
                            ++parity[direction];
                            if (!corrupted[direction]) {
                                // A forged parity packet must not poison recovery.
                                wire[received.bytes_transferred - 1] ^=
                                    std::byte {1};
                                if (!relay.send_to(bytes, destination)) {
                                    io_failed = true;
                                    return;
                                }
                                wire[received.bytes_transferred - 1] ^=
                                    std::byte {1};
                                corrupted[direction] = true;
                            }
                        }
                    }
                    if (!relay.send_to(bytes, destination)) {
                        io_failed = true;
                        return;
                    }
                }
            });
            REQUIRE_EQ(sockets.connect(), 0);
            sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
            REQUIRE(sockets.child != SRT_INVALID_SOCK);
            for (unsigned batch = 0; batch < 12; ++batch) {
                for (const bool reverse : {false, true}) {
                    const auto sender =
                        reverse ? sockets.child : sockets.caller;
                    const auto receiver =
                        reverse ? sockets.caller : sockets.child;
                    std::array<std::array<char, 64>, 8> messages {};
                    for (unsigned i = 0; i < messages.size(); ++i) {
                        for (unsigned j = 0; j < messages[i].size(); ++j)
                            messages[i][j] = static_cast<char>(
                                batch * 8 + i + j + (reverse ? 97 : 0));
                        REQUIRE_EQ(srt_sendmsg(sender, messages[i].data(),
                                       messages[i].size(), -1, 0),
                            64);
                    }
                    for (const auto& expected : messages) {
                        std::array<char, 1500> received {};
                        REQUIRE_EQ(srt_recvmsg(receiver, received.data(),
                                       received.size()),
                            64);
                        REQUIRE(std::equal(expected.begin(), expected.end(),
                            received.begin()));
                    }
                }
            }
            REQUIRE(!io_failed);
            for (unsigned direction = 0; direction < 2; ++direction) {
                REQUIRE_EQ(source[direction].load(), 96U);
                REQUIRE(transitions[direction].load() >= 4U);
                SRT_TRACEBSTATS stats {};
                const auto receiver =
                    direction ? sockets.caller : sockets.child;
                REQUIRE_EQ(srt_bstats(receiver, &stats, 0), 0);
                // The only receiver drop is the injected unauthenticated parity.
                REQUIRE_EQ(stats.pktRcvDropTotal, fec ? 1 : 0);
                if (fec) {
                    REQUIRE_EQ(dropped[direction].load(), 12U);
                    REQUIRE(parity[direction].load() >= 24U);
                    REQUIRE_EQ(stats.pktRcvFilterSupplyTotal, 12);
                    REQUIRE_EQ(stats.pktRcvUndecryptTotal, 1);
                } else {
                    REQUIRE_EQ(stats.pktRcvUndecryptTotal, 0);
                }
            }
        }
    }
}

namespace {
struct PeerWorkGate {
    std::mutex mutex;
    std::condition_variable changed;
    std::size_t started = 0, drained = 0;
    bool released = false;
    static void block(void* opaque) noexcept
    {
        auto& gate = *static_cast<PeerWorkGate*>(opaque);
        std::unique_lock lock(gate.mutex);
        ++gate.started;
        gate.changed.notify_all();
        gate.changed.wait(lock, [&] {
            return gate.released;
        });
    }
    static void count(void* opaque) noexcept
    {
        auto& gate = *static_cast<PeerWorkGate*>(opaque);
        std::lock_guard lock(gate.mutex);
        ++gate.drained;
        gate.changed.notify_all();
    }
    void release()
    {
        std::lock_guard lock(mutex);
        released = true;
        changed.notify_all();
    }
};
struct PeerWorkGateRelease {
    std::shared_ptr<PeerWorkGate> gate;
    ~PeerWorkGateRelease()
    {
        gate->release();
    }
};
}

TEST(peer_auth_public_worker_saturation_fails_bounded_and_recovers)
{
    PublicPeerSockets sockets;
    sockets.listen();
    const auto executor = compat::acquire_runtime_work_executor();
    REQUIRE(executor != nullptr);
    const auto capacity = executor->snapshot();
    const auto gate = std::make_shared<PeerWorkGate>();
    PeerWorkGateRelease release {
        gate}; // Release before socket cleanup even on assertion failure.
    for (std::size_t i = 0; i < capacity.worker_count; ++i)
        REQUIRE_EQ(executor->submit(
                       {.function = PeerWorkGate::block, .context = gate}),
            compat::RuntimeWorkExecutor::SubmitStatus::accepted);
    {
        std::unique_lock lock(gate->mutex);
        REQUIRE(gate->changed.wait_for(lock, std::chrono::seconds {2}, [&] {
            return gate->started == capacity.worker_count;
        }));
    }
    for (std::size_t i = 0; i < capacity.queue_capacity; ++i)
        REQUIRE_EQ(executor->submit(
                       {.function = PeerWorkGate::count, .context = gate}),
            compat::RuntimeWorkExecutor::SubmitStatus::accepted);
    REQUIRE_EQ(sockets.connect(), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOBUF);
    const auto full = executor->snapshot();
    REQUIRE_EQ(full.queued, capacity.queue_capacity);
    REQUIRE_EQ(full.executing, capacity.worker_count);
    REQUIRE(full.rejected_full > capacity.rejected_full);
    const auto failed = compat::SocketRegistry::instance().find(sockets.caller);
    REQUIRE(failed != nullptr);
    {
        std::lock_guard lock(failed->mutex);
        REQUIRE(failed->crypto == nullptr);
        REQUIRE(failed->runtime == nullptr);
        REQUIRE(failed->connect_handshake_operation == nullptr);
        REQUIRE(!failed->has_authenticated_peer);
    }
    REQUIRE_EQ(srt_close(sockets.caller), 0);
    REQUIRE(failed->native_options.peer_authentication_trusted().empty());
    gate->release();
    {
        std::unique_lock lock(gate->mutex);
        REQUIRE(gate->changed.wait_for(lock, std::chrono::seconds {3}, [&] {
            return gate->drained == capacity.queue_capacity;
        }));
    }
    sockets.caller = srt_create_socket();
    REQUIRE(sockets.caller != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(sockets.caller, true);
    REQUIRE_EQ(sockets.connect(), 0);
    sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
    REQUIRE(sockets.child != SRT_INVALID_SOCK);
}

TEST(
    peer_auth_public_concurrent_admissions_keep_identities_and_payloads_isolated)
{
    PublicPeerSockets sockets;
    const int timeout = 5000;
    REQUIRE_EQ(srt_setsockflag(
                   sockets.listener, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
        0);
    std::vector<std::byte> pins;
    for (unsigned i = 0; i < 8; ++i) {
        const auto key = public_key(i + 3);
        pins.insert(pins.end(), key.begin(), key.end());
    }
    REQUIRE_EQ(srt_setsockflag(sockets.listener,
                   SRTO_ROBOTWEAX_PEERAUTH_TRUSTED, pins.data(), pins.size()),
        0);
    sockets.listen();
    struct Clients {
        std::vector<SRTSOCKET> sockets;
        ~Clients()
        {
            for (const auto id : sockets)
                (void)srt_close(id);
        }
    } clients, children;
    constexpr unsigned count = 8;
    const bool asynchronous = false;
    for (unsigned i = 0; i < count; ++i) {
        const auto id = srt_create_socket();
        REQUIRE(id != SRT_INVALID_SOCK);
        clients.sockets.push_back(id);
        PublicPeerSockets::configure(id, true);
        REQUIRE_EQ(srt_setsockflag(id, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       scalar(i + 3).data(), 32),
            0);
        REQUIRE_EQ(
            srt_setsockflag(id, SRTO_CONNTIMEO, &timeout, sizeof(timeout)), 0);
        REQUIRE_EQ(srt_setsockflag(
                       id, SRTO_RCVSYN, &asynchronous, sizeof(asynchronous)),
            0);
        const auto stream = std::to_string(i);
        REQUIRE_EQ(
            srt_setsockflag(id, SRTO_STREAMID, stream.data(), stream.size()),
            0);
        REQUIRE_EQ(
            srt_connect(id, reinterpret_cast<const sockaddr*>(&sockets.address),
                sizeof(sockets.address)),
            0);
    }
    // Accept is nonblocking so a failed admission cannot hang the suite.
    REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_RCVSYN, &asynchronous,
                   sizeof(asynchronous)),
        0);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {6};
    while (children.sockets.size() < count
        && std::chrono::steady_clock::now() < deadline) {
        const auto child = srt_accept(sockets.listener, nullptr, nullptr);
        if (child != SRT_INVALID_SOCK)
            children.sockets.push_back(child);
        else {
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
    }
    REQUIRE_EQ(children.sockets.size(), count);
    // Listener acceptance and caller publication are independent final-KM gates.
    for (const auto caller : clients.sockets) {
        while (srt_getsockstate(caller) == SRTS_CONNECTING
            && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    for (unsigned i = 0; i < count; ++i) {
        REQUIRE_EQ(srt_getsockstate(clients.sockets[i]), SRTS_CONNECTED);
        const char byte = static_cast<char>(i);
        REQUIRE_EQ(srt_sendmsg(clients.sockets[i], &byte, 1, -1, 0), 1);
    }
    std::array<bool, count> seen {};
    for (const auto child : children.sockets) {
        std::array<char, 16> stream {};
        int size = stream.size();
        REQUIRE_EQ(
            srt_getsockflag(child, SRTO_STREAMID, stream.data(), &size), 0);
        const auto index = static_cast<unsigned>(stream[0] - '0');
        REQUIRE(index < count && !seen[index]);
        seen[index] = true;
        const bool synchronous = true;
        REQUIRE_EQ(srt_setsockflag(
                       child, SRTO_RCVSYN, &synchronous, sizeof(synchronous)),
            0);
        std::array<char, 1500> received {};
        REQUIRE_EQ(srt_recvmsg(child, received.data(), received.size()), 1);
        REQUIRE_EQ(static_cast<unsigned>(received[0]), index);
        std::array<std::byte, 64> key {};
        size = key.size();
        REQUIRE_EQ(srt_getsockflag(
                       child, SRTO_ROBOTWEAX_PEERAUTH_PEER, key.data(), &size),
            0);
        REQUIRE_EQ(key, public_key(index + 3));
    }
}

TEST(peer_auth_public_queued_setup_obeys_deadline_and_close)
{
    for (const bool cancel : {false, true}) {
        PublicPeerCallback callback;
        PublicPeerSockets sockets;
        auto result = callback.promise.get_future();
        std::future<int>
            closing; // Gate release must precede waiting for this close.
        const bool synchronous = false;
        const int timeout = 100;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN, &synchronous,
                       sizeof(synchronous)),
            0);
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_CONNTIMEO, &timeout,
                       sizeof(timeout)),
            0);
        REQUIRE_EQ(srt_connect_callback(
                       sockets.caller, PublicPeerCallback::observe, &callback),
            0);
        UdpSocket sink;
        REQUIRE_EQ(sink.bind(IpEndpoint::loopback(0)), Error::none);
        const auto endpoint = sink.local_endpoint();
        REQUIRE(endpoint);
        sockets.address.sin_port = htons(endpoint.endpoint.port);
        const auto executor = compat::acquire_runtime_work_executor();
        REQUIRE(executor != nullptr);
        const auto capacity = executor->snapshot();
        const auto gate = std::make_shared<PeerWorkGate>();
        PeerWorkGateRelease release {gate};
        for (std::size_t i = 0; i < capacity.worker_count; ++i)
            REQUIRE_EQ(executor->submit(
                           {.function = PeerWorkGate::block, .context = gate}),
                compat::RuntimeWorkExecutor::SubmitStatus::accepted);
        {
            std::unique_lock lock(gate->mutex);
            REQUIRE(gate->changed.wait_for(lock, std::chrono::seconds {2}, [&] {
                return gate->started == capacity.worker_count;
            }));
        }
        REQUIRE_EQ(sockets.connect(), 0);
        const auto retained =
            compat::SocketRegistry::instance().find(sockets.caller);
        REQUIRE(retained != nullptr);
        if (cancel)
            closing = std::async(std::launch::async, [&] {
                return srt_close(sockets.caller);
            });
        REQUIRE(result.wait_for(std::chrono::milliseconds {150})
            == std::future_status::timeout);
        gate->release();
        if (cancel) {
            REQUIRE_EQ(closing.get(), 0);
            REQUIRE(result.wait_for(std::chrono::seconds {0})
                == std::future_status::timeout);
        } else {
            REQUIRE(result.wait_for(std::chrono::seconds {2})
                == std::future_status::ready);
            REQUIRE_EQ(result.get().error, SRT_ENOSERVER);
        }
        // No induction was sent after queue expiry or cancellation.
        REQUIRE(!sink.wait_readable(20).ready);
        {
            std::lock_guard lock(retained->mutex);
            REQUIRE(retained->runtime == nullptr);
            REQUIRE(retained->crypto == nullptr);
            REQUIRE(!retained->has_authenticated_peer);
        }
    }
}

TEST(peer_auth_public_slow_listener_callback_preserves_receive_clock)
{
    PublicPeerSockets sockets;
    REQUIRE_EQ(srt_listen_callback(
                   sockets.listener,
                   +[](void*, SRTSOCKET, int, const sockaddr*, const char*) {
                       // The runtime origin precedes this callback. Handshake timestamps
                       // must retain that origin even when admission takes time.
                       std::this_thread::sleep_for(
                           std::chrono::milliseconds {700});
                       return 0;
                   },
                   nullptr),
        0);
    sockets.listen();
    REQUIRE_EQ(sockets.connect(), 0);
    sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
    REQUIRE(sockets.child != SRT_INVALID_SOCK);
    // Default delivery latency is 120 ms. Allow scheduling margin, but not
    // the extra 700 ms caused by restarting the handshake clock.
    const int receive_timeout = 400;
    REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVTIMEO, &receive_timeout,
                   sizeof(receive_timeout)),
        0);
    REQUIRE_EQ(srt_sendmsg(sockets.child, "fresh", 5, -1, 0), 5);
    std::array<char, 1500> received {};
    REQUIRE_EQ(
        srt_recvmsg(sockets.caller, received.data(), received.size()), 5);
    REQUIRE_EQ(std::string_view(received.data(), 5), std::string_view("fresh"));
}

TEST(peer_auth_transport_adapter_uses_connection_timestamp_origin)
{
    const PeerHandshake::Time origin {};
    const auto caller_start = origin + std::chrono::milliseconds {700};
    const auto listener_start = caller_start + std::chrono::milliseconds {400};
    const auto deadline = origin + std::chrono::seconds {5};
    auto co = peer_handshake_options(true), lo = peer_handshake_options(false);
    PeerHandshake caller(peer_handshake_configuration(true, co), co,
        default_crypto_provider(), origin);
    PeerHandshake listener(peer_handshake_configuration(false, lo), lo,
        default_crypto_provider(), origin);
    REQUIRE(!listener.start(listener_start, deadline).failed);
    const auto induction = caller.start(caller_start, deadline);
    REQUIRE_EQ(induction.size, 1U);
    const auto sent = decode_handshake_datagram(induction.outgoing[0].view());
    REQUIRE(sent);
    REQUIRE_EQ(sent.control.timestamp.value(), 700000U);
    const auto cookie =
        listener.receive(induction.outgoing[0].view(), listener_start);
    REQUIRE_EQ(cookie.size, 1U);
    const auto response = decode_handshake_datagram(cookie.outgoing[0].view());
    REQUIRE(response);
    REQUIRE_EQ(response.control.timestamp.value(), 1100000U);
    const auto retry = caller.retry(listener_start);
    REQUIRE_EQ(retry.size, 1U);
    const auto repeated = decode_handshake_datagram(retry.outgoing[0].view());
    REQUIRE(repeated);
    REQUIRE_EQ(repeated.control.timestamp.value(), 1100000U);
}

TEST(peer_auth_public_npd_bidirectional_round_trip)
{
    for (const int listener_policy : {ROBOTWEAX_SRT_EXTENSION_REQUIRED,
             ROBOTWEAX_SRT_EXTENSION_IF_OFFERED}) {
        PublicPeerSockets sockets;
        const int required = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_ROBOTWEAX_NPD_POLICY,
                       &required, sizeof(required)),
            0);
        REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_ROBOTWEAX_NPD_POLICY,
                       &listener_policy, sizeof(listener_policy)),
            0);
        sockets.listen();
        REQUIRE_EQ(sockets.connect(), 0);
        sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
        REQUIRE(sockets.child != SRT_INVALID_SOCK);
        std::array<char, 188> payload {};
        payload.fill(static_cast<char>(0xff));
        payload[0] = 0x47;
        payload[1] = 0x1f;
        payload[2] = static_cast<char>(0xff);
        payload[3] = 0x10;
        for (const auto sender : {sockets.caller, sockets.child}) {
            const auto receiver =
                sender == sockets.caller ? sockets.child : sockets.caller;
            REQUIRE_EQ(
                srt_sendmsg(sender, payload.data(), payload.size(), -1, 0),
                188);
            std::array<char, 1500> received {};
            REQUIRE_EQ(
                srt_recvmsg(receiver, received.data(), received.size()), 188);
            REQUIRE(
                std::equal(payload.begin(), payload.end(), received.begin()));
            ROBOTWEAX_SRT_NPD_STATS_V1 stats {};
            int size = sizeof(stats);
            REQUIRE_EQ(srt_getsockflag(
                           sender, SRTO_ROBOTWEAX_NPD_STATS, &stats, &size),
                0);
            REQUIRE_EQ(stats.deleted_units, 1U);
        }
    }
}

TEST(peer_auth_public_connected_sockets_erase_passphrase_in_options)
{
    PublicPeerSockets sockets;
    sockets.listen();
    REQUIRE_EQ(sockets.connect(), 0);
    sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
    REQUIRE(sockets.child != SRT_INVALID_SOCK);
    for (const auto sock : {sockets.caller, sockets.child}) {
        const auto rec = compat::SocketRegistry::instance().find(sock);
        REQUIRE(rec != nullptr);
        {
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->native_options.passphrase().empty());
            REQUIRE(rec->native_options.encryption_enabled());
        }
        const int drop_delay = 50;
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_SNDDROPDELAY, &drop_delay,
                       sizeof(drop_delay)),
            0);
    }
}
TEST(g1_selected_identity_is_copied_from_successfully_configured_exchange)
{
    pa::Exchange child(default_crypto_provider(), false);
    REQUIRE(!child.selected_local_identity());
    auto identity = scalar(2);
    REQUIRE_EQ(child.configure(identity, public_key(1)), Error::none);
    pa::Digest expected {};
    REQUIRE_EQ(
        default_crypto_provider().sha256(public_key(2), expected), Error::none);
    const auto selected = child.selected_local_identity();
    REQUIRE(selected);
    REQUIRE_EQ(*selected, expected);
    identity = scalar(3); // mutation of input is not a new child selection
    REQUIRE_EQ(*child.selected_local_identity(), expected);
    child.abort();
    REQUIRE(!child.selected_local_identity());
    REQUIRE_EQ(*selected, expected); // owned public value remains usable
    pa::Exchange refused(default_crypto_provider(), false);
    REQUIRE_EQ(refused.configure(scalar(2), {}), Error::invalid_key_material);
    REQUIRE(!refused.selected_local_identity());
}
TEST(
    g1_selected_identity_survives_key_install_without_retaining_exchange_secret)
{
    AdmissionPair p;
    REQUIRE(!p.listener.selected_local_identity());
    p.proofs(); // install_keys erases Exchange's secret schedule and identity handle
    pa::Digest expected {};
    REQUIRE_EQ(
        default_crypto_provider().sha256(public_key(2), expected), Error::none);
    REQUIRE(p.listener.selected_local_identity());
    REQUIRE_EQ(*p.listener.selected_local_identity(), expected);
    REQUIRE(!p.listener.ready_to_publish(
        p.now)); // selected is not admission/proof publication
    p.listener.abort();
    REQUIRE(!p.listener.selected_local_identity());
}

TEST(g1_T09a_distinct_actual_exchange_objects_have_distinct_labels)
{
    pa::Exchange a(default_crypto_provider(), false),
        b(default_crypto_provider(), false);
    REQUIRE(a.object_id());
    REQUIRE(b.object_id());
    REQUIRE(!(a.object_id() == b.object_id()));
    REQUIRE_EQ(a.object_id()->process, b.object_id()->process);
    REQUIRE_EQ(a.configure(scalar(2), public_key(1)), Error::none);
    REQUIRE_EQ(b.configure(scalar(2), public_key(1)), Error::none);
    REQUIRE_EQ(a.selected_local_identity(), b.selected_local_identity());
    REQUIRE(!(a.object_id() == b.object_id()));
}
TEST(g1_T09b_same_actual_exchange_label_survives_secret_cleanup)
{
    pa::Exchange a(default_crypto_provider(), false);
    const auto id = a.object_id();
    REQUIRE(id);
    REQUIRE_EQ(a.configure(scalar(2), public_key(1)), Error::none);
    REQUIRE_EQ(a.object_id(), id);
    a.abort();
    REQUIRE_EQ(a.object_id(), id);
    REQUIRE(!a.selected_local_identity()); // object existence is not proof
}
TEST(
    g1_context_session_label_starts_at_allocation_and_is_historical_after_release)
{
    PacketAdmissionPair a, b;
    REQUIRE(a.listener.exchange_object_id());
    REQUIRE(!a.listener.crypto_object_id());
    a.proofs();
    b.proofs();
    const auto exchange = a.listener.exchange_object_id(),
               crypto = a.listener.crypto_object_id();
    REQUIRE(crypto);
    REQUIRE(!(exchange == crypto));
    REQUIRE(!(crypto == b.listener.crypto_object_id()));
    a.confirm_keys();
    auto owned = a.listener.release_crypto(a.now);
    REQUIRE(owned);
    REQUIRE_EQ(a.listener.crypto_object_id(), crypto);
    owned.reset(); // label is historical, not a runtime object lifetime query
    REQUIRE_EQ(a.listener.crypto_object_id(), crypto);
    a.listener.abort();
    REQUIRE(!a.listener.crypto_object_id());
    REQUIRE_EQ(a.listener.exchange_object_id(), exchange);
}

namespace {
// Actual UDP peers, actual listener callback and acceptance; no AG1 reservation.
struct G1ListenerFixture {
    PublicPeerSockets sockets;
    struct Child {
        std::shared_ptr<compat::SocketRecord> record;
        std::shared_ptr<compat::PeerSetupObservation> observation;
        SRTSOCKET handle = SRT_INVALID_SOCK;
    };
    std::mutex mutex;
    std::vector<Child> children;
    bool same_key, use_defaults;
    unsigned first_key = 2;
    G1ListenerFixture(bool same, bool defaults, unsigned selected_first = 2)
        : same_key(same)
        , use_defaults(defaults)
        , first_key(selected_first)
    {
        constexpr std::string_view password = "packet adapter test passphrase";
        REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_PASSPHRASE,
                       password.data(), password.size()),
            0);
        REQUIRE_EQ(srt_listen_callback(sockets.listener, observe, this), 0);
        sockets.listen();
    }
    ~G1ListenerFixture()
    {
        // Close stops callback/setup owners before fixture storage disappears.
        (void)srt_close(sockets.listener);
        for (const auto& c : children)
            (void)srt_close(c.handle);
    }
    static int observe(
        void* opaque, SRTSOCKET handle, int, const sockaddr*, const char*)
    {
        auto& f = *static_cast<G1ListenerFixture*>(opaque);
        try {
            auto record = compat::SocketRegistry::instance().find(handle);
            if (!record)
                return -1;
            auto observation = std::make_shared<compat::PeerSetupObservation>();
            std::size_t index;
            {
                std::lock_guard lock(f.mutex);
                index = f.children.size();
            }
            if (index >= 2)
                return -1;
            if (!f.use_defaults) {
                const auto identity =
                    scalar(index == 0 || f.same_key ? f.first_key : 3);
                if (srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                        identity.data(), 32)
                    != 0)
                    return -1;
            }
            {
                std::lock_guard lock(record->mutex);
                record->peer_setup_fixture = observation;
            }
            {
                std::lock_guard lock(f.mutex);
                f.children.push_back({record, observation, handle});
            }
            return 0;
        } catch (...) {
            return -1;
        }
    }
    Child child(std::size_t i)
    {
        std::lock_guard lock(mutex);
        REQUIRE(i < children.size());
        return children[i];
    }
    compat::PeerSetupObservation read(std::size_t i)
    {
        auto c = child(i);
        std::lock_guard lock(c.record->mutex);
        REQUIRE(!c.record->ag1_observer);
        return *c.observation;
    }
    void no_accept()
    {
        const bool async = false;
        REQUIRE_EQ(srt_setsockflag(
                       sockets.listener, SRTO_RCVSYN, &async, sizeof(async)),
            0);
        REQUIRE_EQ(
            srt_accept(sockets.listener, nullptr, nullptr), SRT_INVALID_SOCK);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    }
    SRTSOCKET accept(std::size_t i)
    {
        const bool blocking = true;
        REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_RCVSYN, &blocking,
                       sizeof(blocking)),
            0);
        const auto result = srt_accept(sockets.listener, nullptr, nullptr);
        REQUIRE_EQ(result, child(i).handle);
        std::array<std::byte, 64> peer {};
        int length = 64;
        REQUIRE_EQ(srt_getsockflag(result, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       peer.data(), &length),
            0);
        REQUIRE_EQ(peer, public_key(1));
        return result;
    }
};
struct G1ControlledCaller {
    SocketOptions options;
    std::unique_ptr<PeerHandshake> handshake;
    UdpSocket udp;
    IpEndpoint destination;
    PeerHandshake::Result held;
    PeerHandshake::Time deadline;
    unsigned receive_index = 0;
    std::uint32_t fixture_socket_id = 0;
    bool completing = false;
    explicit G1ControlledCaller(
        const sockaddr_in& address, unsigned key, std::uint32_t socket_id)
        : options(peer_handshake_options(true))
        , destination(IpEndpoint::loopback(ntohs(address.sin_port)))
    {
        REQUIRE_EQ(options.set_peer_authentication_trusted(public_key(key)),
            Error::none);
        fixture_socket_id = socket_id;
        auto config = peer_handshake_configuration(true, options);
        config.local_socket_id = socket_id;
        handshake = std::make_unique<PeerHandshake>(config, options);
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
    }
    void send(const PeerHandshake::Result& result)
    {
        for (std::size_t i = 0; i < result.size; ++i)
            REQUIRE(udp.send_to(result.outgoing[i].view(), destination));
    }
    PeerHandshake::Result receive()
    {
        REQUIRE(std::chrono::steady_clock::now() < deadline);
        ++receive_index;
        if (!udp.wait_readable(1000).ready)
            throw std::runtime_error("G1 fixture caller "
                + std::to_string(fixture_socket_id)
                + (completing ? " completion" : " selection") + " receive "
                + std::to_string(receive_index) + " timed out");
        std::array<std::byte, 1500> wire {};
        auto received = udp.receive_from(wire);
        REQUIRE(received);
        auto result = handshake->receive(
            std::span {wire}.first(received.bytes_transferred),
            std::chrono::steady_clock::now());
        REQUIRE(!result.failed);
        return result;
    }
    void select()
    {
        auto now = std::chrono::steady_clock::now();
        deadline = now + std::chrono::seconds(5);
        send(handshake->start(now, deadline));
        // M3+KMREQ are withheld. Receipt and verification of M2 establishes
        // actual selection before the test changes defaults or chooses order.
        for (;;) {
            auto result = receive();
            if (result.size == 2) {
                held = std::move(result);
                break;
            }
            send(result);
        }
        REQUIRE(!handshake->ready(std::chrono::steady_clock::now()));
    }
    void finish(unsigned expected_key)
    {
        completing = true;
        send(held);
        while (!handshake->ready(std::chrono::steady_clock::now()))
            send(receive());
        REQUIRE(
            equal(handshake->peer_public_key(std::chrono::steady_clock::now()),
                public_key(expected_key)));
    }
};
void g1_actual_listener_pair(bool reverse, bool same, bool defaults)
{
    G1ListenerFixture f(same, defaults);
    G1ControlledCaller a(f.sockets.address, 2, 12001),
        b(f.sockets.address, same ? 2 : 3, 12002);
    a.select();
    auto selected_a = f.read(0);
    REQUIRE(selected_a.selected);
    REQUIRE(selected_a.exchange);
    REQUIRE(!selected_a.crypto);
    REQUIRE(!selected_a.gone);
    pa::Digest expected_a {}, expected_b {};
    REQUIRE_EQ(default_crypto_provider().sha256(public_key(2), expected_a),
        Error::none);
    REQUIRE_EQ(
        default_crypto_provider().sha256(public_key(same ? 2 : 3), expected_b),
        Error::none);
    REQUIRE_EQ(*selected_a.selected, expected_a);
    if (defaults) {
        REQUIRE_EQ(srt_setsockflag(f.sockets.listener,
                       SRTO_ROBOTWEAX_PEERAUTH_KEY, scalar(3).data(), 32),
            0);
        REQUIRE_EQ(f.read(0).selected, selected_a.selected);
        f.no_accept();
        a.finish(2);
        f.accept(0);
        // The current listener admits only one pending setup. T08 needs a
        // later child, not simultaneous pending children or reversed finish.
        f.no_accept();
    }
    b.select();
    auto selected_b = f.read(1);
    REQUIRE(selected_b.exchange);
    REQUIRE(selected_b.selected);
    REQUIRE_EQ(*selected_b.selected, expected_b);
    REQUIRE_EQ(f.read(0).selected, selected_a.selected);
    REQUIRE(!(selected_a.exchange == selected_b.exchange));
    REQUIRE(f.child(0).observation.get() != f.child(1).observation.get());
    f.no_accept();
    if (defaults) {
        b.finish(3);
        f.accept(1);
    } else if (reverse) {
        b.finish(same ? 2 : 3);
        f.accept(1);
        f.no_accept();
        a.finish(2);
        f.accept(0);
    } else {
        a.finish(2);
        f.accept(0);
        f.no_accept();
        b.finish(same ? 2 : 3);
        f.accept(1);
    }
    auto final_a = f.read(0), final_b = f.read(1);
    REQUIRE_EQ(final_a.selected, selected_a.selected);
    REQUIRE_EQ(final_b.selected, selected_b.selected);
    REQUIRE_EQ(final_a.exchange, selected_a.exchange);
    REQUIRE_EQ(final_b.exchange, selected_b.exchange);
    REQUIRE(final_a.crypto);
    REQUIRE(final_b.crypto);
    REQUIRE(!(final_a.crypto == final_b.crypto));
    REQUIRE(!(final_a.exchange == final_a.crypto));
    {
        auto listener =
            compat::SocketRegistry::instance().find(f.sockets.listener);
        std::lock_guard lock(listener->mutex);
        REQUIRE(!listener->ag1_observer);
    }
    REQUIRE_EQ(srt_close(f.child(0).handle), 0);
    REQUIRE(f.read(0).gone);
    REQUIRE(!f.read(0).selected);
    REQUIRE(!f.read(0).crypto);
    REQUIRE_EQ(f.read(1).selected, final_b.selected);
    REQUIRE(!f.read(1).gone);
}
}
TEST(g1_T05a_real_listener_distinct_keys_complete_a_then_b)
{
    SKIP_UNLESS(false,
        "BLOCKED: one active listener setup; scope decision required, not "
        "accepted G1 evidence");
    g1_actual_listener_pair(false, false, false);
}
TEST(g1_T05b_real_listener_distinct_keys_complete_b_then_a)
{
    SKIP_UNLESS(false,
        "BLOCKED: one active listener setup; scope decision required, not "
        "accepted G1 evidence");
    g1_actual_listener_pair(true, false, false);
}
TEST(g1_T05c_real_listener_same_key_distinct_child_and_crypto_objects)
{
    SKIP_UNLESS(false,
        "BLOCKED pending T05 disposition; sequential substitute not approved");
    g1_actual_listener_pair(false, true, false);
}
TEST(g1_T08a_real_selected_child_survives_listener_default_change)
{
    SKIP_UNLESS(false,
        "BLOCKED: public pre-connection guard rejects live listener key "
        "change; scope decision required");
    g1_actual_listener_pair(false, false, true);
}
TEST(g1_T08b_real_later_child_uses_changed_listener_default)
{
    SKIP_UNLESS(false,
        "BLOCKED: public pre-connection guard rejects live listener key "
        "change; scope decision required");
    g1_actual_listener_pair(true, false, true);
}

TEST(g1_single_real_child_copy_out_matches_proof_and_closes_without_pool)
{
    G1ListenerFixture f(false, false);
    G1ControlledCaller a(f.sockets.address, 2, 12001);
    a.select();
    const auto selected = f.read(0);
    REQUIRE(selected.selected);
    REQUIRE(selected.exchange);
    REQUIRE(!selected.crypto);
    pa::Digest expected {};
    REQUIRE_EQ(
        default_crypto_provider().sha256(public_key(2), expected), Error::none);
    REQUIRE_EQ(*selected.selected, expected);
    REQUIRE(!selected.gone);
    f.no_accept();
    a.finish(2);
    f.accept(0);
    const auto completed = f.read(0);
    REQUIRE_EQ(completed.selected, selected.selected);
    REQUIRE_EQ(completed.exchange, selected.exchange);
    REQUIRE(completed.crypto);
    REQUIRE(!(completed.crypto == completed.exchange));
    REQUIRE_EQ(srt_close(f.child(0).handle), 0);
    const auto closed = f.read(0);
    REQUIRE(closed.gone);
    REQUIRE(!closed.selected);
    REQUIRE(!closed.exchange);
    REQUIRE(!closed.crypto);
}

namespace {
void g1_real_wrong_pin(unsigned listener_key, unsigned wrong_pin)
{
    G1ListenerFixture f(false, false, listener_key);
    G1ControlledCaller caller(f.sockets.address, wrong_pin, 13001);
    const auto now = std::chrono::steady_clock::now();
    caller.deadline = now + std::chrono::seconds(5);
    caller.send(caller.handshake->start(now, caller.deadline));
    caller.send(caller.receive()); // actual cookie response produces M1
    REQUIRE(caller.udp.wait_readable(1000).ready);
    std::array<std::byte, 1500> wire {};
    const auto received = caller.udp.receive_from(wire);
    REQUIRE(received);
    const auto rejected = caller.handshake->receive(
        std::span {wire}.first(received.bytes_transferred),
        std::chrono::steady_clock::now());
    REQUIRE(rejected.failed);
    REQUIRE(!rejected.ready);
    REQUIRE_EQ(rejected.size, 0U);
    REQUIRE(caller.handshake->peer_public_key(std::chrono::steady_clock::now())
            .empty());
    REQUIRE(
        !caller.handshake->release_crypto(std::chrono::steady_clock::now()));
    REQUIRE(!caller.handshake->crypto_object_id());
    const auto selected = f.read(0);
    REQUIRE(selected.selected);
    REQUIRE(!selected.crypto);
    pa::Digest expected {};
    REQUIRE_EQ(
        default_crypto_provider().sha256(public_key(listener_key), expected),
        Error::none);
    REQUIRE_EQ(
        *selected.selected, expected); // local selection, never remote proof
    f.no_accept();
    auto child = f.child(0);
    {
        std::lock_guard lock(child.record->mutex);
        REQUIRE(!child.record->has_authenticated_peer);
        REQUIRE(!child.record->ag1_observer);
    }
    REQUIRE_EQ(srt_close(child.handle), 0);
    REQUIRE(f.read(0).gone);
    REQUIRE(!f.read(0).selected);
}
}
TEST(g1_T06a_real_caller_pins_other_listener_key)
{
    g1_real_wrong_pin(2, 3);
}
TEST(g1_T06b_real_caller_reverse_wrong_listener_pin)
{
    g1_real_wrong_pin(3, 2);
}

TEST(g1_T10b_structural_peer_group_offer_refused_before_listener_crypto)
{
    PacketAdmissionPair p;
    p.discovery();
    auto group_offer = p.offer.outgoing[0];
    const GroupMembership membership {.group_id = group_handle_mask | 17U,
        .type = GroupType::backup,
        .flags = 0U,
        .weight = 1U};
    const auto added = encode_group_membership(
        membership, std::span {group_offer.bytes}.subspan(group_offer.size));
    REQUIRE(added);
    group_offer.size += added.bytes_written;
    const auto decoded = decode_handshake_datagram(group_offer.view());
    REQUIRE(decoded);
    REQUIRE(decoded.message.has_group_membership);
    REQUIRE(decoded.message.has_peer_authentication);
    REQUIRE_EQ(decoded.message.group_membership.type, GroupType::backup);
    REQUIRE_EQ(
        pa::validate_payload(decoded.message.peer_authentication_payload.view(),
            pa::Message::offer),
        Error::none);
    REQUIRE_EQ(p.lp.operations, 0U);
    const auto rejected = p.listener.receive(group_offer.view(), p.now);
    REQUIRE(rejected.failed);
    REQUIRE_EQ(rejected.error, Error::authentication_failure);
    REQUIRE_EQ(rejected.size, 0U);
    REQUIRE(!rejected.ready);
    REQUIRE_EQ(p.lp.operations,
        0U); // valid parser path, then profile guard before configure
    REQUIRE(!p.listener.selected_local_identity());
    REQUIRE(!p.listener.crypto_object_id());
    REQUIRE(p.listener.peer_public_key(p.now).empty());
    REQUIRE(!p.listener.release_crypto(p.now));
}
TEST(g1_T10c_internal_group_negotiator_refused_before_callback_or_proof)
{
    auto options = peer_handshake_options(false);
    auto configuration = peer_handshake_configuration(false, options);
    bool called = false;
    configuration.group_membership_context = &called;
    configuration.group_membership_negotiator =
        +[](const GroupMembership&, GroupMembership&, void* context) noexcept {
            *static_cast<bool*>(context) = true;
            return true;
        };
    TrackingProvider provider;
    PeerHandshake listener(configuration, options, provider);
    const PeerHandshake::Time now {};
    const auto refused = listener.start(now, now + std::chrono::seconds(5));
    REQUIRE(refused.failed);
    REQUIRE_EQ(refused.error, Error::invalid_state);
    REQUIRE_EQ(refused.size, 0U);
    REQUIRE(!called);
    REQUIRE_EQ(provider.operations, 0U);
    REQUIRE(!listener.selected_local_identity());
    REQUIRE(!listener.crypto_object_id());
    // Same otherwise valid options and setup without negotiation are accepted.
    configuration.group_membership_negotiator = nullptr;
    configuration.group_membership_context = nullptr;
    PeerHandshake ordinary(configuration, options, provider);
    REQUIRE(!ordinary.start(now, now + std::chrono::seconds(5)).failed);
}
namespace {
void check_real_child_close_and_replacement()
{
    G1ListenerFixture f(false, false);
    G1ControlledCaller a(f.sockets.address, 2, 14001);
    a.select();
    a.finish(2);
    f.accept(0);
    const auto old = f.read(0);
    REQUIRE(old.exchange);
    REQUIRE(old.crypto);
    const auto old_handle = f.child(0).handle;
    REQUIRE_EQ(srt_close(old_handle), 0);
    REQUIRE(f.read(0).gone);
    G1ControlledCaller b(f.sockets.address, 3, 14002);
    b.select();
    b.finish(3);
    f.accept(1);
    const auto replacement = f.read(1);
    REQUIRE(replacement.exchange);
    REQUIRE(replacement.crypto);
    REQUIRE(f.child(1).handle
        != old_handle); // native registry intentionally never reissues handles
    REQUIRE(!(old.exchange == replacement.exchange));
    REQUIRE(!(old.crypto == replacement.crypto));
    REQUIRE_EQ(old.exchange->process, replacement.exchange->process);
    REQUIRE(f.read(0).gone);
    REQUIRE(!f.read(0).exchange);
    REQUIRE(!f.read(0).crypto);
    REQUIRE(!replacement.gone);
    REQUIRE_EQ(old.crypto->process, replacement.crypto->process);
    REQUIRE(replacement.exchange->object > old.exchange->object);
    REQUIRE(replacement.crypto->object > old.crypto->object);
    REQUIRE(old.exchange->generation != 0U);
    REQUIRE(old.crypto->generation != 0U);
    REQUIRE(replacement.exchange->generation != 0U);
    REQUIRE(replacement.crypto->generation != 0U);
}
} // namespace

TEST(g1_real_child_close_and_replacement_keep_old_observation_gone)
{
    check_real_child_close_and_replacement();
}

TEST(g1_T09c1_real_child_close_replacement)
{
    check_real_child_close_and_replacement();
}

namespace {
void g1_cancel_independent_adapter(bool cancel_a)
{
    PacketAdmissionPair a, b;
    for (auto* p : {&a, &b}) {
        p->discovery();
        p->response = p->listener.receive(p->offer.outgoing[0].view(), p->now);
        REQUIRE(!p->response.failed);
        REQUIRE_EQ(p->response.size, 1U);
        REQUIRE(p->listener.selected_local_identity());
    }
    auto& cancelled = cancel_a ? a : b;
    auto& survivor = cancel_a ? b : a;
    const auto selected = survivor.listener.selected_local_identity();
    const auto identity = survivor.listener.exchange_object_id();
    REQUIRE(identity);
    REQUIRE(!(identity == cancelled.listener.exchange_object_id()));
    cancelled.listener.abort();
    cancelled.caller.abort();
    REQUIRE(!cancelled.listener.selected_local_identity());
    REQUIRE(!cancelled.listener.crypto_object_id());
    REQUIRE(!cancelled.listener.release_crypto(cancelled.now));
    REQUIRE_EQ(cancelled.lp.handles, 0U);
    REQUIRE_EQ(cancelled.cp.handles, 0U);
    survivor.confirmation = survivor.caller.receive(
        survivor.response.outgoing[0].view(), survivor.now);
    REQUIRE(!survivor.confirmation.failed);
    REQUIRE_EQ(survivor.confirmation.size, 2U);
    survivor.listener_keys = survivor.listener.receive(
        survivor.confirmation.outgoing[0].view(), survivor.now);
    REQUIRE(!survivor.listener_keys.failed);
    REQUIRE_EQ(survivor.listener_keys.size, 1U);
    survivor.confirm_keys();
    REQUIRE_EQ(survivor.listener.selected_local_identity(), selected);
    REQUIRE_EQ(survivor.listener.exchange_object_id(), identity);
    REQUIRE(
        equal(survivor.listener.peer_public_key(survivor.now), public_key(1)));
    REQUIRE(
        equal(survivor.caller.peer_public_key(survivor.now), public_key(2)));
    REQUIRE(survivor.listener.release_crypto(survivor.now));
    REQUIRE(!cancelled.listener.selected_local_identity());
    REQUIRE(!cancelled.listener.crypto_object_id());
    REQUIRE(cancelled.listener.peer_public_key(cancelled.now).empty());
    REQUIRE(cancelled.caller.peer_public_key(cancelled.now).empty());
    REQUIRE(!cancelled.listener.release_crypto(cancelled.now));
    REQUIRE(!cancelled.caller.release_crypto(cancelled.now));
    REQUIRE_EQ(cancelled.lp.handles, 0U);
    REQUIRE_EQ(cancelled.cp.handles, 0U);
}
}
// Frozen T07a/b coverage is limited to independent ordinary adapters.
TEST(g1_cancel_adapter_a_after_selection_b_survives)
{
    g1_cancel_independent_adapter(true);
}
TEST(g1_cancel_adapter_b_after_selection_a_survives)
{
    g1_cancel_independent_adapter(false);
}

TEST(g1_observer_same_exchange_crypto_progression_preserves_precrypto_lease)
{
    namespace ag = robotweax::srt::compat::ag1;
    AdmissionPair p;
    p.configure();
    p.offer();
    p.response();
    auto record = std::make_shared<robotweax::srt::compat::SocketRecord>();
    record->state = SRTS_LISTENING;
    auto owner = ag::ListenerObserver::register_listener(record);
    REQUIRE(owner);
    auto child = owner->reserve(ag::ChildKind::authenticated_group);
    REQUIRE_EQ(child.child->publish(p.listener), ag::ObserveStatus::available);
    auto before = child.child->acquire();
    REQUIRE(before.lease);
    REQUIRE(!before.lease->read().snapshot.crypto_object);
    p.confirmation();
    REQUIRE_EQ(p.listener.accept_confirmation(p.m3, p.now), Error::none);
    REQUIRE(p.listener.crypto_object_id());
    REQUIRE_EQ(child.child->publish(p.listener), ag::ObserveStatus::available);
    auto after = child.child->acquire();
    REQUIRE(after.lease);
    REQUIRE_EQ(after.lease->read().snapshot.exchange_object,
        before.lease->read().snapshot.exchange_object);
    REQUIRE_EQ(after.lease->read().snapshot.crypto_object,
        p.listener.crypto_object_id());
    REQUIRE(!before.lease->read().snapshot.crypto_object);
    REQUIRE_EQ(before.lease->read().snapshot.revision, 1U);
    REQUIRE_EQ(after.lease->read().snapshot.revision, 2U);
}

namespace {
// FA-2 is private test data. No socket, registry, membership or KM API consumes it.
struct Fa2Binding {
    pa::Digest context {std::byte {0x90}, std::byte {0xdc}, std::byte {0xb9},
        std::byte {0xe1}, std::byte {0xfc}, std::byte {0xd8}, std::byte {0x7f},
        std::byte {0x51}, std::byte {0x1d}, std::byte {0x27}, std::byte {0xf4},
        std::byte {0x16}, std::byte {0xaa}, std::byte {0x0f}, std::byte {0x8e},
        std::byte {0x0a}, std::byte {0x1b}, std::byte {0xb8}, std::byte {0xdc},
        std::byte {0xc8}, std::byte {0x68}, std::byte {0x14}, std::byte {0x29},
        std::byte {0x7a}, std::byte {0x82}, std::byte {0x22}, std::byte {0x9c},
        std::byte {0x71}, std::byte {0x90}, std::byte {0xc1}, std::byte {0x85},
        std::byte {0x4b}};
    std::array<std::byte, 16> incarnation {std::byte {1}, std::byte {2},
        std::byte {3}, std::byte {4}, std::byte {5}, std::byte {6},
        std::byte {7}, std::byte {8}, std::byte {9}, std::byte {10},
        std::byte {11}, std::byte {12}, std::byte {13}, std::byte {14},
        std::byte {15}, std::byte {16}};
    std::uint32_t caller_group = 0x40000011;
    std::uint32_t listener_group = 0x40000022;
    std::uint8_t slot = 0;
    std::uint16_t revision = 1;
    friend bool operator==(const Fa2Binding&, const Fa2Binding&) = default;
};

using Fa2Bytes = std::vector<std::byte>;
using Fa2Time = pa::Admission::Time;
using Fa2Phase = pa::Message;

Fa2Bytes fa2_prefix(Fa2Phase phase, const Fa2Binding& binding)
{
    const bool response = phase == Fa2Phase::response;
    const bool confirmation = phase == Fa2Phase::confirmation;
    std::array<std::byte, 512> storage {};
    std::span<std::byte> tail = storage;
    Handshake h;
    h.encryption_field = 4;
    h.extension_field = handshake_extension_flag_config;
    if (!confirmation)
        h.extension_field |= handshake_extension_flag_handshake;
    h.initial_sequence = SequenceNumber {response ? 200U : 100U};
    h.socket_id = response ? 1002U : 1001U;
    h.syn_cookie = 0x12345678;
    h.request = confirmation ? HandshakeRequest::agreement
                             : HandshakeRequest::conclusion;
    REQUIRE_EQ(encode_handshake(h, tail.first(handshake_size)), Error::none);
    tail = tail.subspan(handshake_size);
    if (!confirmation) {
        HandshakeExtensionParameters parameters;
        parameters.flags = 0x3f;
        const auto params = encode_handshake_parameters(response
                ? HandshakeExtensionType::handshake_response
                : HandshakeExtensionType::handshake_request,
            parameters, tail);
        REQUIRE(params);
        tail = tail.subspan(params.bytes_written);
        const auto stream = encode_stream_id("fa2-proof", tail);
        REQUIRE(stream);
        tail = tail.subspan(stream.bytes_written);
        const auto live = encode_extension_text(
            HandshakeExtensionType::congestion, "live", tail);
        REQUIRE(live);
        tail = tail.subspan(live.bytes_written);
    }
    const GroupMembership group {
        .group_id = response ? binding.listener_group : binding.caller_group,
        .type = GroupType::backup,
        .flags = 0,
        .weight = 0};
    const auto group_record = encode_group_membership(group, tail);
    REQUIRE(group_record);
    REQUIRE_EQ(group_record.bytes_written, 12U);
    tail = tail.subspan(group_record.bytes_written);
    auto ag1 = tail.first(84);
    ag1[0] = std::byte {0x7f};
    ag1[1] = std::byte {0x17};
    ag1[3] = std::byte {20};
    ag1[4] = std::byte(binding.revision >> 8U);
    ag1[5] = std::byte(binding.revision & 0xffU);
    ag1[6] = std::byte(static_cast<unsigned>(phase));
    ag1[7] = std::byte {2}; // Frozen operation byte, not a JOIN action.
    ag1[8] = std::byte {2}; // Backup.
    ag1[9] = std::byte(binding.slot);
    std::copy(binding.incarnation.begin(), binding.incarnation.end(),
        ag1.begin() + 28);
    ag1[45] = std::byte {32};
    std::copy(binding.context.begin(), binding.context.end(), ag1.begin() + 52);
    return {storage.begin(),
        storage.end() - static_cast<std::ptrdiff_t>(tail.size() - ag1.size())};
}

Fa2Bytes fa2_frame(const pa::Record& record, const Fa2Binding& binding)
{
    auto bytes = fa2_prefix(record.message, binding);
    std::array<std::byte, pa::maximum_payload_size> content {}, ext {};
    std::size_t size = 0;
    REQUIRE_EQ(pa::encode_record(record, content, size), Error::none);
    const auto encoded =
        encode_extension(HandshakeExtensionType::peer_authentication,
            std::span {content}.first(size), ext);
    REQUIRE(encoded);
    bytes.insert(bytes.end(), ext.begin(),
        ext.begin() + static_cast<std::ptrdiff_t>(encoded.bytes_written));
    return bytes;
}

bool fa2_matches(
    std::span<const std::byte> bytes, Fa2Phase phase, const Fa2Binding& binding)
{
    const auto prefix = fa2_prefix(phase, binding);
    return bytes.size() == prefix.size() + 4 + pa::content_size(phase)
        && std::equal(prefix.begin(), prefix.end(), bytes.begin())
        && pa::validate_payload(bytes, phase) == Error::none;
}

struct Fa2Result {
    pa::Digest proved_caller;
    Fa2Binding group;
    pa::ObjectId attempt;
    Fa2Time deadline;
    friend bool operator==(const Fa2Result&, const Fa2Result&) = default;
};

struct Fa2Attempt {
    TrackingProvider cp, lp;
    pa::Exchange caller {cp, true}, listener {lp, false};
    Fa2Binding caller_expected, listener_expected;
    Fa2Time start {};
    Fa2Time deadline = start + std::chrono::seconds {5};
    Fa2Bytes m1, m2, m3;
    std::optional<Fa2Result> result;
    unsigned publications = 0;

    Error end_on_refusal(Error error)
    {
        if (error != Error::none) {
            caller.abort();
            listener.abort();
        }
        return error;
    }
    Error configure(unsigned caller_scalar = 11, unsigned caller_pin = 11,
        unsigned listener_pin = 12)
    {
        auto error =
            caller.configure(scalar(caller_scalar), public_key(listener_pin));
        if (error == Error::none) {
            if (caller_pin == 0)
                error = listener.configure(scalar(12), {});
            else
                error = listener.configure(scalar(12), public_key(caller_pin));
        }
        return end_on_refusal(error);
    }
    void offer()
    {
        pa::Record offer;
        REQUIRE_EQ(caller.prepare_offer(32, offer), Error::none);
        m1 = fa2_frame(offer, caller_expected);
        REQUIRE_EQ(caller.bind_offer(m1), Error::none);
    }
    Error respond(Fa2Time now = {})
    {
        if (now >= deadline
            || !fa2_matches(m1, Fa2Phase::offer, listener_expected))
            return end_on_refusal(Error::authentication_failure);
        pa::Record response;
        auto error = listener.prepare_response(m1, 32, response);
        if (error == Error::none) {
            m2 = fa2_frame(response, listener_expected);
            error = listener.seal_response(m2);
        }
        return end_on_refusal(error);
    }
    Error confirm(Fa2Time now = {})
    {
        if (now >= deadline
            || !fa2_matches(m2, Fa2Phase::response, caller_expected))
            return end_on_refusal(Error::authentication_failure);
        pa::Record confirmation;
        auto error = caller.prepare_confirmation(m2, confirmation);
        if (error == Error::none) {
            m3 = fa2_frame(confirmation, caller_expected);
            error = caller.seal_confirmation(m3, passphrase());
        }
        return end_on_refusal(error);
    }
    Error verify(std::span<const std::byte> message, Fa2Time now)
    {
        if (result) {
            if (now >= deadline)
                return Error::invalid_state;
            return listener.accept_confirmation(message, passphrase());
        }
        if (now >= deadline
            || !fa2_matches(message, Fa2Phase::confirmation, listener_expected))
            return end_on_refusal(Error::authentication_failure);
        auto error = listener.accept_confirmation(message, passphrase());
        if (error != Error::none)
            return end_on_refusal(error);
        pa::Digest key_id {};
        auto attempt = listener.object_id();
        error = lp.sha256(listener.peer_public_key(), key_id);
        if (error != Error::none || !attempt)
            return end_on_refusal(Error::cryptographic_failure);
        result = Fa2Result {key_id, listener_expected, *attempt, deadline};
        ++publications;
        return Error::none;
    }
    void prepare()
    {
        REQUIRE_EQ(configure(), Error::none);
        offer();
        REQUIRE_EQ(respond(), Error::none);
        REQUIRE_EQ(confirm(), Error::none);
    }
    void assert_refused() const
    {
        REQUIRE(!result);
        REQUIRE_EQ(publications, 0U);
        REQUIRE(listener.failed());
        REQUIRE(caller.failed());
    }
};

void fa2_dump(std::string_view label, std::span<const std::byte> bytes)
{
    constexpr std::string_view hex = "0123456789abcdef";
    std::cout << "[FA2] " << label << ' ';
    for (auto value : bytes) {
        const auto n = std::to_integer<unsigned>(value);
        std::cout << hex[n >> 4U] << hex[n & 15U];
    }
    std::cout << '\n';
}
}

TEST(g2_fa2_P1_correct_pins_and_group)
{
    Fa2Attempt proof;
    proof.cp.fixed_ephemeral = 21;
    proof.lp.fixed_ephemeral = 22;
    proof.cp.fixed_nonce = std::byte {0x31};
    proof.lp.fixed_nonce = std::byte {0x32};
    proof.prepare();
    REQUIRE_EQ(proof.verify(proof.m3, proof.start), Error::none);
    REQUIRE(proof.result);
    REQUIRE_EQ(proof.publications, 1U);
    REQUIRE(!proof.listener.failed());
    REQUIRE(!proof.caller.failed());
    pa::Digest expected {}, hl {}, hc {};
    REQUIRE_EQ(proof.lp.sha256(public_key(11), expected), Error::none);
    const auto& [proved_caller, group, attempt, deadline] = *proof.result;
    REQUIRE_EQ(proved_caller, expected);
    REQUIRE_EQ(group, Fa2Binding {});
    REQUIRE_EQ(attempt, *proof.listener.object_id());
    REQUIRE_EQ(deadline, proof.deadline);
    REQUIRE_EQ(
        pa::listener_transcript(proof.lp, proof.m1, proof.m2, hl), Error::none);
    REQUIRE_EQ(
        pa::caller_transcript(proof.lp, proof.m1, proof.m2, proof.m3, hc),
        Error::none);
    fa2_dump("M1", proof.m1);
    fa2_dump("M2", proof.m2);
    fa2_dump("M3", proof.m3);
    fa2_dump("HL", hl);
    fa2_dump("HC", hc);
    fa2_dump("listener_signature", std::span {proof.m2}.last<96>().first<64>());
    fa2_dump("caller_signature", std::span {proof.m3}.last<96>().first<64>());
    fa2_dump("listener_public_key", public_key(12));
    fa2_dump("caller_public_key", public_key(11));
}

TEST(g2_fa2_N1_wrong_caller_key)
{
    Fa2Attempt p;
    REQUIRE_EQ(p.configure(13), Error::none);
    p.offer();
    REQUIRE_EQ(p.respond(), Error::authentication_failure);
    p.assert_refused();
}
TEST(g2_fa2_N1b_pinned_hint_wrong_m3_signer)
{
    Fa2Attempt proof;
    REQUIRE_EQ(proof.configure(), Error::none);
    proof.offer();

    const auto pinned_key = public_key(11);
    const auto wrong_key = public_key(13);
    auto& provider = default_crypto_provider();
    pa::Digest pinned_id {};
    REQUIRE_EQ(provider.sha256(pinned_key, pinned_id), Error::none);
    pa::Record offer;
    REQUIRE_EQ(pa::decode_record(
                   std::span {proof.m1}.last(pa::content_size(Fa2Phase::offer)),
                   offer),
        Error::none);
    REQUIRE_EQ(offer.key_identifier, pinned_id);

    REQUIRE_EQ(proof.respond(), Error::none); // Listener accepted M1.
    REQUIRE_EQ(proof.confirm(), Error::none); // Caller accepted M2.
    REQUIRE(!proof.result);

    pa::Digest hc {};
    REQUIRE_EQ(
        pa::caller_transcript(provider, proof.m1, proof.m2, proof.m3, hc),
        Error::none);
    // Use the released caller signing context and the same transcript.
    constexpr std::string_view role =
        "Robotweax SRT peer authentication 1, caller";
    Fa2Bytes signed_bytes(64, std::byte {0x20});
    const auto context = std::as_bytes(std::span {role.data(), role.size()});
    signed_bytes.insert(signed_bytes.end(), context.begin(), context.end());
    signed_bytes.push_back(std::byte {});
    signed_bytes.insert(signed_bytes.end(), hc.begin(), hc.end());

    std::unique_ptr<P256Key> wrong_signer;
    REQUIRE_EQ(provider.import_p256_key(scalar(13), wrong_signer), Error::none);
    REQUIRE(wrong_signer);
    auto signature = std::span {proof.m3}.last<96>().first<64>();
    REQUIRE_EQ(wrong_signer->sign_sha256(signed_bytes, signature), Error::none);
    pa::canonicalize_signature(signature);
    REQUIRE(pa::canonical_signature(signature));
    REQUIRE_EQ(provider.verify_p256_sha256(wrong_key, signed_bytes, signature),
        Error::none);
    REQUIRE(provider.verify_p256_sha256(pinned_key, signed_bytes, signature)
        != Error::none);

    // A rejected signature cannot reach the passphrase-dependent tag check.
    const auto verifications = proof.lp.verifications;
    const auto derivations = proof.lp.derivations;
    REQUIRE_EQ(
        proof.verify(proof.m3, proof.start), Error::authentication_failure);
    REQUIRE_EQ(proof.lp.verifications, verifications + 1U);
    REQUIRE_EQ(proof.lp.derivations, derivations);
    proof.assert_refused();
}
TEST(g2_fa2_N2_no_listener_pin)
{
    Fa2Attempt p;
    REQUIRE(p.configure(11, 0) != Error::none);
    p.assert_refused();
}
TEST(g2_fa2_N3_wrong_k1_pin)
{
    Fa2Attempt p;
    REQUIRE_EQ(p.configure(11, 11, 13), Error::none);
    p.offer();
    REQUIRE_EQ(p.respond(), Error::none);
    REQUIRE_EQ(p.confirm(), Error::authentication_failure);
    p.assert_refused();
}

namespace {
void fa2_reject_offer(const Fa2Binding& other)
{
    Fa2Attempt p;
    REQUIRE_EQ(p.configure(), Error::none);
    p.caller_expected = other;
    p.offer();
    REQUIRE_EQ(p.respond(), Error::authentication_failure);
    p.assert_refused();
}
}
TEST(g2_fa2_N4_other_context)
{
    Fa2Binding b;
    b.context[0] ^= std::byte {1};
    fa2_reject_offer(b);
}
TEST(g2_fa2_N5_other_incarnation)
{
    Fa2Binding b;
    b.incarnation[0] ^= std::byte {1};
    fa2_reject_offer(b);
}
TEST(g2_fa2_N6_other_caller_group)
{
    Fa2Binding b;
    ++b.caller_group;
    fa2_reject_offer(b);
}
TEST(g2_fa2_N7_other_listener_group)
{
    Fa2Attempt p;
    REQUIRE_EQ(p.configure(), Error::none);
    ++p.listener_expected.listener_group;
    p.offer();
    REQUIRE_EQ(p.respond(),
        Error::none); // Signed with the correct listener key, wrong Group.
    REQUIRE_EQ(p.confirm(), Error::authentication_failure);
    p.assert_refused();
}
TEST(g2_fa2_N8_other_slot)
{
    Fa2Binding b;
    b.slot = 1;
    fa2_reject_offer(b);
}

TEST(g2_fa2_N9_replays_from_earlier_attempt)
{
    Fa2Attempt old;
    old.prepare();
    REQUIRE_EQ(old.verify(old.m3, old.start), Error::none);
    Fa2Attempt replay_m2;
    REQUIRE_EQ(replay_m2.configure(), Error::none);
    replay_m2.offer();
    replay_m2.m2 = old.m2;
    REQUIRE(replay_m2.confirm() != Error::none);
    replay_m2.assert_refused();
    Fa2Attempt replay_m3;
    replay_m3.prepare();
    REQUIRE(replay_m3.verify(old.m3, replay_m3.start) != Error::none);
    replay_m3.assert_refused();
}

TEST(g2_fa2_N10_deadline_ticks)
{
    constexpr Fa2Time::duration tick {1};
    Fa2Attempt before;
    before.prepare();
    REQUIRE_EQ(before.verify(before.m3, before.deadline - tick), Error::none);
    REQUIRE(before.result);
    REQUIRE(!before.listener.failed());
    for (const auto offset : {Fa2Time::duration::zero(), tick}) {
        Fa2Attempt expired;
        expired.prepare();
        REQUIRE(expired.verify(expired.m3, expired.deadline + offset)
            != Error::none);
        expired.assert_refused();
    }
}

TEST(g2_fa2_N11_duplicate_confirmation)
{
    Fa2Attempt p;
    p.prepare();
    REQUIRE_EQ(p.verify(p.m3, p.start), Error::none);
    const auto first = p.result;
    REQUIRE(first);
    REQUIRE_EQ(p.verify(p.m3, p.start), Error::none);
    auto changed = p.m3;
    changed.back() ^= std::byte {1};
    REQUIRE_EQ(p.verify(changed, p.start), Error::invalid_state);
    REQUIRE_EQ(p.result, first);
    REQUIRE_EQ(p.publications, 1U);
    REQUIRE(!p.listener.failed());
    REQUIRE(!p.caller.failed());
}

TEST(g2_fa2_N12_nonzero_creation_or_create_operation)
{
    for (const auto offset : {7U, 12U}) {
        Fa2Attempt p;
        REQUIRE_EQ(p.configure(), Error::none);
        p.offer();
        const auto ag1 =
            fa2_prefix(Fa2Phase::offer, p.caller_expected).size() - 84;
        p.m1[ag1 + offset] ^= offset == 7U ? std::byte {3} : std::byte {1};
        REQUIRE_EQ(p.respond(), Error::authentication_failure);
        p.assert_refused();
    }
}

TEST(g2_fa2_N13_high_s)
{
    Fa2Attempt p;
    p.prepare();
    auto sig = std::span {p.m3}.last<96>().first<64>();
    REQUIRE(pa::canonical_signature(sig));
    negate_s(sig);
    REQUIRE(!pa::canonical_signature(sig));
    REQUIRE_EQ(p.verify(p.m3, p.start), Error::authentication_failure);
    p.assert_refused();
}

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
namespace {
enum class P1Profile { ordinary, ag1 };

pa::Ag1Binding p1_binding()
{
    const Fa2Binding binding;
    return {binding.context, binding.incarnation, binding.caller_group,
        binding.listener_group, binding.slot};
}

struct P1Exchange {
    TrackingProvider cp, lp;
    pa::Exchange caller {cp, true}, listener {lp, false};
    Fa2Bytes m1, m2, m3;

    explicit P1Exchange(P1Profile profile)
    {
        cp.fixed_ephemeral = 21;
        lp.fixed_ephemeral = 22;
        cp.fixed_nonce = std::byte {0x31};
        lp.fixed_nonce = std::byte {0x32};
        const auto configure = [profile](pa::Exchange& endpoint, unsigned local,
                                   unsigned peer) {
            return profile == P1Profile::ag1
                ? endpoint.configure_ag1(
                      scalar(local), public_key(peer), p1_binding())
                : endpoint.configure(scalar(local), public_key(peer));
        };
        REQUIRE_EQ(configure(caller, 11, 12), Error::none);
        REQUIRE_EQ(configure(listener, 12, 11), Error::none);
        pa::Record record;
        REQUIRE_EQ(caller.prepare_offer(32, record), Error::none);
        m1 = fa2_frame(record, {});
        REQUIRE_EQ(caller.bind_offer(m1), Error::none);
    }

    void respond()
    {
        pa::Record record;
        REQUIRE_EQ(listener.prepare_response(m1, 32, record), Error::none);
        m2 = fa2_frame(record, {});
        REQUIRE_EQ(listener.seal_response(m2), Error::none);
    }

    void confirm()
    {
        pa::Record record;
        REQUIRE_EQ(caller.prepare_confirmation(m2, record), Error::none);
        m3 = fa2_frame(record, {});
        REQUIRE_EQ(caller.seal_confirmation(m3, passphrase()), Error::none);
    }

    void complete()
    {
        respond();
        confirm();
        REQUIRE_EQ(listener.accept_confirmation(m3, passphrase()), Error::none);
        REQUIRE(caller.ready_for_key_exchange());
        REQUIRE(listener.ready_for_key_exchange());
    }
};

void p1_ascii(Fa2Bytes& bytes, std::string_view text)
{
    for (const auto value : text)
        bytes.push_back(std::byte(value));
}

// Independent framing for the synthetic expectations and control/trial inputs.
template <class Flights>
pa::Digest p1_hash(P1Profile profile, const Flights& p, bool caller)
{
    Fa2Bytes bytes;
    p1_ascii(bytes,
        profile == P1Profile::ordinary ? "RWSRT-PEERAUTH-1"
                                       : "RWSRT-AG1-PEERAUTH-1");
    const auto frame = [&bytes](const Fa2Bytes& flight, bool zero_proofs) {
        for (const auto shift : {24U, 16U, 8U, 0U})
            bytes.push_back(std::byte((flight.size() >> shift) & 0xffU));
        bytes.insert(bytes.end(), flight.begin(), flight.end());
        if (zero_proofs) {
            REQUIRE(flight.size() >= 96U);
            std::fill(bytes.end() - 96, bytes.end(), std::byte {});
        }
    };
    frame(p.m1, false);
    frame(p.m2, !caller);
    if (caller)
        frame(p.m3, true);
    pa::Digest digest;
    REQUIRE_EQ(default_crypto_provider().sha256(bytes, digest), Error::none);
    return digest;
}

Fa2Bytes p1_signed_message(
    P1Profile profile, bool caller, const pa::Digest& digest)
{
    Fa2Bytes bytes(64, std::byte {0x20});
    p1_ascii(bytes,
        profile == P1Profile::ag1
            ? (caller ? "Robotweax SRT AG1 peer authentication 1, caller"
                      : "Robotweax SRT AG1 peer authentication 1, listener")
            : (caller ? "Robotweax SRT peer authentication 1, caller"
                      : "Robotweax SRT peer authentication 1, listener"));
    bytes.push_back(std::byte {});
    bytes.insert(bytes.end(), digest.begin(), digest.end());
    return bytes;
}

pa::Digest p1_shared_secret()
{
    auto& provider = default_crypto_provider();
    std::unique_ptr<P256Key> share;
    REQUIRE_EQ(provider.import_p256_key(scalar(21), share), Error::none);
    pa::Digest secret;
    REQUIRE_EQ(share->agree(public_key(22), secret), Error::none);
    return secret;
}

template <class Flights>
pa::Digest p1_tag(P1Profile profile, const Flights& p, bool caller,
    std::span<const std::byte, 64> signature)
{
    auto& provider = default_crypto_provider();
    pa::KeySchedule schedule(provider, profile == P1Profile::ag1);
    auto secret = p1_shared_secret();
    REQUIRE_EQ(schedule.start(secret, p1_hash(profile, p, false)), Error::none);
    provider.secure_erase(secret);
    pa::Digest tag;
    if (caller) {
        const pa::Digest caller_nonce = [] {
            pa::Digest nonce;
            nonce.fill(std::byte {0x31});
            return nonce;
        }();
        auto listener_nonce = caller_nonce;
        listener_nonce.fill(std::byte {0x32});
        REQUIRE_EQ(
            schedule.derive_authenticated_keys(passphrase(), caller_nonce,
                listener_nonce, p1_hash(profile, p, true), 32),
            Error::none);
        REQUIRE_EQ(schedule.caller_confirmation(signature, tag), Error::none);
    } else {
        REQUIRE_EQ(schedule.listener_confirmation(signature, tag), Error::none);
    }
    return tag;
}

void p1_trial(P1Profile receiving, bool caller, bool wrong_signature)
{
    const auto other =
        receiving == P1Profile::ordinary ? P1Profile::ag1 : P1Profile::ordinary;
    P1Exchange control(receiving), trial(receiving), foreign(other);
    control.complete();
    foreign.complete();
    trial.respond();
    if (caller)
        trial.confirm(); // A receiving-profile M2 has already been accepted.
    REQUIRE_EQ(trial.m1, control.m1);
    REQUIRE_EQ(trial.m2, control.m2);
    if (caller)
        REQUIRE_EQ(trial.m3, control.m3);

    auto input = caller ? trial.m3 : trial.m2;
    auto proofs = std::span {input}.last<96>();
    const auto signature = proofs.first<64>();
    if (wrong_signature) {
        const auto& flight = caller ? foreign.m3 : foreign.m2;
        std::ranges::copy(
            std::span {flight}.last<96>().first<64>(), signature.begin());
    }
    const auto tag =
        p1_tag(wrong_signature ? receiving : other, trial, caller, signature);
    REQUIRE(!std::ranges::equal(tag, proofs.last<32>()));
    std::ranges::copy(tag, proofs.last<32>().begin());

    const auto role_key = public_key(caller ? 11 : 12);
    const auto message =
        p1_signed_message(receiving, caller, p1_hash(receiving, trial, caller));
    REQUIRE_EQ(default_crypto_provider().verify_p256_sha256(
                   role_key, message, signature),
        wrong_signature ? Error::authentication_failure : Error::none);
    auto& endpoint = caller ? trial.listener : trial.caller;
    auto& provider = caller ? trial.lp : trial.cp;
    const auto verifies = provider.verifications;
    const auto derives = provider.derivations;
    pa::Record unused;
    if (caller) {
        REQUIRE_EQ(endpoint.accept_confirmation(input, passphrase()),
            Error::authentication_failure);
    } else {
        REQUIRE_EQ(endpoint.prepare_confirmation(input, unused),
            Error::authentication_failure);
    }
    REQUIRE_EQ(provider.verifications,
        verifies + (caller || wrong_signature ? 1U : 0U));
    REQUIRE_EQ(
        provider.derivations, derives + (caller && !wrong_signature ? 1U : 0U));
    REQUIRE(!endpoint.ready_for_key_exchange());

    if (caller && wrong_signature) {
        REQUIRE(!endpoint.failed());
        REQUIRE_EQ(
            endpoint.accept_confirmation(trial.m3, passphrase()), Error::none);
        P1Exchange allowance(receiving);
        allowance.respond();
        allowance.confirm();
        REQUIRE_EQ(allowance.m2, trial.m2);
        for (unsigned refusals = 1; refusals <= 4; ++refusals) {
            REQUIRE_EQ(
                allowance.listener.accept_confirmation(input, passphrase()),
                Error::authentication_failure);
            REQUIRE_EQ(allowance.listener.failed(), refusals == 4);
            REQUIRE(!allowance.listener.ready_for_key_exchange());
        }
        REQUIRE_EQ(allowance.lp.derivations, 0U);
    } else if (caller) {
        REQUIRE(endpoint.failed());
        REQUIRE_EQ(endpoint.accept_confirmation(trial.m3, passphrase()),
            Error::invalid_state);
        REQUIRE_EQ(endpoint.accept_confirmation(foreign.m3, passphrase()),
            Error::invalid_state);
    } else {
        REQUIRE(endpoint.failed());
        REQUIRE_EQ(endpoint.prepare_confirmation(trial.m2, unused),
            Error::invalid_state);
        REQUIRE_EQ(endpoint.prepare_confirmation(foreign.m2, unused),
            Error::invalid_state);
    }
    std::cout << "[AG1-P1] " << (caller ? "M3 " : "M2 ")
              << (wrong_signature ? "signature refused" : "tag refused")
              << (caller && wrong_signature ? ", pending with bounded allowance"
                                            : ", terminal")
              << ", receiving profile fixed\n";
}

Fa2Bytes p1_unhex(std::string_view text)
{
    constexpr std::string_view digits = "0123456789abcdef";
    REQUIRE_EQ(text.size() % 2, 0U);
    Fa2Bytes bytes;
    for (std::size_t i = 0; i < text.size(); i += 2) {
        const auto high = digits.find(text[i]), low = digits.find(text[i + 1]);
        REQUIRE(high != digits.npos && low != digits.npos);
        bytes.push_back(std::byte((high << 4) | low));
    }
    return bytes;
}

std::size_t p1_extension_offset(const Fa2Bytes& flight, std::uint16_t type)
{
    std::size_t offset = handshake_size;
    while (offset < flight.size()) {
        const auto extension =
            decode_extension(std::span {flight}.subspan(offset));
        REQUIRE(extension);
        if (static_cast<std::uint16_t>(extension.extension.type) == type)
            return offset;
        offset += extension.bytes_consumed;
    }
    REQUIRE(false);
    return flight.size();
}

void p1_remove_extension(Fa2Bytes& flight, std::uint16_t type)
{
    const auto offset = p1_extension_offset(flight, type);
    const auto extension = decode_extension(std::span {flight}.subspan(offset));
    REQUIRE(extension);
    flight.erase(flight.begin() + static_cast<std::ptrdiff_t>(offset),
        flight.begin()
            + static_cast<std::ptrdiff_t>(offset + extension.bytes_consumed));
}

void p1_refuse_offer(P1Exchange& exchange, const Fa2Bytes& malformed)
{
    pa::Record unused;
    REQUIRE_EQ(exchange.listener.prepare_response(malformed, 32, unused),
        Error::invalid_extension);
    REQUIRE(exchange.listener.failed());
    REQUIRE_EQ(exchange.listener.prepare_response(exchange.m1, 32, unused),
        Error::invalid_state);
    REQUIRE_EQ(exchange.lp.verifications, 0U);
    REQUIRE_EQ(exchange.lp.derivations, 0U);
}

void p1_refuse_binding_byte(std::uint16_t record, std::size_t content_offset,
    std::byte change = std::byte {1})
{
    P1Exchange exchange(P1Profile::ag1);
    auto malformed = exchange.m1;
    malformed.at(p1_extension_offset(malformed, record) + 4 + content_offset) ^=
        change;
    p1_refuse_offer(exchange, malformed);
}
} // namespace

namespace {
constexpr std::uint16_t create_ag1_type = 0x7f17;
constexpr std::size_t ag1_creation_offset = 8;
constexpr std::size_t ag1_incarnation_offset = 24;

std::span<std::byte> create_ag1_content(Fa2Bytes& flight)
{
    const auto offset = p1_extension_offset(flight, create_ag1_type);
    return std::span {flight}.subspan(offset + 4, 80);
}

struct CreateExchange {
    TrackingProvider cp, lp;
    pa::Exchange caller {cp, true}, listener {lp, false};
    Fa2Bytes m1, m2, m3;
    Fa2Binding binding;

    explicit CreateExchange(std::uint8_t slot = 0, bool fixed_ids = true)
    {
        binding.slot = slot;
        cp.fixed_ephemeral = 21;
        lp.fixed_ephemeral = 22;
        cp.fixed_nonce = std::byte {0x31};
        lp.fixed_nonce = std::byte {0x32};
        if (fixed_ids) {
            cp.fixed_create_id = std::byte(0x41 + slot);
            lp.fixed_create_id = std::byte(0x51 + slot);
        }
        const pa::Ag1Binding expected {binding.context, {},
            binding.caller_group, binding.listener_group, slot};
        REQUIRE_EQ(
            caller.configure_ag1_create(scalar(11), public_key(12), expected),
            Error::none);
        REQUIRE_EQ(
            listener.configure_ag1_create(scalar(12), public_key(11), expected),
            Error::none);
        pa::Record record;
        REQUIRE_EQ(caller.prepare_offer(32, record), Error::none);
        m1 = frame(caller, record);
        REQUIRE_EQ(caller.bind_offer(m1), Error::none);
    }

    Fa2Bytes frame(const pa::Exchange& sender, const pa::Record& record) const
    {
        const auto ids = sender.ag1_create_ids(record.message);
        REQUIRE(ids);
        auto flight = fa2_frame(record, binding);
        auto ag1 = create_ag1_content(flight);
        ag1[3] = std::byte {1};
        std::ranges::copy(ids->creation, ag1.begin() + ag1_creation_offset);
        std::ranges::copy(
            ids->incarnation, ag1.begin() + ag1_incarnation_offset);
        return flight;
    }

    void respond()
    {
        pa::Record record;
        REQUIRE_EQ(listener.prepare_response(m1, 32, record), Error::none);
        m2 = frame(listener, record);
        REQUIRE_EQ(listener.seal_response(m2), Error::none);
    }

    void confirm()
    {
        pa::Record record;
        REQUIRE_EQ(caller.prepare_confirmation(m2, record), Error::none);
        m3 = frame(caller, record);
        REQUIRE_EQ(caller.seal_confirmation(m3, passphrase()), Error::none);
    }

    void complete()
    {
        respond();
        confirm();
        REQUIRE_EQ(listener.accept_confirmation(m3, passphrase()), Error::none);
        REQUIRE(caller.ready_for_key_exchange());
        REQUIRE(listener.ready_for_key_exchange());
    }
};

void create_vector(std::uint8_t slot)
{
    CreateExchange exchange(slot);
    exchange.complete();
    const auto offer = create_ag1_content(exchange.m1);
    const auto response = create_ag1_content(exchange.m2);
    const auto confirmation = create_ag1_content(exchange.m3);
    REQUIRE_EQ(offer[5], std::byte(slot));
    REQUIRE_EQ(response[5], offer[5]);
    REQUIRE_EQ(confirmation[5], offer[5]);
    REQUIRE(std::ranges::all_of(
        offer.subspan(ag1_incarnation_offset, 16), [](std::byte value) {
            return value == std::byte {};
        }));
    REQUIRE(std::ranges::equal(offer.subspan(ag1_creation_offset, 16),
        response.subspan(ag1_creation_offset, 16)));
    REQUIRE(std::ranges::equal(offer.subspan(ag1_creation_offset, 16),
        confirmation.subspan(ag1_creation_offset, 16)));
    REQUIRE(std::ranges::equal(response.subspan(ag1_incarnation_offset, 16),
        confirmation.subspan(ag1_incarnation_offset, 16)));
    REQUIRE_EQ(exchange.cp.create_id_draws, 1U);
    REQUIRE_EQ(exchange.lp.create_id_draws, 1U);
    fa2_dump("CREATE_synthetic_ECDH", p1_shared_secret());
    fa2_dump("CREATE_synthetic_passphrase", passphrase());
    fa2_dump("CREATE_caller_public_key", public_key(11));
    fa2_dump("CREATE_listener_public_key", public_key(12));
    fa2_dump("CREATE_M1", exchange.m1);
    fa2_dump("CREATE_M2", exchange.m2);
    fa2_dump("CREATE_M3", exchange.m3);
    fa2_dump("CREATE_HL", p1_hash(P1Profile::ag1, exchange, false));
    fa2_dump("CREATE_HC", p1_hash(P1Profile::ag1, exchange, true));
    for (const bool caller : {false, true}) {
        const auto fields =
            std::span {caller ? exchange.m3 : exchange.m2}.last<96>();
        const auto signature = fields.first<64>();
        const auto tag = fields.last<32>();
        REQUIRE(pa::canonical_signature(signature));
        REQUIRE(std::ranges::equal(
            p1_tag(P1Profile::ag1, exchange, caller, signature), tag));
        fa2_dump(
            caller ? "CREATE_caller_signature" : "CREATE_listener_signature",
            signature);
        fa2_dump(caller ? "CREATE_caller_tag" : "CREATE_listener_tag", tag);
    }
}

void refuse_create_m1(CreateExchange& exchange, const Fa2Bytes& flight)
{
    pa::Record unused;
    REQUIRE_EQ(exchange.listener.prepare_response(flight, 32, unused),
        Error::invalid_extension);
    REQUIRE(exchange.listener.failed());
    REQUIRE_EQ(exchange.lp.create_id_draws, 0U);
    REQUIRE_EQ(exchange.listener.prepare_response(exchange.m1, 32, unused),
        Error::invalid_state);
}

void refuse_create_m2(CreateExchange& exchange, const Fa2Bytes& flight)
{
    pa::Record unused;
    REQUIRE_EQ(exchange.caller.prepare_confirmation(flight, unused),
        Error::invalid_extension);
    REQUIRE(exchange.caller.failed());
    REQUIRE_EQ(exchange.cp.verifications, 0U);
    REQUIRE_EQ(exchange.caller.prepare_confirmation(exchange.m2, unused),
        Error::invalid_state);
}

void refuse_create_m3(CreateExchange& exchange, const Fa2Bytes& flight)
{
    REQUIRE_EQ(exchange.listener.accept_confirmation(flight, passphrase()),
        Error::invalid_extension);
    REQUIRE(!exchange.listener.failed());
    REQUIRE(!exchange.listener.ready_for_key_exchange());
    REQUIRE_EQ(exchange.lp.verifications, 0U);
    REQUIRE_EQ(exchange.lp.derivations, 0U);
    REQUIRE_EQ(exchange.listener.accept_confirmation(exchange.m3, passphrase()),
        Error::none);
}
} // namespace

TEST(peer_auth_credentials_and_live_admission_abort_secure_erasure)
{
    // 1. Caller M2 checks listener confirmation tag before P-256 signature
    // verification (preserving AG1-P1 profile-isolation tag-first order).
    {
        Pair p;
        p.configure();
        p.offer();
        p.response();
        p.m2[252] ^= std::byte {1};
        pa::Record confirmation;
        REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, confirmation),
            Error::authentication_failure);
        REQUIRE_EQ(p.cp.verifications, 0U);
        REQUIRE_EQ(p.cp.agreements, 1U);
        REQUIRE_EQ(p.cp.derivations, 0U);
        REQUIRE(p.caller.failed());
    }
    // 2. Base PeerCredentials::sign_p256_sha256 securely erases signature.
    {
        struct UnsupportedCredentials final : compat::PeerCredentials {
            std::array<std::byte, 32> id {};
            std::array<std::byte, 64> pk {};
            std::span<const std::byte> key_identifier() const noexcept override
            {
                return id;
            }
            std::span<const std::byte> public_key() const noexcept override
            {
                return pk;
            }
        };
        UnsupportedCredentials credentials;
        std::array<std::byte, 64> signature;
        signature.fill(std::byte {0xa5});
        const std::array<std::byte, 4> message {std::byte {1}};
        REQUIRE_EQ(credentials.sign_p256_sha256(message, signature),
            Error::unsupported);
        REQUIRE(std::ranges::all_of(signature, [](std::byte b) {
            return b == std::byte {0};
        }));
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    // 3. Admission::abort() securely erases cached AG1 live initial KM buffers.
    {
        class AnySizeEraseProvider final : public CryptoProvider {
        public:
            CryptoProvider& real = default_crypto_provider();
            std::vector<std::vector<std::byte>> erased_buffers;
            Error generate_p256_key(
                std::unique_ptr<P256Key>& output) noexcept override
            {
                return real.generate_p256_key(output);
            }
            Error import_p256_key(std::span<const std::byte, 32> value,
                std::unique_ptr<P256Key>& output) noexcept override
            {
                return real.import_p256_key(value, output);
            }
            Error validate_p256_public_key(
                std::span<const std::byte, 64> key) noexcept override
            {
                return real.validate_p256_public_key(key);
            }
            Error verify_p256_sha256(std::span<const std::byte, 64> key,
                std::span<const std::byte> m,
                std::span<const std::byte, 64> s) noexcept override
            {
                return real.verify_p256_sha256(key, m, s);
            }
            Error random_bytes(std::span<std::byte> out) noexcept override
            {
                return real.random_bytes(out);
            }
            Error sha256(std::span<const std::byte> in,
                std::span<std::byte, 32> out) noexcept override
            {
                return real.sha256(in, out);
            }
            Error hmac_sha256(std::span<const std::byte> key,
                std::span<const std::byte> in,
                std::span<std::byte, 32> out) noexcept override
            {
                return real.hmac_sha256(key, in, out);
            }
            Error pbkdf2_hmac_sha1(std::span<const std::byte> p,
                std::span<const std::byte> s, std::uint32_t n,
                std::span<std::byte> out) noexcept override
            {
                return real.pbkdf2_hmac_sha1(p, s, n, out);
            }
            Error wrap_key(std::span<const std::byte> k,
                std::span<const std::byte> in, std::span<std::byte> out,
                std::size_t& n) noexcept override
            {
                return real.wrap_key(k, in, out, n);
            }
            Error unwrap_key(std::span<const std::byte> k,
                std::span<const std::byte> in, std::span<std::byte> out,
                std::size_t& n) noexcept override
            {
                return real.unwrap_key(k, in, out, n);
            }
            Error make_aes_ctr_cipher(std::span<const std::byte> k,
                std::unique_ptr<PayloadCipher>& out) noexcept override
            {
                return real.make_aes_ctr_cipher(k, out);
            }
            bool supports_aes_gcm() const noexcept override
            {
                return real.supports_aes_gcm();
            }
            Error make_aes_gcm_cipher(std::span<const std::byte> k,
                std::unique_ptr<AuthenticatedPayloadCipher>& out) noexcept
                override
            {
                return real.make_aes_gcm_cipher(k, out);
            }
            void secure_erase(std::span<std::byte> out) noexcept override
            {
                erased_buffers.emplace_back(out.begin(), out.end());
                real.secure_erase(out);
            }
            [[nodiscard]] bool erased_exact(
                std::span<const std::byte> expected) const
            {
                return std::ranges::any_of(
                    erased_buffers, [&](const auto& buf) {
                        return std::ranges::equal(buf, expected);
                    });
            }
        };
        AnySizeEraseProvider cp, lp;
        pa::Admission caller {cp, true}, listener {lp, false};
        const pa::Admission::Time now {};
        const pa::Admission::Time deadline = now + std::chrono::seconds {2};
        Fa2Binding binding;
        const pa::Ag1Binding ag1 {binding.context, {}, binding.caller_group,
            binding.listener_group, 0};
        for (const bool calling : {true, false}) {
            SocketOptions options;
            REQUIRE_EQ(options.set_passphrase("ag1-live-abort-erasure-secret"),
                Error::none);
            REQUIRE_EQ(options.set(SocketOption::crypto_mode, 2), Error::none);
            REQUIRE_EQ(options.set(SocketOption::encryption_key_length, 32),
                Error::none);
            REQUIRE_EQ(options.set(SocketOption::session_authentication, 1),
                Error::none);
            REQUIRE_EQ(
                options.set_peer_authentication_key(scalar(calling ? 11 : 12)),
                Error::none);
            REQUIRE_EQ(options.set_peer_authentication_trusted(
                           public_key(calling ? 12 : 11)),
                Error::none);
            REQUIRE_EQ(options.set(SocketOption::peer_authentication_policy, 1),
                Error::none);
            REQUIRE_EQ((calling ? caller : listener)
                           .configure(options, deadline, now, &ag1,
                               pa::Admission::Ag1Mode::live_create),
                Error::none);
        }
        pa::Record r1, r2, r3;
        REQUIRE_EQ(caller.prepare_offer(32, r1, now), Error::none);
        auto f1 = fa2_frame(r1, binding);
        REQUIRE_EQ(caller.encode_live_binding(pa::Message::offer,
                       std::span<std::byte, extension_header_size + 80>(
                           f1.data() + p1_extension_offset(f1, create_ag1_type),
                           extension_header_size + 80)),
            Error::none);
        REQUIRE_EQ(caller.bind_offer(f1, now), Error::none);
        REQUIRE_EQ(listener.prepare_response(f1, 32, r2, now), Error::none);
        auto f2 = fa2_frame(r2, binding);
        REQUIRE_EQ(listener.encode_live_binding(pa::Message::response,
                       std::span<std::byte, extension_header_size + 80>(
                           f2.data() + p1_extension_offset(f2, create_ag1_type),
                           extension_header_size + 80)),
            Error::none);
        REQUIRE_EQ(listener.seal_response(f2, now), Error::none);
        REQUIRE_EQ(caller.prepare_confirmation(f2, r3, now), Error::none);
        auto f3 = fa2_frame(r3, binding);
        REQUIRE_EQ(caller.encode_live_binding(pa::Message::confirmation,
                       std::span<std::byte, extension_header_size + 80>(
                           f3.data() + p1_extension_offset(f3, create_ag1_type),
                           extension_header_size + 80)),
            Error::none);
        REQUIRE_EQ(caller.seal_confirmation(f3, now), Error::none);
        REQUIRE_EQ(listener.accept_confirmation(f3, now), Error::none);

        std::array<std::byte, 256> km_req {}, km_rsp {};
        std::size_t req_len = 0, rsp_len = 0, unused_len = 0;
        REQUIRE_EQ(caller.key_request(km_req, req_len, now), Error::none);
        REQUIRE_EQ(listener.accept_key_control(false,
                       std::span {km_req}.first(req_len), km_rsp, rsp_len, now),
            Error::none);
        REQUIRE_EQ(
            caller.accept_key_control(true, std::span {km_rsp}.first(rsp_len),
                km_req, unused_len, now),
            Error::none);
        const std::vector<std::byte> cached_req_storage {
            listener.initial_live_request().bytes.begin(),
            listener.initial_live_request().bytes.end()};
        REQUIRE(!listener.initial_live_request().view().empty());
        cp.erased_buffers.clear();
        lp.erased_buffers.clear();
        caller.abort();
        listener.abort();
        REQUIRE(lp.erased_exact(cached_req_storage));
        REQUIRE(cp.erased_exact(cached_req_storage));
    }
#endif
}

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
TEST(ag1_live_create_m2_binding_preserves_frozen_shape)
{
    for (const auto slot : {std::uint8_t {0}, std::uint8_t {1}}) {
        CreateExchange exchange(slot);
        std::array<std::byte, extension_header_size + 80> extension {};
        REQUIRE_EQ(exchange.listener.encode_create_response_binding(extension),
            Error::invalid_state);
        pa::Record response;
        REQUIRE_EQ(
            exchange.listener.prepare_response(exchange.m1, 32, response),
            Error::none);
        REQUIRE_EQ(exchange.listener.encode_create_response_binding(extension),
            Error::none);

        // Compare to the independent CREATE fixture, then sign and verify
        // with the new record in the complete M2.
        exchange.m2 = exchange.frame(exchange.listener, response);
        const auto offset = p1_extension_offset(exchange.m2, create_ag1_type);
        REQUIRE(std::ranges::equal(extension,
            std::span {exchange.m2}.subspan(offset, extension.size())));
        std::ranges::copy(extension, exchange.m2.begin() + offset);
        REQUIRE_EQ(exchange.listener.seal_response(exchange.m2), Error::none);
        exchange.confirm();
        REQUIRE_EQ(
            exchange.listener.accept_confirmation(exchange.m3, passphrase()),
            Error::none);
        REQUIRE(std::ranges::equal(
            exchange.m2, exchange.listener.cached(pa::Message::response)));
    }
}

TEST(ag1_live_generic_encoder_refuses_private_type)
{
    std::array<std::byte, 80> content {};
    std::array<std::byte, extension_header_size + 80> encoded {};
    REQUIRE_EQ(encode_extension(pa::ag1_record_type, content, encoded).error,
        Error::unsupported);
}
#endif

TEST(g2_ag1_create_vector_slot_0)
{
    create_vector(0);
}
TEST(g2_ag1_create_vector_slot_1)
{
    create_vector(1);
}

TEST(g2_ag1_create_zero_creation_id)
{
    CreateExchange exchange;
    auto invalid = exchange.m1;
    std::ranges::fill(
        create_ag1_content(invalid).subspan(ag1_creation_offset, 16),
        std::byte {});
    refuse_create_m1(exchange, invalid);
}

TEST(g2_ag1_create_nonzero_m1_incarnation)
{
    CreateExchange exchange;
    auto invalid = exchange.m1;
    create_ag1_content(invalid)[ag1_incarnation_offset] = std::byte {1};
    refuse_create_m1(exchange, invalid);
}

TEST(g2_ag1_create_zero_m2_incarnation)
{
    CreateExchange exchange;
    exchange.respond();
    auto invalid = exchange.m2;
    std::ranges::fill(
        create_ag1_content(invalid).subspan(ag1_incarnation_offset, 16),
        std::byte {});
    refuse_create_m2(exchange, invalid);
}

TEST(g2_ag1_create_m3_incarnation_mismatch)
{
    CreateExchange exchange;
    exchange.respond();
    exchange.confirm();
    auto invalid = exchange.m3;
    create_ag1_content(invalid)[ag1_incarnation_offset] ^= std::byte {1};
    refuse_create_m3(exchange, invalid);
}

TEST(g2_ag1_create_refuses_join_shape)
{
    CreateExchange exchange;
    P1Exchange join(P1Profile::ag1);
    refuse_create_m1(exchange, join.m1);
}

TEST(g2_ag1_create_shape_refused_by_join)
{
    CreateExchange exchange;
    P1Exchange join(P1Profile::ag1);
    p1_refuse_offer(join, exchange.m1);
}

TEST(g2_ag1_create_m2_creation_id_mismatch)
{
    CreateExchange exchange;
    exchange.respond();
    auto invalid = exchange.m2;
    create_ag1_content(invalid)[ag1_creation_offset] ^= std::byte {1};
    refuse_create_m2(exchange, invalid);
}

TEST(g2_ag1_create_m3_creation_id_mismatch)
{
    CreateExchange exchange;
    exchange.respond();
    exchange.confirm();
    auto invalid = exchange.m3;
    create_ag1_content(invalid)[ag1_creation_offset] ^= std::byte {1};
    refuse_create_m3(exchange, invalid);
}

TEST(g2_ag1_create_ag1_record_group_type)
{
    CreateExchange exchange;
    auto invalid = exchange.m1;
    create_ag1_content(invalid)[4] = std::byte {1};
    refuse_create_m1(exchange, invalid);
}

TEST(g2_ag1_create_refuses_join_shaped_m2_and_m3)
{
    const auto set_join = [](Fa2Bytes& flight) {
        auto content = create_ag1_content(flight);
        content[3] = std::byte {2};
        std::ranges::fill(
            content.subspan(ag1_creation_offset, 16), std::byte {});
    };

    CreateExchange response;
    response.respond();
    auto m2 = response.m2;
    set_join(m2);
    refuse_create_m2(response, m2);

    CreateExchange confirmation;
    confirmation.respond();
    confirmation.confirm();
    auto m3 = confirmation.m3;
    set_join(m3);
    refuse_create_m3(confirmation, m3);
}

TEST(g2_ag1_create_refuses_m1_with_different_local_creation_id)
{
    TrackingProvider provider;
    provider.fixed_create_id = std::byte {0x41};
    auto binding = p1_binding();
    binding.incarnation = {};
    pa::Exchange caller(provider, true);
    REQUIRE_EQ(caller.configure_ag1_create(scalar(11), public_key(12), binding),
        Error::none);
    pa::Record offer;
    REQUIRE_EQ(caller.prepare_offer(32, offer), Error::none);
    const auto ids = caller.ag1_create_ids(pa::Message::offer);
    REQUIRE(ids);
    auto m1 = fa2_frame(offer, {});
    auto content = create_ag1_content(m1);
    content[3] = std::byte {1};
    std::ranges::fill(
        content.subspan(ag1_incarnation_offset, 16), std::byte {});
    auto creation = content.subspan(ag1_creation_offset, 16);
    std::ranges::copy(ids->creation, creation.begin());
    creation.front() ^= std::byte {1};
    REQUIRE_EQ(caller.bind_offer(m1), Error::invalid_extension);
    REQUIRE(caller.failed());
    std::ranges::copy(ids->creation, creation.begin());
    REQUIRE_EQ(caller.bind_offer(m1), Error::invalid_state);
    REQUIRE_EQ(provider.signatures, 0U);
}

TEST(g2_ag1_create_and_join_refuse_invalid_local_incarnation)
{
    TrackingProvider provider;
    auto binding = p1_binding();
    pa::Exchange create(provider, true), join(provider, false);
    REQUIRE_EQ(create.configure_ag1_create(scalar(11), public_key(12), binding),
        Error::invalid_key_material);
    binding.incarnation = {};
    REQUIRE_EQ(join.configure_ag1(scalar(12), public_key(11), binding),
        Error::invalid_key_material);
    REQUIRE(create.failed());
    REQUIRE(join.failed());
    REQUIRE_EQ(provider.operations, 0U);
}

TEST(g2_ag1_create_fresh_ids_and_cached_retry)
{
    CreateExchange first(0, false), second(0, false);
    first.complete();
    second.complete();
    const auto first_offer = create_ag1_content(first.m1);
    const auto second_offer = create_ag1_content(second.m1);
    const auto first_response = create_ag1_content(first.m2);
    const auto second_response = create_ag1_content(second.m2);
    REQUIRE(!std::ranges::equal(first_offer.subspan(ag1_creation_offset, 16),
        second_offer.subspan(ag1_creation_offset, 16)));
    REQUIRE(
        !std::ranges::equal(first_response.subspan(ag1_incarnation_offset, 16),
            second_response.subspan(ag1_incarnation_offset, 16)));
    const auto signed_response = first.m2;
    const auto signed_confirmation = first.m3;
    pa::Record unused;
    REQUIRE_EQ(
        first.listener.prepare_response(first.m1, 32, unused), Error::none);
    REQUIRE_EQ(first.listener.seal_response(first.m2), Error::none);
    REQUIRE_EQ(
        first.caller.prepare_confirmation(first.m2, unused), Error::none);
    REQUIRE_EQ(
        first.caller.seal_confirmation(first.m3, passphrase()), Error::none);
    REQUIRE_EQ(first.listener.accept_confirmation(first.m3, passphrase()),
        Error::none);
    REQUIRE_EQ(first.m2, signed_response);
    REQUIRE_EQ(first.m3, signed_confirmation);
    REQUIRE_EQ(first.cp.create_id_draws, 1U);
    REQUIRE_EQ(first.lp.create_id_draws, 1U);
    REQUIRE_EQ(first.cp.signatures, 1U);
    REQUIRE_EQ(first.lp.signatures, 1U);
}

TEST(g2_ag1_p1_ordinary_positive)
{
    P1Exchange exchange(P1Profile::ordinary);
    exchange.complete();
}

TEST(g2_ag1_p1_ag1_positive)
{
    P1Exchange exchange(P1Profile::ag1);
    exchange.complete();
}

TEST(g2_ag1_p1_listener_signature_ordinary_to_ag1)
{
    p1_trial(P1Profile::ag1, false, true);
}

TEST(g2_ag1_p1_listener_signature_ag1_to_ordinary)
{
    p1_trial(P1Profile::ordinary, false, true);
}

TEST(g2_ag1_p1_caller_signature_ordinary_to_ag1)
{
    p1_trial(P1Profile::ag1, true, true);
}

TEST(g2_ag1_p1_caller_signature_ag1_to_ordinary)
{
    p1_trial(P1Profile::ordinary, true, true);
}

TEST(g2_ag1_p1_listener_tag_ordinary_to_ag1)
{
    p1_trial(P1Profile::ag1, false, false);
}

TEST(g2_ag1_p1_listener_tag_ag1_to_ordinary)
{
    p1_trial(P1Profile::ordinary, false, false);
}

TEST(g2_ag1_p1_caller_tag_ordinary_to_ag1)
{
    p1_trial(P1Profile::ag1, true, false);
}

TEST(g2_ag1_p1_caller_tag_ag1_to_ordinary)
{
    p1_trial(P1Profile::ordinary, true, false);
}

TEST(g2_ag1_p1_group_record_missing)
{
    P1Exchange exchange(P1Profile::ag1);
    auto malformed = exchange.m1;
    p1_remove_extension(malformed, 8);
    p1_refuse_offer(exchange, malformed);
}

TEST(g2_ag1_p1_ag1_record_missing)
{
    P1Exchange exchange(P1Profile::ag1);
    exchange.respond();
    auto malformed = exchange.m2;
    p1_remove_extension(malformed, 0x7f17);
    pa::Record unused;
    REQUIRE_EQ(exchange.caller.prepare_confirmation(malformed, unused),
        Error::invalid_extension);
    REQUIRE(exchange.caller.failed());
    REQUIRE_EQ(exchange.caller.prepare_confirmation(exchange.m2, unused),
        Error::invalid_state);
}

TEST(g2_ag1_p1_group_id_changed)
{
    p1_refuse_binding_byte(8, 3);
}
TEST(g2_ag1_p1_slot_changed)
{
    p1_refuse_binding_byte(0x7f17, 5);
}
TEST(g2_ag1_p1_incarnation_changed)
{
    p1_refuse_binding_byte(0x7f17, 24);
}
TEST(g2_ag1_p1_context_changed)
{
    p1_refuse_binding_byte(0x7f17, 48);
}
TEST(g2_ag1_p1_phase_changed)
{
    p1_refuse_binding_byte(0x7f17, 2);
}
TEST(g2_ag1_p1_operation_changed)
{
    p1_refuse_binding_byte(0x7f17, 3, std::byte {3});
}

TEST(g2_ag1_p1_cross_flight_mismatch)
{
    P1Exchange exchange(P1Profile::ag1);
    exchange.respond();
    exchange.confirm();
    auto malformed = exchange.m3;
    // Each weight is canonical in isolation. The M3 record must echo M1.
    malformed.at(p1_extension_offset(malformed, 8) + 11) ^= std::byte {1};
    REQUIRE_EQ(exchange.listener.accept_confirmation(malformed, passphrase()),
        Error::invalid_extension);
    REQUIRE(!exchange.listener.failed());
    REQUIRE(!exchange.listener.ready_for_key_exchange());
    REQUIRE_EQ(exchange.lp.verifications, 0U);
    REQUIRE_EQ(exchange.lp.derivations, 0U);
    REQUIRE_EQ(exchange.listener.accept_confirmation(exchange.m3, passphrase()),
        Error::none);
}

TEST(g2_ag1_p1_grammar_group_type)
{
    p1_refuse_binding_byte(8, 4, std::byte {3});
}

TEST(g2_ag1_p1_grammar_reserved_bytes)
{
    for (const auto offset : {6U, 7U, 42U, 43U})
        p1_refuse_binding_byte(0x7f17, offset);
}

TEST(g2_ag1_p1_grammar_nonzero_join_creation_id)
{
    p1_refuse_binding_byte(0x7f17, 8);
}

TEST(g2_ag1_p1_grammar_feature_bitmap)
{
    p1_refuse_binding_byte(0x7f17, 47);
}

TEST(g2_ag1_p1_grammar_context_length)
{
    p1_refuse_binding_byte(0x7f17, 41);
}

TEST(g2_ag1_p1_grammar_key_length_below_32)
{
    for (const auto length : {16U, 24U}) {
        P1Exchange exchange(P1Profile::ag1);
        auto malformed = exchange.m1;
        malformed[5] = std::byte(length / 8);
        malformed.at(p1_extension_offset(malformed, pa::record_type) + 4 + 5) =
            std::byte(length);
        REQUIRE_EQ(
            pa::validate_payload(malformed, Fa2Phase::offer), Error::none);
        p1_refuse_offer(exchange, malformed);
    }
}

TEST(g2_ag1_p1_grammar_m2_stream_id_echo)
{
    P1Exchange exchange(P1Profile::ag1);
    exchange.respond();
    auto malformed = exchange.m2;
    // Change a logical text byte and leave the Stream ID encoding canonical.
    malformed.at(p1_extension_offset(malformed, 5) + 4 + 3) ^= std::byte {1};
    REQUIRE_EQ(
        pa::validate_payload(malformed, Fa2Phase::response), Error::none);
    pa::Record unused;
    REQUIRE_EQ(exchange.caller.prepare_confirmation(malformed, unused),
        Error::invalid_extension);
    REQUIRE(exchange.caller.failed());
    REQUIRE_EQ(exchange.cp.verifications, 0U);
    REQUIRE_EQ(exchange.cp.derivations, 0U);
    REQUIRE_EQ(exchange.caller.prepare_confirmation(exchange.m2, unused),
        Error::invalid_state);
}

TEST(g2_ag1_p1_grammar_handshake_extension_length)
{
    P1Exchange exchange(P1Profile::ag1);
    auto malformed = exchange.m1;
    const auto offset = p1_extension_offset(malformed, 1);
    const auto original =
        decode_extension(std::span {malformed}.subspan(offset));
    REQUIRE(original);
    REQUIRE_EQ(original.extension.content.size(), 12U);
    malformed.at(offset + 3) = std::byte {2};
    const auto end = malformed.begin()
        + static_cast<std::ptrdiff_t>(offset + original.bytes_consumed);
    malformed.erase(end - 4, end);
    REQUIRE_EQ(pa::validate_payload(malformed, Fa2Phase::offer), Error::none);
    p1_refuse_offer(exchange, malformed);
}

TEST(g2_ag1_p1_grammar_handshake_flags)
{
    // The fixture starts with the crypt bit set and the stream bit clear.
    p1_refuse_binding_byte(1, 7, std::byte {0x04});
    p1_refuse_binding_byte(1, 7, std::byte {0x40});
}

TEST(g2_ag1_p1_grammar_stream_id_padding)
{
    P1Exchange exchange(P1Profile::ag1);
    auto malformed = exchange.m1;
    const auto offset = p1_extension_offset(malformed, 5);
    const auto original =
        decode_extension(std::span {malformed}.subspan(offset));
    REQUIRE(original);
    REQUIRE_EQ(original.extension.content.size(), 12U);
    // The codec reverses bytes within each text word. Index 8 is the
    // final logical padding byte of the 9-byte fixture Stream ID.
    REQUIRE_EQ(malformed.at(offset + 4 + 8), std::byte {});
    malformed.at(offset + 4 + 8) = std::byte {1};
    p1_refuse_offer(exchange, malformed);
}

TEST(g2_ag1_p1_grammar_live_congestion)
{
    p1_refuse_binding_byte(6, 0);
}

TEST(g2_ag1_p1_grammar_m3_trailing_record)
{
    P1Exchange exchange(P1Profile::ag1);
    exchange.respond();
    exchange.confirm();
    auto malformed = exchange.m3;
    // A complete, surplus zero-word TLV passes ordinary framing. AG1 M3
    // permits no record after PEERAUTH.
    malformed.insert(malformed.end(), 4, std::byte {});
    REQUIRE_EQ(
        pa::validate_payload(malformed, Fa2Phase::confirmation), Error::none);
    REQUIRE_EQ(exchange.listener.accept_confirmation(malformed, passphrase()),
        Error::invalid_extension);
    REQUIRE(!exchange.listener.failed());
    REQUIRE(!exchange.listener.ready_for_key_exchange());
    REQUIRE_EQ(exchange.lp.verifications, 0U);
    REQUIRE_EQ(exchange.lp.derivations, 0U);
    REQUIRE_EQ(exchange.listener.accept_confirmation(exchange.m3, passphrase()),
        Error::none);
}

TEST(g2_ag1_p1_profile_configuration_fixed)
{
    P1Exchange ordinary(P1Profile::ordinary), ag1(P1Profile::ag1);
    REQUIRE_EQ(
        ordinary.caller.configure_ag1(scalar(11), public_key(12), p1_binding()),
        Error::invalid_state);
    REQUIRE_EQ(
        ag1.caller.configure(scalar(11), public_key(12)), Error::invalid_state);
    ordinary.complete();
    ag1.complete();
    REQUIRE(p1_hash(P1Profile::ordinary, ordinary, false)
        != p1_hash(P1Profile::ag1, ag1, false));
}

TEST(g2_ag1_p1_cached_retransmission)
{
    P1Exchange exchange(P1Profile::ag1);
    exchange.complete();
    const auto caller_signatures = exchange.cp.signatures;
    const auto listener_signatures = exchange.lp.signatures;
    REQUIRE(std::ranges::equal(
        exchange.listener.cached(Fa2Phase::response), exchange.m2));
    REQUIRE(std::ranges::equal(
        exchange.caller.cached(Fa2Phase::confirmation), exchange.m3));
    REQUIRE_EQ(exchange.listener.seal_response(exchange.m2), Error::none);
    REQUIRE_EQ(exchange.caller.seal_confirmation(exchange.m3, passphrase()),
        Error::none);
    REQUIRE_EQ(exchange.listener.accept_confirmation(exchange.m3, passphrase()),
        Error::none);
    REQUIRE_EQ(exchange.cp.signatures, caller_signatures);
    REQUIRE_EQ(exchange.lp.signatures, listener_signatures);
}

TEST(g2_ag1_p1_confirmation_tag_vectors)
{
    P1Exchange ordinary(P1Profile::ordinary), ag1(P1Profile::ag1);
    ordinary.complete();
    ag1.complete();
    REQUIRE_EQ(ordinary.m1, ag1.m1);
    REQUIRE_EQ(ordinary.m2.size(), ag1.m2.size());
    REQUIRE_EQ(ordinary.m3.size(), ag1.m3.size());
    REQUIRE(std::ranges::equal(
        std::span {ordinary.m2}.first(ordinary.m2.size() - 96),
        std::span {ag1.m2}.first(ag1.m2.size() - 96)));
    REQUIRE(std::ranges::equal(
        std::span {ordinary.m3}.first(ordinary.m3.size() - 96),
        std::span {ag1.m3}.first(ag1.m3.size() - 96)));
    fa2_dump("AG1P1_synthetic_ECDH", p1_shared_secret());
    fa2_dump("AG1P1_synthetic_passphrase", passphrase());
    fa2_dump("AG1P1_listener_public_key", public_key(12));
    fa2_dump("AG1P1_caller_public_key", public_key(11));
    const auto dump = [](const P1Exchange& exchange, P1Profile profile,
                          const std::string& name) {
        fa2_dump(name + "_M1", exchange.m1);
        fa2_dump(name + "_M2", exchange.m2);
        fa2_dump(name + "_M3", exchange.m3);
        fa2_dump(name + "_HL", p1_hash(profile, exchange, false));
        fa2_dump(name + "_HC", p1_hash(profile, exchange, true));
        for (const bool caller : {false, true}) {
            const auto& flight = caller ? exchange.m3 : exchange.m2;
            const auto fields = std::span {flight}.last<96>();
            const auto signature = fields.first<64>();
            const auto tag = fields.last<32>();
            const auto role = name + (caller ? "_caller" : "_listener");
            REQUIRE(std::ranges::equal(
                p1_tag(profile, exchange, caller, signature), tag));
            fa2_dump(role + "_signature", signature);
            fa2_dump(role + "_tag", tag);
        }
    };
    dump(ordinary, P1Profile::ordinary, "ordinary");
    dump(ag1, P1Profile::ag1, "ag1");
}

TEST(g2_ag1_p1_ordinary_byte_identity)
{
    P1Exchange exchange(P1Profile::ordinary);
    exchange.complete();
    // The ordinary PV-1 vector, including the proofs.
    REQUIRE_EQ(exchange.m1,
        p1_unhex(
            "000000050004000500000064000005dc00006400ffffffff000003e912345678"
            "0000000000000000000000000000000000010003000105070000003f00780078"
            "000500032d3261666f6f727000000066000600016576696c0008000240000011"
            "020000007f170014000101020200000000000000000000000000000000000000"
            "0102030405060708090a0b0c0d0e0f10002000000000000090dcb9e1fcd87f51"
            "1d27f416aa0f8e0a1bb8dcc86814297a82229c7190c1854b7f16002201010100"
            "0220000031313131313131313131313131313131313131313131313131313131"
            "313131313250fcf686637c7b2e4ac86eb473bca53a582139f42b1523fd76364e"
            "67399e8342e7c342667d359397b3090d1d7eb88c897cd3c33b566a8215de24a0"
            "71d48c09041fe0ba71221dd3eddb2dd53df89f80d6198a6ec4f3510153b86bf8"
            "b131d059"));
    REQUIRE_EQ(exchange.m2,
        p1_unhex(
            "0000000500040005000000c8000005dc00006400ffffffff000003ea12345678"
            "0000000000000000000000000000000000020003000105070000003f00780078"
            "000500032d3261666f6f727000000066000600016576696c0008000240000022"
            "020000007f170014000102020200000000000000000000000000000000000000"
            "0102030405060708090a0b0c0d0e0f10002000000000000090dcb9e1fcd87f51"
            "1d27f416aa0f8e0a1bb8dcc86814297a82229c7190c1854b7f16003a01020100"
            "0220000032323232323232323232323232323232323232323232323232323232"
            "32323232c0dd241a50d48f99fcc7a186a6d44e0763ec90478e1def8e36f5c4e9"
            "50d67afb8286732ea96548b841a7cdc6eac062d8da78e57ce03ea2d60cbcd16b"
            "d8caec6cc5ff0120df5183e36d1389493d563f061f3c6ce37256a8937978100a"
            "894b209904807b6cd5830a858ebb15c9f2a1fc8c2d860d15038b7cff097e3df2"
            "652b35a46a45567350f84f7ce0b2d1591d614f5ede1582d68eb513e20c5db3ea"
            "ce07602c16282f6333bd4afddffe73ae4998244e0626ee6e6c75f34790f0c0b9"
            "8a8335a5"));
    REQUIRE_EQ(exchange.m3,
        p1_unhex(
            "000000050004000400000064000005dc00006400fffffffe000003e912345678"
            "000000000000000000000000000000000008000240000011020000007f170014"
            "0001030202000000000000000000000000000000000000000102030405060708"
            "090a0b0c0d0e0f10002000000000000090dcb9e1fcd87f511d27f416aa0f8e0a"
            "1bb8dcc86814297a82229c7190c1854b7f16001a0103010002200000e8f436f0"
            "af4169061aafec146fd4b671542aedcf5f70347f74f2436c1533843e1e42f2cb"
            "ed1a51e49910baecd2fd065304dd5f5fa8d0cceadac138da3e78082ccd02c5fe"
            "1c02d295e148bf12fc957aaa12499c7c86c402aa8bdc1163fd58fa58"));
}

namespace {

constexpr std::string_view child_ordinary_channel = "ordinary1";
constexpr std::string_view child_ag1_channel = "fa2-proof";
constexpr std::string_view child_other_ag1_channel = "ag1-other";
constexpr std::uint32_t child_other_listener_group = group_handle_mask | 0x44;
constexpr std::string_view child_unknown_channel = "unknown01";

struct Ag1ChildListener {
    PublicPeerSockets sockets;
    std::shared_ptr<compat::PeerSetupObservation> observation =
        std::make_shared<compat::PeerSetupObservation>();
    std::shared_ptr<compat::SocketRecord> child;
    const bool allow_unknown_callback_success;
    std::atomic<unsigned> chosen {
        0}; // 1 ordinary, 2 AG1, 3 no channel, 4 other AG1.
    std::atomic<bool> installed_credentials_without_profile {false};
    std::atomic<bool> waiting {false};
    std::atomic<bool> continue_callback {true};
    std::atomic<bool> stable_selection {false};

    explicit Ag1ChildListener(
        bool install_callback = true, bool allow_unknown = false)
        : allow_unknown_callback_success(allow_unknown)
    {
        const int enabled = 1;
        constexpr std::string_view password =
            "public peer socket test passphrase";
        REQUIRE_EQ(srt_setsockflag(sockets.listener,
                       compat::private_ag1_profile_listener, &enabled,
                       sizeof(enabled)),
            0);
        REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_PASSPHRASE,
                       password.data(), password.size()),
            0);
        if (install_callback)
            REQUIRE_EQ(
                srt_listen_callback(sockets.listener, callback, this), 0);
        sockets.listen();
    }

    ~Ag1ChildListener()
    {
        continue_callback.store(true);
        (void)srt_close(sockets.listener);
    }

    static int callback(void* context, SRTSOCKET handle, int, const sockaddr*,
        const char* stream)
    {
        auto& fixture = *static_cast<Ag1ChildListener*>(context);
        const auto name = std::string_view(stream);
        const auto profile = name == child_ag1_channel ? 2U
            : name == child_ordinary_channel           ? 1U
            : name == child_other_ag1_channel          ? 4U
                                                       : 3U;
        const auto record = compat::SocketRegistry::instance().find(handle);
        if (!record)
            return -1;
        {
            std::lock_guard lock(record->mutex);
            fixture.child = record;
            record->peer_setup_fixture = fixture.observation;
        }
        const auto set_credentials = [handle] {
            const int required = 1;
            const auto key = scalar(2);
            const auto pins = public_key(1);
            return srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       key.data(), key.size())
                == 0
                && srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       pins.data(), pins.size())
                == 0
                && srt_setsockflag(handle, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &required, sizeof(required))
                == 0;
        };
        if (profile == 3) {
            const bool no_selection =
                fixture.allow_unknown_callback_success && set_credentials();
            fixture.installed_credentials_without_profile.store(no_selection);
            fixture.chosen.store(profile);
            return no_selection ? 0 : -1;
        }
        auto binding = p1_binding();
        if (profile == 4)
            binding.listener_group = child_other_listener_group;
        const compat::Ag1ChildProfile selection {
            .ag1 = static_cast<std::uint8_t>(profile != 1), .binding = binding};
        if (srt_setsockflag(handle, compat::private_ag1_child_profile,
                &selection, sizeof(selection))
                != 0
            || !set_credentials())
            return -1;
        auto opposite = selection;
        opposite.ag1 ^= 1;
        fixture.stable_selection.store(
            srt_setsockflag(handle, compat::private_ag1_child_profile,
                &opposite, sizeof(opposite))
            == SRT_ERROR);
        fixture.chosen.store(profile);
        fixture.waiting.store(true);
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(1);
        while (!fixture.continue_callback.load()
            && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        return fixture.continue_callback.load() ? 0 : -1;
    }

    void ordinary_caller(std::string_view stream)
    {
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_STREAMID, stream.data(),
                       stream.size()),
            0);
    }

    void require_private_proof(bool changed_m1 = false)
    {
        REQUIRE(child);
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (std::chrono::steady_clock::now() < deadline) {
            {
                std::lock_guard lock(child->mutex);
                if (observation->private_m3_verified) {
                    REQUIRE_EQ(
                        observation->private_changed_m1_refused, changed_m1);
                    REQUIRE(!observation->crypto);
                    REQUIRE(!child->crypto);
                    REQUIRE(!child->runtime);
                    REQUIRE(!child->has_authenticated_peer);
                    return;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        REQUIRE(false);
    }

    void require_no_proof(bool adapter_expected = false)
    {
        REQUIRE(child);
        std::lock_guard lock(child->mutex);
        REQUIRE(!observation->private_m3_verified);
        if (!adapter_expected) {
            REQUIRE(!observation->selected);
            REQUIRE(!observation->exchange);
        }
        REQUIRE(!observation->crypto);
        REQUIRE(!child->has_authenticated_peer);
        REQUIRE(!child->runtime);
    }
};

struct Ag1ChildCaller {
    TrackingProvider provider;
    pa::Exchange proof {provider, true};
    UdpSocket udp;
    IpEndpoint endpoint;
    Handshake header;
    Fa2Bytes offer;
    const bool create;
    const Fa2Binding wire_binding;

    explicit Ag1ChildCaller(const sockaddr_in& address, bool ag1 = true,
        bool create_group = false, Fa2Binding selected = {},
        SequenceNumber join_wire_sequence = SequenceNumber {41})
        : endpoint(IpEndpoint::loopback(ntohs(address.sin_port)))
        , create(create_group)
        , wire_binding(selected)
    {
        const pa::Ag1Binding binding {selected.context,
            create ? std::array<std::byte, 16> {} : selected.incarnation,
            selected.caller_group, selected.listener_group, selected.slot};
        const auto configured = create
            ? proof.configure_ag1_create(scalar(1), public_key(2), binding)
            : ag1 ? proof.configure_ag1(scalar(1), public_key(2), binding)
                  : proof.configure(scalar(1), public_key(2));
        REQUIRE_EQ(configured, Error::none);
        REQUIRE_EQ(udp.bind(IpEndpoint::loopback(0)), Error::none);
        auto options = peer_handshake_options(true, 32);
        auto transport_config = peer_handshake_configuration(true, options);
        if (selected.slot != 0) {
            transport_config.local_socket_id += selected.slot;
            transport_config.initial_sequence = join_wire_sequence;
        }
        HandshakeMachine transport(transport_config);
        const auto induction = transport.start();
        send_action(induction.values[0], 0);
        const auto wire = receive();
        const auto cookie = decode_handshake_datagram(wire);
        REQUIRE(cookie);
        const auto actions = transport.receive(cookie.message);
        REQUIRE(actions.size != 0);
        REQUIRE_EQ(actions.values[0].kind, HandshakeActionKind::send);
        header = actions.values[0].packet;
        REQUIRE_EQ(header.request, HandshakeRequest::conclusion);
        header.encryption_field = 4;
        header.extension_field = handshake_extension_flag_handshake
            | handshake_extension_flag_config;
        pa::Record record;
        REQUIRE_EQ(proof.prepare_offer(32, record), Error::none);
        offer = proof_frame(record);
        if (!ag1) {
            const auto end = fa2_prefix(Fa2Phase::offer, {}).size();
            constexpr auto binding_records =
                2 * extension_header_size + group_membership_content_size + 80;
            offer.erase(
                offer.begin() + end - binding_records, offer.begin() + end);
        }
        REQUIRE_EQ(encode_handshake(header, offer), Error::none);
    }

    Fa2Bytes proof_frame(const pa::Record& record) const
    {
        auto flight = fa2_frame(record, wire_binding);
        if (create) {
            const auto ids = proof.ag1_create_ids(record.message);
            REQUIRE(ids);
            auto content = create_ag1_content(flight);
            content[3] = std::byte {1};
            std::ranges::copy(
                ids->creation, content.begin() + ag1_creation_offset);
            std::ranges::copy(
                ids->incarnation, content.begin() + ag1_incarnation_offset);
        }
        return flight;
    }

    void send_action(const HandshakeAction& action, std::uint32_t destination)
    {
        std::array<std::byte, 1500> wire {};
        const auto encoded = encode_handshake_datagram(
            action, PacketTimestamp {}, destination, wire);
        REQUIRE(encoded);
        REQUIRE(udp.send_to(
            std::span {wire}.first(encoded.bytes_written), endpoint));
    }

    void send(std::span<const std::byte> payload, std::uint32_t destination = 0)
    {
        std::array<std::byte, 1500> wire {};
        const auto encoded = encode_peer_authentication_datagram(
            payload, PacketTimestamp {}, destination, wire);
        REQUIRE(encoded);
        REQUIRE(udp.send_to(
            std::span {wire}.first(encoded.bytes_written), endpoint));
    }

    Fa2Bytes receive()
    {
        REQUIRE(udp.wait_readable(1500).ready);
        std::array<std::byte, 1500> wire {};
        const auto result = udp.receive_from(wire);
        REQUIRE(result);
        return {wire.begin(), wire.begin() + result.bytes_transferred};
    }

    static std::span<std::byte> stream_record(Fa2Bytes& payload)
    {
        auto tail = std::span {payload}.subspan(handshake_size);
        const auto hs = decode_extension(tail);
        REQUIRE(hs);
        tail = tail.subspan(hs.bytes_consumed);
        const auto stream = decode_extension(tail);
        REQUIRE(stream);
        REQUIRE_EQ(stream.extension.type, HandshakeExtensionType::stream_id);
        return tail.first(stream.bytes_consumed);
    }

    static void set_stream(Fa2Bytes& payload, std::string_view name)
    {
        const auto stream = stream_record(payload);
        const auto encoded = encode_stream_id(name, stream);
        REQUIRE(encoded);
        REQUIRE_EQ(encoded.bytes_written, stream.size());
    }

    void bind()
    {
        REQUIRE_EQ(proof.bind_offer(offer), Error::none);
    }

    HandshakeMessage response()
    {
        const auto wire = receive();
        const auto decoded = decode_handshake_datagram(wire);
        REQUIRE(decoded);
        REQUIRE(decoded.message.has_peer_authentication);
        return decoded.message;
    }

    void require_m2_binding(const HandshakeMessage& response) const
    {
        // Both JOIN flights carry HS, Stream ID, congestion and Group before
        // the private binding. Only M2 can have the response flight byte.
        const auto read_binding = [](std::span<const std::byte> payload,
                                      HandshakeExtensionType handshake_type) {
            auto tail = payload.subspan(handshake_size);
            for (const auto expected :
                {handshake_type, HandshakeExtensionType::stream_id,
                    HandshakeExtensionType::congestion,
                    HandshakeExtensionType::group}) {
                const auto extension = decode_extension(tail);
                REQUIRE(extension);
                REQUIRE_EQ(extension.extension.type, expected);
                tail = tail.subspan(extension.bytes_consumed);
            }
            const auto binding = decode_extension(tail);
            REQUIRE(binding);
            REQUIRE_EQ(binding.extension.type, pa::ag1_record_type);
            REQUIRE_EQ(binding.extension.content.size(), 80U);
            REQUIRE_EQ(tail[2], std::byte {0});
            REQUIRE_EQ(tail[3], std::byte {20});
            const auto record = tail.first(binding.bytes_consumed);
            tail = tail.subspan(binding.bytes_consumed);

            const auto proof_record = decode_extension(tail);
            REQUIRE(proof_record);
            REQUIRE_EQ(proof_record.extension.type,
                HandshakeExtensionType::peer_authentication);
            tail = tail.subspan(proof_record.bytes_consumed);
            if (!tail.empty()
                && handshake_type
                    == HandshakeExtensionType::handshake_response) {
                const auto identity = decode_extension(tail);
                REQUIRE(identity);
                REQUIRE_EQ(identity.extension.type,
                    HandshakeExtensionType::implementation_identity);
                tail = tail.subspan(identity.bytes_consumed);
            }
            REQUIRE(tail.empty());
            return record;
        };

        const auto m1 =
            read_binding(offer, HandshakeExtensionType::handshake_request);
        const auto m2 =
            read_binding(response.peer_authentication_payload.view(),
                HandshakeExtensionType::handshake_response);
        constexpr auto flight = extension_header_size + 2;
        REQUIRE_EQ(m1[flight], std::byte {1});
        REQUIRE_EQ(m2[flight], std::byte {2});
        REQUIRE(std::ranges::equal(m1.first(flight), m2.first(flight)));
        REQUIRE(
            std::ranges::equal(m1.subspan(flight + 1), m2.subspan(flight + 1)));
    }

    void confirm(const HandshakeMessage& response)
    {
        pa::Record record;
        REQUIRE_EQ(proof.prepare_confirmation(
                       response.peer_authentication_payload.view(), record),
            Error::none);
        auto m3 = proof_frame(record);
        auto confirm_header = header;
        confirm_header.request = HandshakeRequest::agreement;
        confirm_header.extension_field = handshake_extension_flag_config;
        REQUIRE_EQ(encode_handshake(confirm_header, m3), Error::none);
        constexpr std::string_view password =
            "public peer socket test passphrase";
        REQUIRE_EQ(
            proof.seal_confirmation(m3, std::as_bytes(std::span(password))),
            Error::none);
        send(m3, response.packet.socket_id);
    }

    void require_refusal()
    {
        const auto wire = receive();
        const auto decoded = decode_handshake_datagram(wire);
        REQUIRE(decoded);
        REQUIRE(static_cast<int>(decoded.message.packet.request) >= 1000);
        REQUIRE(!decoded.message.has_peer_authentication);
    }
};

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
struct LiveAg1Listener {
    PublicPeerSockets sockets;
    robotweax_srt_private_ag1_watch_v1* watch = nullptr;
    std::int32_t poll_fd = -1;
    std::mutex selection_mutex;
    Fa2Binding binding;
    bool create = true;
    // When set, the next raw caller reaches the listener through this address.
    const sockaddr_in* via = nullptr;
    // Admission callbacks that reached a selection, one per accepted M1.
    std::atomic<unsigned> selections {0};
    // When not zero, the admission callback sets this key refresh rate on
    // the child before it selects the profile.
    std::atomic<int> child_refresh_rate {0};
    // Optional override for trusted peer pins and ticket lifetime in tests.
    std::optional<std::vector<std::byte>> trusted_pins;
    std::uint64_t ticket_lifetime_ns = 2'000'000'000ULL;

    int group_poll = -1;

    explicit LiveAg1Listener(int listener_connect_timeout_ms = 0,
        int max_setup_per_ip = 0, int receive_buffer_bytes = 0)
    {
        const int async = 0;
        REQUIRE_EQ(srt_setsockflag(
                       sockets.listener, SRTO_RCVSYN, &async, sizeof(async)),
            0);
        if (receive_buffer_bytes > 0) {
            REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_RCVBUF,
                           &receive_buffer_bytes, sizeof(receive_buffer_bytes)),
                0);
        }
        if (listener_connect_timeout_ms > 0) {
            REQUIRE_EQ(srt_setsockflag(sockets.listener, SRTO_CONNTIMEO,
                           &listener_connect_timeout_ms,
                           sizeof(listener_connect_timeout_ms)),
                0);
        }
        if (max_setup_per_ip > 0) {
            REQUIRE_EQ(srt_setsockflag(sockets.listener,
                           SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP,
                           &max_setup_per_ip, sizeof(max_setup_per_ip)),
                0);
        }
        REQUIRE_EQ(robotweax_srt_private_ag1_watch_open_v1(
                       sockets.listener, &watch, &poll_fd),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        REQUIRE_EQ(srt_listen_callback(sockets.listener, select, this), 0);
        sockets.listen();
        group_poll = srt_epoll_create();
        REQUIRE(group_poll > 0);
    }

    ~LiveAg1Listener()
    {
        (void)srt_epoll_release(group_poll);
        robotweax_srt_private_ag1_watch_close_v1(watch);
        robotweax_srt_private_ag1_watch_release_v1(watch);
    }

    static int select(
        void* opaque, SRTSOCKET child, int, const sockaddr*, const char* stream)
    {
        if (std::string_view(stream) != child_ag1_channel)
            return -1;
        auto& listener = *static_cast<LiveAg1Listener*>(opaque);
        listener.selections.fetch_add(1U);
        std::lock_guard lock(listener.selection_mutex);
        const auto& binding = listener.binding;
        robotweax_srt_private_ag1_selection_v1 selection {};
        selection.relay_ticket_id = listener.create ? 17 : 18;
        selection.relay_ticket_deadline_ns =
            robotweax_srt_private_ag1_now_ns_v1() + listener.ticket_lifetime_ns;
        selection.caller_group_id = binding.caller_group;
        selection.listener_group_id = binding.listener_group;
        selection.profile = 1;
        selection.operation = listener.create ? 1 : 2;
        selection.slot = binding.slot;
        std::ranges::transform(
            binding.context, selection.context, [](std::byte byte) {
                return std::to_integer<std::uint8_t>(byte);
            });
        if (!listener.create)
            std::ranges::transform(
                binding.incarnation, selection.incarnation, [](std::byte byte) {
                    return std::to_integer<std::uint8_t>(byte);
                });
        const auto key = scalar(2);
        const auto default_pins = public_key(1);
        const auto pins_span = listener.trusted_pins
            ? std::span<const std::byte>(*listener.trusted_pins)
            : std::span<const std::byte>(default_pins);
        const int required = 1;
        if (const int rate = listener.child_refresh_rate.load(); rate != 0
            && srt_setsockflag(child, SRTO_KMREFRESHRATE, &rate, sizeof(rate))
                != 0)
            return -1;
        return robotweax_srt_private_ag1_select_v1(
                   child, &selection, sizeof(selection))
                    == ROBOTWEAX_SRT_PRIVATE_AG1_OK
                && srt_setsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       key.data(), key.size())
                    == 0
                && srt_setsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       pins_span.data(), pins_span.size())
                    == 0
                && srt_setsockflag(child, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &required, sizeof(required))
                    == 0
            ? 0
            : -1;
    }

    void require_empty()
    {
        robotweax_srt_private_ag1_prepared_v1* member = nullptr;
        robotweax_srt_private_ag1_snapshot_v1 snapshot {};
        REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                       watch, &member, &snapshot, sizeof(snapshot)),
            ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY);
        REQUIRE(!member);
    }
};

void require_unknown_ag1_statistics(SRTSOCKET member, SRTSOCKET group)
{
    for (const auto& [socket, unknown] :
        {std::pair {member, SRTSOCKET {0}}, std::pair {group, SRTGROUP_MASK}}) {
        SRT_TRACEBSTATS buffer;
        std::memset(&buffer, 0x5a, sizeof(buffer));
        const Fa2Bytes before(std::as_bytes(std::span {&buffer, 1}).begin(),
            std::as_bytes(std::span {&buffer, 1}).end());
        for (const auto queried : {unknown, socket}) {
            REQUIRE_EQ(srt_bstats(queried, &buffer, 0), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
            REQUIRE(std::ranges::equal(
                std::as_bytes(std::span {&buffer, 1}), before));
            REQUIRE_EQ(srt_bistats(queried, &buffer, 1, 1), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
            REQUIRE(std::ranges::equal(
                std::as_bytes(std::span {&buffer, 1}), before));
        }
    }
}

void require_unknown_ag1_group(SRTSOCKET group)
{
    for (const auto queried : {SRTGROUP_MASK, group}) {
        SRT_SOCKGROUPDATA row;
        ROBOTWEAX_SRT_GROUP_PATHDATA_V1 path;
        std::memset(&row, 0x5a, sizeof(row));
        std::memset(&path, 0x5a, sizeof(path));
        auto count = std::size_t {91};
        REQUIRE_EQ(srt_group_data(queried, &row, &count), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(count, 91U);
        REQUIRE_EQ(robotweax_srt_group_path_data_v1(queried, &path, &count),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(count, 91U);
        const auto sentinel = [](std::byte byte) {
            return byte == std::byte {0x5a};
        };
        REQUIRE(
            std::ranges::all_of(std::as_bytes(std::span {&row, 1}), sentinel));
        REQUIRE(
            std::ranges::all_of(std::as_bytes(std::span {&path, 1}), sentinel));
    }
}

void require_ag1_rows(
    SRTSOCKET group, std::initializer_list<SRTSOCKET> expected)
{
    std::array<SRT_SOCKGROUPDATA, 2> rows {};
    std::array<ROBOTWEAX_SRT_GROUP_PATHDATA_V1, 2> paths {};
    auto count = rows.size();
    REQUIRE_EQ(srt_group_data(group, rows.data(), &count),
        static_cast<int>(expected.size()));
    REQUIRE_EQ(count, expected.size());
    count = paths.size();
    REQUIRE_EQ(robotweax_srt_group_path_data_v1(group, paths.data(), &count),
        static_cast<int>(expected.size()));
    REQUIRE_EQ(count, expected.size());
    std::size_t index = 0;
    for (const auto handle : expected) {
        REQUIRE_EQ(rows[index].id, handle);
        REQUIRE_EQ(paths[index].member_id, handle);
        ++index;
    }
}

struct IncumbentContribution {
    UdpSocket udp;
    IpEndpoint listener;
    Fa2Bytes wire;
    // One further packet, for an incumbent-only control before a held JOIN.
    Fa2Bytes following;
    int controls = 0;
    // The member's original first flight, exactly as it went on the wire.
    Fa2Bytes first_flight;
};

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
enum class R6ReceiptMode {
    measure,
    pause,
    race,
    counter,
    queued,
    handoff,
    fragments
};

struct R6Receipts {
    using Clock = std::chrono::steady_clock;
    struct Sample {
        std::int32_t child;
        std::uint32_t sequence, message;
        Clock::time_point ingress, checked;
        bool eligible;
    };
    std::array<Sample, 512> samples {};
    std::atomic<std::size_t> count {0};
    std::atomic<bool> entered {false};
    std::atomic<bool> resume {false};

    static void pause(void* opaque) noexcept
    {
        auto& trace = *static_cast<R6Receipts*>(opaque);
        trace.entered.store(true, std::memory_order_release);
        trace.resume.wait(false, std::memory_order_acquire);
    }

    static void observe(void* opaque, std::int32_t child,
        std::uint32_t sequence, std::uint32_t message,
        Clock::time_point ingress, Clock::time_point checked,
        bool kept) noexcept
    {
        auto& trace = *static_cast<R6Receipts*>(opaque);
        const auto index = trace.count.load(std::memory_order_relaxed);
        if (index < trace.samples.size()) {
            trace.samples[index] = {
                child, sequence, message, ingress, checked, kept};
            trace.count.store(index + 1, std::memory_order_release);
        }
    }
    void require_count(std::size_t target)
    {
        const auto limit = Clock::now() + std::chrono::milliseconds(450);
        while (count.load(std::memory_order_acquire) < target
            && Clock::now() < limit)
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        REQUIRE_EQ(count.load(std::memory_order_acquire), target);
    }
};

// Independent of the library under test: a UDP forwarder that passes every
// datagram through untouched and notes what crossed the wire and when.
struct R6WireShim {
    using Clock = std::chrono::steady_clock;
    struct Seen {
        bool to_listener = false;
        Clock::time_point at {};
        bool data = false;
        std::uint32_t sequence = 0, message = 0, timestamp = 0;
        bool retransmitted = false;
        std::uint16_t control = 0, subtype = 0;
    };
    int front = -1, back = -1;
    sockaddr_in address {}, listener {}, caller {};
    std::mutex mutex;
    std::vector<Seen> seen;
    std::atomic<bool> stop {false};
    std::thread worker;

    explicit R6WireShim(const sockaddr_in& target)
        : listener(target)
    {
        const auto open = [](sockaddr_in* bound) {
            const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            REQUIRE(fd >= 0);
            sockaddr_in any {};
            any.sin_family = AF_INET;
            any.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(::bind(fd, reinterpret_cast<const sockaddr*>(&any),
                           sizeof(any)),
                0);
            if (bound) {
                socklen_t size = sizeof(*bound);
                REQUIRE_EQ(::getsockname(
                               fd, reinterpret_cast<sockaddr*>(bound), &size),
                    0);
            }
            return fd;
        };
        front = open(&address);
        back = open(nullptr);
        worker = std::thread([this] {
            run();
        });
    }
    ~R6WireShim()
    {
        stop.store(true, std::memory_order_release);
        worker.join();
        (void)::close(front);
        (void)::close(back);
    }
    R6WireShim(const R6WireShim&) = delete;
    R6WireShim& operator=(const R6WireShim&) = delete;

    void run()
    {
        std::array<std::byte, 2048> bytes {};
        bool have_caller = false;
        while (!stop.load(std::memory_order_acquire)) {
            std::array<pollfd, 2> ready {
                {{front, POLLIN, 0}, {back, POLLIN, 0}}};
            if (::poll(ready.data(), ready.size(), 5) <= 0)
                continue;
            for (std::size_t side = 0; side < ready.size(); ++side) {
                if (!(ready[side].revents & POLLIN))
                    continue;
                sockaddr_in from {};
                socklen_t from_size = sizeof(from);
                const auto size =
                    ::recvfrom(ready[side].fd, bytes.data(), bytes.size(), 0,
                        reinterpret_cast<sockaddr*>(&from), &from_size);
                if (size <= 0)
                    continue;
                const auto at = Clock::now();
                const bool to_listener = side == 0;
                if (to_listener) {
                    caller = from;
                    have_caller = true;
                } else if (!have_caller) {
                    continue;
                }
                const auto& target = to_listener ? listener : caller;
                (void)::sendto(to_listener ? back : front, bytes.data(),
                    static_cast<std::size_t>(size), 0,
                    reinterpret_cast<const sockaddr*>(&target), sizeof(target));
                Seen entry {.to_listener = to_listener, .at = at};
                // Read the 16-byte SRT header from the raw bytes here, with
                // no library decoder, so the capture stands on its own.
                const auto word = [&](std::size_t index) {
                    std::uint32_t value = 0;
                    for (std::size_t byte = 0; byte < 4; ++byte)
                        value = value << 8U
                            | std::to_integer<std::uint32_t>(
                                bytes[index * 4 + byte]);
                    return value;
                };
                if (size < 16) {
                    entry.control = 0xffff; // shorter than any SRT header
                } else if ((word(0) & 0x80000000U) == 0U) {
                    entry.data = true;
                    entry.sequence = word(0) & 0x7fffffffU;
                    entry.retransmitted = (word(1) & 0x04000000U) != 0U;
                    entry.message = word(1) & 0x03ffffffU;
                    entry.timestamp = word(2);
                } else {
                    entry.control =
                        static_cast<std::uint16_t>(word(0) >> 16U & 0x7fffU);
                    entry.subtype =
                        static_cast<std::uint16_t>(word(0) & 0xffffU);
                }
                std::lock_guard lock(mutex);
                seen.push_back(entry);
            }
        }
    }
    [[nodiscard]] std::vector<Seen> snapshot()
    {
        std::lock_guard lock(mutex);
        return seen;
    }
    [[nodiscard]] std::vector<Seen> caller_data()
    {
        auto all = snapshot();
        std::erase_if(all, [](const Seen& entry) {
            return !entry.to_listener || !entry.data;
        });
        return all;
    }
    static std::int64_t ns(Clock::time_point at)
    {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
            at.time_since_epoch())
            .count();
    }
};

void require_no_r6_alignment(
    const robotweax_srt_private_ag1_snapshot_v1& snapshot,
    compat::ConnectionRuntime& runtime, SequenceNumber wire)
{
    const auto child = static_cast<std::uint32_t>(snapshot.member_socket);
    std::size_t events = 0;
    compat::ag1::AlignmentEvent event;
    for (std::size_t index = 0;
        compat::ag1::alignment_events_for_testing.read(index, event); ++index) {
        if (event.child != child)
            continue;
        ++events;
        std::cout << "R6_ALIGNMENT_EVENT child=" << event.child
                  << " group=" << event.group << " wire=" << event.wire_sequence
                  << " applied=" << event.applied_sequence
                  << " seeded=" << event.seeded_group_cursor
                  << " published=" << event.member_published << '\n';
    }
    const auto applied = runtime.ag1_receive_alignment_for_testing();
    std::cout << "R6_ALIGNMENT child=" << child
              << " operation=" << int(snapshot.operation)
              << " events=" << events << " wire=" << applied.wire
              << " applied=" << applied.applied << '\n';
    REQUIRE(compat::ag1::alignment_events_for_testing.offered()
        <= compat::ag1::AlignmentEvents::capacity);
    REQUIRE_EQ(events, 0U);
    REQUIRE_EQ(applied.wire, wire.value());
    REQUIRE_EQ(applied.applied, applied.wire);
}

// MG-KM-1 and MG-KM-2 are selected from the environment, one at a time.
struct R6ScheduleGuardMutant {
    R6ScheduleGuardMutant()
    {
        const auto set = [](const char* name) {
            const auto value = std::getenv(name);
            return value && std::string_view(value) == "1";
        };
        auto mutant = ag1_r6::ScheduleGuardMutant::none;
        if (set("ROBOTWEAX_AG1_R6_MG_KM_1"))
            mutant = ag1_r6::ScheduleGuardMutant::start_ignores_schedule;
        else if (set("ROBOTWEAX_AG1_R6_MG_KM_2"))
            mutant =
                ag1_r6::ScheduleGuardMutant::attach_ignores_peer_authentication;
        ag1_r6::schedule_guard_mutant.store(mutant);
    }
    ~R6ScheduleGuardMutant()
    {
        ag1_r6::schedule_guard_mutant.store(ag1_r6::ScheduleGuardMutant::none);
    }
};

// Offers one shared schedule to every live session as its keys start, and
// requires that none took it.
struct R6SetupScheduleOffer {
    std::uint64_t offered, accepted;
    R6SetupScheduleOffer()
        : offered(ag1_r6::setup_schedule_probe.offered.load())
        , accepted(ag1_r6::setup_schedule_probe.accepted.load())
    {
        auto schedule = std::make_shared<SharedTransmitKeySchedule>(
            SharedTransmitKeySchedule::Configuration {.key_length = 32,
                .mode = CryptoMode::aes_gcm,
                .refresh_rate_packets = 64,
                .preannouncement_packets = 16,
                .origin = SequenceNumber {1}});
        std::lock_guard lock(ag1_r6::setup_schedule_probe.mutex);
        ag1_r6::setup_schedule_probe.schedule = std::move(schedule);
    }
    ~R6SetupScheduleOffer()
    {
        std::lock_guard lock(ag1_r6::setup_schedule_probe.mutex);
        ag1_r6::setup_schedule_probe.schedule.reset();
    }
    void require_refused(std::uint64_t members) const
    {
        const auto now_offered =
            ag1_r6::setup_schedule_probe.offered.load() - offered;
        const auto now_accepted =
            ag1_r6::setup_schedule_probe.accepted.load() - accepted;
        std::cout << "R6_SETUP_SCHEDULE_OFFER offered=" << now_offered
                  << " accepted=" << now_accepted << '\n';
        REQUIRE(now_offered >= members);
        REQUIRE_EQ(now_accepted, 0U);
    }
};

// Judged while the JOIN is held beside a contributing incumbent, in the one
// live incarnation both belong to.
void require_r6_key_isolation(CryptoSession& held_caller,
    compat::ConnectionRuntime& held,
    const robotweax_srt_private_ag1_snapshot_v1& incumbent,
    const IncumbentContribution& continued)
{
    // The held member's own keys do not open the incumbent's contribution.
    const auto decoded = decode_packet(continued.wire);
    REQUIRE(decoded && decoded.packet.kind == PacketKind::data);
    const auto budget = SocketOptions {}.payload_budget(
        IpAddressFamily::ipv4, CryptoMode::aes_gcm);
    const auto protected_payload =
        decode_protected_payload(decoded.packet.payload, budget);
    REQUIRE(protected_payload);
    std::array<std::byte, 1500> plain {};
    const auto opened = held_caller.open(decoded.packet.data,
        protected_payload.payload.ciphertext,
        protected_payload.payload.authentication_tag,
        std::span {plain}.first(protected_payload.payload.ciphertext.size()));
    REQUIRE(opened != Error::none);

    // Neither live listener child accepts a shared Group transmit schedule.
    const auto record =
        compat::SocketRegistry::instance().find(incumbent.member_socket);
    REQUIRE(record);
    std::shared_ptr<compat::ConnectionRuntime> established;
    {
        std::lock_guard lock(record->mutex);
        established = record->runtime;
    }
    REQUIRE(established);
    auto schedule = std::make_shared<SharedTransmitKeySchedule>(
        SharedTransmitKeySchedule::Configuration {.key_length = 32,
            .mode = CryptoMode::aes_gcm,
            .refresh_rate_packets = 64,
            .preannouncement_packets = 16,
            .origin = SequenceNumber {1}});
    const auto held_attach = held.attach_shared_schedule_for_testing(schedule);
    const auto incumbent_attach =
        established->attach_shared_schedule_for_testing(schedule);
    std::cout << "R6_KEY_ISOLATION incumbent=" << incumbent.member_socket
              << " held_opens_incumbent_data=" << (opened == Error::none)
              << " held_schedule_refused="
              << (held_attach == Error::invalid_state)
              << " incumbent_schedule_refused="
              << (incumbent_attach == Error::invalid_state) << '\n';
    REQUIRE_EQ(held_attach, Error::invalid_state);
    REQUIRE_EQ(incumbent_attach, Error::invalid_state);
}

// What the listener sent a member, as the shim saw it. Before the commit, or
// for a member that was never committed, only setup, the authenticated key
// exchange, keepalive and shutdown are allowed. DATA is never allowed.
void require_r6_held_controls(
    R6WireShim& shim, std::optional<R6WireShim::Clock::time_point> commit)
{
    std::size_t handshakes = 0, requests = 0, responses = 0, held = 0;
    for (const auto& entry : shim.snapshot()) {
        if (entry.to_listener)
            continue;
        const bool before = !commit || entry.at < *commit;
        std::cout << "R6_HELD_CONTROL data=" << entry.data << " control=0x"
                  << std::hex << entry.control << " subtype=0x" << entry.subtype
                  << std::dec << " captured_ns=" << R6WireShim::ns(entry.at)
                  << " held=" << before << '\n';
        REQUIRE(!entry.data);
        if (!before)
            continue;
        ++held;
        const auto type = static_cast<ControlType>(entry.control);
        const bool request = type == ControlType::user_defined
            && entry.subtype == authenticated_key_request_subtype;
        const bool response = type == ControlType::user_defined
            && entry.subtype == authenticated_key_response_subtype;
        handshakes += type == ControlType::handshake;
        requests += request;
        responses += response;
        REQUIRE(type == ControlType::handshake || type == ControlType::keepalive
            || type == ControlType::shutdown || request || response);
    }
    std::cout << "R6_HELD_CONTROLS held=" << held << " handshake=" << handshakes
              << " key_request=" << requests << " key_response=" << responses
              << '\n';
    // Not vacuous: the held window carried the proof and both key controls.
    REQUIRE(handshakes >= 1);
    REQUIRE(requests >= 1);
    REQUIRE(responses >= 2); // the initial response and the exact retry
}

// Holds the setup-to-runtime handoff open while one more datagram arrives.
struct R6Handoff {
    using Clock = std::chrono::steady_clock;
    const bool queue;
    std::shared_ptr<compat::DatagramChannel> channel;
    compat::ag1::PromotionHook hook {};
    std::mutex mutex;
    Ag1ChildCaller* caller = nullptr;
    Fa2Bytes wire;
    std::atomic<bool> observed {false};
    std::atomic<std::uint64_t> entered_ns {0}, released_ns {0};

    R6Handoff(SRTSOCKET listener, bool queue_setup_data)
        : queue(queue_setup_data)
    {
        const auto record = compat::SocketRegistry::instance().find(listener);
        REQUIRE(record);
        {
            std::lock_guard lock(record->mutex);
            channel = record->channel;
        }
        REQUIRE(channel);
        if (queue)
            channel->queue_ag1_setup_data_for_testing();
        hook.function = pause;
        hook.context = this;
        compat::ag1::promotion_hook_for_testing.store(
            &hook, std::memory_order_release);
    }
    ~R6Handoff()
    {
        compat::ag1::promotion_hook_for_testing.store(
            nullptr, std::memory_order_release);
    }
    void arm(Ag1ChildCaller& sender, Fa2Bytes datagram)
    {
        std::lock_guard lock(mutex);
        caller = &sender;
        wire = std::move(datagram);
    }

    static void pause(
        void* opaque, compat::ag1::PromotionPhase phase, std::uint32_t) noexcept
    {
        auto& self = *static_cast<R6Handoff*>(opaque);
        const bool wanted = self.queue
            ? phase == compat::ag1::PromotionPhase::actor_stopped
            : phase == compat::ag1::PromotionPhase::route_swapped;
        if (!wanted)
            return;
        std::lock_guard lock(self.mutex);
        if (!self.caller)
            return;
        const auto count = [&] {
            return self.queue
                ? self.channel->ag1_setup_data_queued_for_testing()
                : self.channel->ag1_stamped_for_testing();
        };
        const auto before = count();
        self.entered_ns.store(
            compat::ag1::ReceiveObservations::stamp(Clock::now()));
        if (!self.caller->udp.send_to(self.wire, self.caller->endpoint))
            return;
        // Queued: the channel must have placed it in the setup inbox.
        // Handoff: the channel must have stamped it while this thread still
        // holds the routing lock, so its dispatch waits for the swap.
        const auto limit = Clock::now() + std::chrono::milliseconds(400);
        while (count() == before && Clock::now() < limit)
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        self.observed.store(count() != before, std::memory_order_release);
        self.released_ns.store(
            compat::ag1::ReceiveObservations::stamp(Clock::now()));
    }
};

using R6Record = compat::ag1::ReceiveObservations::Record;
using R6Stage = compat::ag1::ReceiveObservations::Stage;

std::vector<R6Record> r6_arrivals(
    const compat::ag1::ReceiveObservations& seen, std::size_t expected)
{
    const auto limit =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(600);
    std::vector<R6Record> records;
    for (;;) {
        records.clear();
        R6Record record;
        while (records.size() < compat::ag1::ReceiveObservations::capacity
            && seen.read(records.size(), record))
            records.push_back(record);
        if (records.size() >= expected
            || std::chrono::steady_clock::now() >= limit)
            break;
        std::this_thread::sleep_for(std::chrono::microseconds(200));
    }
    REQUIRE(!seen.overflowed());
    REQUIRE_EQ(seen.offered(), expected);
    REQUIRE_EQ(records.size(), expected);
    return records;
}

void print_r6_arrivals(std::span<const R6Record> records)
{
    constexpr std::array<std::string_view, 4> stages {
        "setup_route", "promotion_drain", "runtime", "setup_actor"};
    constexpr std::array<std::string_view, 4> boundaries {
        "middle", "last", "first", "solo"};
    for (const auto& record : records)
        std::cout << "R6_ARRIVAL child=" << record.child
                  << " sequence=" << record.sequence
                  << " message=" << record.message
                  << " boundary=" << boundaries[record.boundary & 3U]
                  << " stage=" << stages[static_cast<std::size_t>(record.stage)]
                  << " phase="
                  << (record.post_commit ? "post_commit" : "pre_commit")
                  << " disposition=" << (record.kept ? "kept" : "dropped")
                  << " ingress_ns=" << record.ingress_ns << '\n';
}

void require_r6_arrival(const R6Record& record, R6Stage stage,
    std::uint32_t sequence, bool post_commit, bool kept)
{
    REQUIRE_EQ(static_cast<int>(record.stage), static_cast<int>(stage));
    REQUIRE_EQ(record.sequence, sequence);
    REQUIRE_EQ(record.post_commit, post_commit);
    REQUIRE_EQ(record.kept, kept);
}

std::uint64_t r6_pre_commit_dropped(SRTSOCKET child)
{
    std::uint64_t count = ~std::uint64_t {0};
    int size = sizeof(count);
    REQUIRE_EQ(srt_getsockflag(child, compat::private_ag1_pre_commit_dropped,
                   &count, &size),
        0);
    REQUIRE_EQ(size, static_cast<int>(sizeof(count)));
    return count;
}

template <class MakePiece>
void exercise_r6_observations(R6ReceiptMode mode, LiveAg1Listener& listener,
    Ag1ChildCaller& caller, const MakePiece& make_piece,
    const Fa2Bytes& media_wire,
    const std::shared_ptr<compat::ConnectionRuntime>& runtime,
    robotweax_srt_private_ag1_prepared_v1* member,
    const robotweax_srt_private_ag1_snapshot_v1& snapshot, R6Handoff* handoff)
{
    const auto child = snapshot.member_socket;
    const auto group = snapshot.listener_group_socket;
    const auto record = compat::SocketRegistry::instance().find(child);
    REQUIRE(record);
    std::shared_ptr<compat::ag1::ReceiveObservations> seen;
    {
        std::lock_guard lock(record->mutex);
        seen = record->ag1_receive_observations;
    }
    REQUIRE(seen);
    const auto id = static_cast<std::uint32_t>(child);
    const auto first = caller.header.initial_sequence;
    const auto send = [&](const Fa2Bytes& wire) {
        REQUIRE(caller.udp.send_to(wire, caller.endpoint));
    };
    const auto commit = [&] {
        REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        const int readable = SRT_EPOLL_IN;
        REQUIRE_EQ(
            srt_epoll_add_usock(listener.group_poll, group, &readable), 0);
    };
    const auto nothing_delivered = [&] {
        std::array<char, 1500> bytes {};
        REQUIRE_EQ(srt_recvmsg2(group, bytes.data(), bytes.size(), nullptr),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    };
    const auto delivered = [&] {
        SRT_EPOLL_EVENT ready {};
        REQUIRE_EQ(srt_epoll_uwait(listener.group_poll, &ready, 1, 800), 1);
        std::array<char, 1500> bytes {};
        const auto size =
            srt_recvmsg2(group, bytes.data(), bytes.size(), nullptr);
        REQUIRE(size >= 0);
        return std::string(bytes.data(), static_cast<std::size_t>(size));
    };
    constexpr std::string_view media = "synthetic contribution";
    std::vector<R6Record> records;

    if (mode == R6ReceiptMode::counter) {
        // One copy met the setup route, the same bytes met the runtime.
        records = r6_arrivals(*seen, 2);
        require_r6_arrival(
            records[0], R6Stage::setup_route, first.value(), false, false);
        require_r6_arrival(
            records[1], R6Stage::runtime, first.value(), false, false);
        REQUIRE(records[0].ingress_ns != 0
            && records[0].ingress_ns < records[1].ingress_ns);
        REQUIRE_EQ(r6_pre_commit_dropped(child), 2U);

        // Exact size only; a refusal leaves the buffer and the size alone.
        for (const int wrong : {0, 4, 7, 9, 16}) {
            std::array<std::uint64_t, 2> sentinel {
                0x5a5a5a5a5a5a5a5aULL, 0xa5a5a5a5a5a5a5a5ULL};
            int size = wrong;
            REQUIRE_EQ(
                srt_getsockflag(child, compat::private_ag1_pre_commit_dropped,
                    sentinel.data(), &size),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
            REQUIRE_EQ(size, wrong);
            REQUIRE_EQ(sentinel[0], 0x5a5a5a5a5a5a5a5aULL);
            REQUIRE_EQ(sentinel[1], 0xa5a5a5a5a5a5a5a5ULL);
        }
        // Read-only, and only for a live AG1 listener child.
        std::uint64_t value = 0;
        int size = sizeof(value);
        REQUIRE_EQ(
            srt_setsockflag(child, compat::private_ag1_pre_commit_dropped,
                &value, sizeof(value)),
            SRT_ERROR);
        for (const SRTSOCKET other :
            {listener.sockets.listener, listener.sockets.caller, group}) {
            value = 0x1122334455667788ULL;
            size = sizeof(value);
            REQUIRE_EQ(
                srt_getsockflag(other, compat::private_ag1_pre_commit_dropped,
                    &value, &size),
                SRT_ERROR);
            REQUIRE_EQ(value, 0x1122334455667788ULL);
            REQUIRE_EQ(size, static_cast<int>(sizeof(value)));
        }
        REQUIRE_EQ(r6_pre_commit_dropped(child), 2U);

        commit();
        REQUIRE_EQ(
            r6_pre_commit_dropped(child), 2U); // commit does not clear it
        value = 0x1122334455667788ULL;
        size = sizeof(value);
        REQUIRE_EQ(srt_getsockflag(group,
                       compat::private_ag1_pre_commit_dropped, &value, &size),
            SRT_ERROR);
        REQUIRE_EQ(value, 0x1122334455667788ULL);
        send(media_wire);
        REQUIRE_EQ(delivered(), media);
        records = r6_arrivals(*seen, 3);
        require_r6_arrival(
            records[2], R6Stage::runtime, first.value(), true, true);
        // A post-commit duplicate is neither stored nor a pre-commit drop.
        send(media_wire);
        records = r6_arrivals(*seen, 4);
        require_r6_arrival(
            records[3], R6Stage::runtime, first.value(), true, false);
        nothing_delivered();
        REQUIRE_EQ(r6_pre_commit_dropped(child), 2U);
        REQUIRE_EQ(r6_pre_commit_dropped(child), 2U);
    } else if (mode == R6ReceiptMode::queued) {
        REQUIRE(handoff && handoff->observed.load(std::memory_order_acquire));
        const auto held = first.advanced(700).value();
        // The proof-time copy reached the setup actor. The copy sent after
        // the actor stopped stayed queued until the runtime took the route.
        records = r6_arrivals(*seen, 3);
        require_r6_arrival(
            records[0], R6Stage::setup_actor, first.value(), false, false);
        require_r6_arrival(
            records[1], R6Stage::promotion_drain, held, false, false);
        require_r6_arrival(
            records[2], R6Stage::runtime, first.value(), false, false);
        REQUIRE_EQ(r6_pre_commit_dropped(child), 3U);
        REQUIRE(!runtime->has_received_data());
        REQUIRE_EQ(runtime->buffer_packet_counts().available_receive, 0U);
        commit();
        nothing_delivered();
        REQUIRE(!runtime->has_received_data());
        send(media_wire);
        REQUIRE_EQ(delivered(), media);
        records = r6_arrivals(*seen, 4);
        require_r6_arrival(
            records[3], R6Stage::runtime, first.value(), true, true);
        REQUIRE_EQ(r6_pre_commit_dropped(child), 3U);
    } else if (mode == R6ReceiptMode::handoff) {
        REQUIRE(handoff && handoff->observed.load(std::memory_order_acquire));
        const auto held = first.advanced(700).value();
        records = r6_arrivals(*seen, 3);
        require_r6_arrival(
            records[0], R6Stage::setup_route, first.value(), false, false);
        // Stamped while the swap held the routing lock, decided on the
        // runtime route with that original stamp, and discarded.
        require_r6_arrival(records[1], R6Stage::runtime, held, false, false);
        REQUIRE(records[1].ingress_ns >= handoff->entered_ns.load());
        REQUIRE(records[1].ingress_ns <= handoff->released_ns.load());
        require_r6_arrival(
            records[2], R6Stage::runtime, first.value(), false, false);
        REQUIRE_EQ(r6_pre_commit_dropped(child), 3U);
        REQUIRE(!runtime->has_received_data());
        commit();
        nothing_delivered();
        send(media_wire);
        REQUIRE_EQ(delivered(), media);
        records = r6_arrivals(*seen, 4);
        require_r6_arrival(
            records[3], R6Stage::runtime, first.value(), true, true);
        REQUIRE_EQ(r6_pre_commit_dropped(child), 3U);
        std::cout << "R6_HANDOFF entered_ns=" << handoff->entered_ns.load()
                  << " ingress_ns=" << records[1].ingress_ns
                  << " released_ns=" << handoff->released_ns.load() << '\n';
    } else {
        constexpr std::string_view head = "fragment-before-commit|",
                                   tail = "fragment-after-commit";
        const auto opening = make_piece(first, 1, MessageBoundary::first, head);
        const auto closing =
            make_piece(first.advanced(1), 1, MessageBoundary::last, tail);
        records = r6_arrivals(*seen, 2);
        send(opening);
        records = r6_arrivals(*seen, 3);
        require_r6_arrival(
            records[2], R6Stage::runtime, first.value(), false, false);
        REQUIRE_EQ(records[2].boundary,
            static_cast<std::uint8_t>(MessageBoundary::first));
        REQUIRE_EQ(r6_pre_commit_dropped(child), 3U);
        commit();
        // The closing fragment is a fresh arrival and is stored, but commit
        // cannot supply the opening fragment that was discarded.
        send(closing);
        records = r6_arrivals(*seen, 4);
        require_r6_arrival(records[3], R6Stage::runtime,
            first.advanced(1).value(), true, true);
        nothing_delivered();
        // Only a new arrival of the opening fragment completes the message.
        send(opening);
        const auto message = delivered();
        REQUIRE_EQ(message, std::string(head) + std::string(tail));
        records = r6_arrivals(*seen, 5);
        require_r6_arrival(
            records[4], R6Stage::runtime, first.value(), true, true);
        REQUIRE_EQ(r6_pre_commit_dropped(child), 3U);
    }
    print_r6_arrivals(records);
    std::cout << "R6_PRE_COMMIT_DROPPED child=" << id
              << " count=" << r6_pre_commit_dropped(child) << '\n';
    for (const auto& arrival : records)
        REQUIRE_EQ(arrival.child, id);
    REQUIRE_EQ(srt_close(group), 0);
}

void exercise_r6_receipts(R6ReceiptMode mode, Ag1ChildCaller& caller,
    const Fa2Bytes& datagram,
    const std::shared_ptr<compat::ConnectionRuntime>& runtime,
    const std::shared_ptr<compat::ag1::PreparedMember>& prepared,
    robotweax_srt_private_ag1_prepared_v1* member, SRTSOCKET group)
{
    auto trace = std::make_shared<R6Receipts>();
    struct Unblock {
        R6Receipts& trace;
        ~Unblock()
        {
            trace.resume.store(true, std::memory_order_release);
            trace.resume.notify_all();
        }
    } unblock {*trace};
    const auto probe =
        std::make_shared<compat::ConnectionRuntime::ReceiptProbe>();
    if (mode == R6ReceiptMode::pause)
        probe->before = R6Receipts::pause;
    probe->after = R6Receipts::observe;
    probe->context = trace;
    runtime->set_ag1_receipt_probe(probe);

    const auto send = [&] {
        return static_cast<bool>(caller.udp.send_to(datagram, caller.endpoint));
    };
    const auto cutoff = [&] {
        REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        return prepared->commit_time_for_testing();
    };
    R6Receipts::Clock::time_point commit;
    std::size_t expected = 0;
    if (mode == R6ReceiptMode::measure) {
        for (std::size_t end = 32; end <= trace->samples.size(); end += 32) {
            for (std::size_t index = end - 32; index < end; ++index)
                REQUIRE(send());
            trace->require_count(end);
        }
        expected = trace->samples.size();
        commit = cutoff();
    } else if (mode == R6ReceiptMode::pause) {
        REQUIRE(send());
        const auto limit =
            R6Receipts::Clock::now() + std::chrono::milliseconds(400);
        while (!trace->entered.load(std::memory_order_acquire)
            && R6Receipts::Clock::now() < limit)
            std::this_thread::sleep_for(std::chrono::microseconds(200));
        REQUIRE(trace->entered.load(std::memory_order_acquire));
        commit = cutoff();
        trace->resume.store(true, std::memory_order_release);
        trace->resume.notify_all();
        trace->require_count(1);
        REQUIRE(!runtime->has_received_data());
        REQUIRE(!prepared->accepts_receipt(
            prepared->reservation().member_generation, commit));
        REQUIRE(send());
        trace->require_count(2);
        expected = 2;
    } else {
        std::atomic<bool> sent {true};
        std::jthread sender([&] {
            for (unsigned i = 0; i < 256; ++i) {
                if (!send())
                    sent.store(false);
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
        });
        const auto limit =
            R6Receipts::Clock::now() + std::chrono::milliseconds(450);
        while (trace->count.load(std::memory_order_acquire) < 32
            && R6Receipts::Clock::now() < limit)
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        REQUIRE(trace->count.load(std::memory_order_acquire) >= 32);
        commit = cutoff();
        sender.join();
        REQUIRE(sent.load());
        expected = 256;
        trace->require_count(expected);
    }
    runtime->set_ag1_receipt_probe({});
    std::size_t pre = 0, post = 0;
    for (const auto& sample : std::span {trace->samples}.first(expected)) {
        const bool eligible = sample.ingress > commit;
        REQUIRE_EQ(sample.eligible, eligible);
        REQUIRE(sample.checked >= sample.ingress);
        pre += !eligible;
        post += eligible;
        std::cout << "R6_GUARD_SAMPLE child=" << sample.child
                  << " sequence=" << sample.sequence
                  << " message=" << sample.message << " classification="
                  << (eligible ? "post_commit" : "pre_commit")
                  << " eligible=" << sample.eligible << " delay_ns="
                  << std::chrono::duration_cast<std::chrono::nanoseconds>(
                         sample.checked - sample.ingress)
                         .count()
                  << '\n';
    }
    REQUIRE(pre > 0);
    std::chrono::nanoseconds longest {};
    for (const auto& sample : std::span {trace->samples}.first(expected))
        longest = std::max(longest,
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                sample.checked - sample.ingress));
    std::cout << "R6_GUARD_MAX samples=" << expected
              << " max_ns=" << longest.count() << '\n';
    if (mode == R6ReceiptMode::measure) {
        REQUIRE_EQ(post, 0U);
        REQUIRE(!runtime->has_received_data());
    } else {
        REQUIRE(post > 0);
    }
    REQUIRE_EQ(srt_close(group), 0);
}
#endif

robotweax_srt_private_ag1_snapshot_v1 live_ag1_prepares_after_initial_keys(
    LiveAg1Listener& listener, Fa2Binding expected = {},
    const robotweax_srt_private_ag1_snapshot_v1* incumbent = nullptr,
    bool deny = false, bool expire = false, bool overlap = false,
    IncumbentContribution* continued = nullptr
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    ,
    std::optional<R6ReceiptMode> receipt_mode = std::nullopt
#endif
)
{
    const bool create = incumbent == nullptr;
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.create = create;
        listener.binding = expected;
    }
    Ag1ChildCaller caller(
        listener.via ? *listener.via : listener.sockets.address, true, create,
        expected, SequenceNumber {overlap ? 1U : 41U});
    caller.bind();
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    std::unique_ptr<R6Handoff> handoff;
    if (receipt_mode == R6ReceiptMode::queued
        || receipt_mode == R6ReceiptMode::handoff)
        handoff = std::make_unique<R6Handoff>(
            listener.sockets.listener, *receipt_mode == R6ReceiptMode::queued);
#endif
    caller.send(caller.offer);
    const auto response = caller.response();
    listener.require_empty();
    caller.confirm(response);

    const CryptoConfiguration configuration {
        .passphrase = "public peer socket test passphrase",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
    };
    CryptoSession crypto(configuration, caller.provider);
    REQUIRE_EQ(crypto.start_peer_authentication(caller.proof), Error::none);

    const auto send = [&](bool reply, std::span<const std::byte> material) {
        std::array<std::byte, 256> sealed {}, wire {};
        std::size_t size = 0;
        REQUIRE_EQ(crypto.session_authentication()->seal(
                       reply, material, sealed, size),
            Error::none);
        MutablePacketView packet {
            .kind = PacketKind::control,
            .control = {.type = ControlType::user_defined,
                .subtype = reply ? authenticated_key_response_subtype
                                 : authenticated_key_request_subtype,
                .destination_socket_id = response.packet.socket_id},
            .payload = std::span {sealed}.first(size),
        };
        const auto encoded = encode_packet(packet, wire);
        REQUIRE(encoded);
        REQUIRE(caller.udp.send_to(
            std::span {wire}.first(encoded.bytes_written), caller.endpoint));
    };
    const auto receive = [&](bool reply, bool retry = false) {
        const auto wire = caller.receive();
        const auto packet = decode_packet(wire);
        REQUIRE(packet);
        REQUIRE_EQ(packet.packet.kind, PacketKind::control);
        REQUIRE_EQ(packet.packet.control.type, ControlType::user_defined);
        REQUIRE_EQ(packet.packet.control.subtype,
            reply ? authenticated_key_response_subtype
                  : authenticated_key_request_subtype);
        std::span<const std::byte> material;
        REQUIRE(crypto.session_authentication()->open(
            reply, packet.packet.payload, material));
        if (retry)
            return Fa2Bytes(material.begin(), material.end());
        REQUIRE_EQ(reply ? crypto.acknowledge_key_material(material, false)
                         : crypto.accept_key_material(material, false),
            Error::none);
        return Fa2Bytes {};
    };
    receive(false);
    listener.require_empty();
    const auto pending = crypto.pending_key_material();
    const Fa2Bytes initial_request(pending.begin(), pending.end());
    send(false, initial_request);
    receive(true);
    listener.require_empty();
    // Send the same valid encrypted DATA before promotion and again on the
    // promoted route before commit. Only a new receipt after commit can enter.
    constexpr std::string_view media = "synthetic contribution";
    const auto make_piece = [&](SequenceNumber sequence, std::uint32_t message,
                                MessageBoundary boundary,
                                std::string_view media) {
        std::array<std::byte, 1500> data {};
        const auto budget = SocketOptions {}.payload_budget(
            IpAddressFamily::ipv4, CryptoMode::aes_gcm);
        const auto payload = prepare_protected_payload(
            std::span {data}.subspan(packet_header_size), media.size(), budget);
        REQUIRE(payload);
        MutablePacketView header;
        header.kind = PacketKind::data;
        header.data.sequence = sequence;
        header.data.message_number = message;
        header.data.boundary = boundary;
        header.data.in_order = true;
        header.data.destination_socket_id = response.packet.socket_id;
        header.data.encryption_key = crypto.sender_key_for(sequence);
        REQUIRE(encode_packet(header, data));
        EncryptionKey key = EncryptionKey::none;
        REQUIRE_EQ(crypto.seal(header.data, std::as_bytes(std::span {media}),
                       payload.payload.ciphertext,
                       payload.payload.authentication_tag, key),
            Error::none);
        REQUIRE_EQ(key, header.data.encryption_key);
        return Fa2Bytes(data.begin(),
            data.begin() + packet_header_size + payload.bytes_written);
    };
    const auto make_media = [&](SequenceNumber sequence,
                                std::uint32_t message) {
        return make_piece(sequence, message, MessageBoundary::solo, media);
    };
    const auto media_wire = make_media(caller.header.initial_sequence, 1);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (handoff) {
        // Never eligible, so it needs no valid protection: it is discarded
        // before crypto. A distinct sequence identifies it in the record.
        std::array<std::byte, 64> plain {};
        MutablePacketView header;
        header.kind = PacketKind::data;
        header.data.sequence = caller.header.initial_sequence.advanced(700);
        header.data.message_number = 7;
        header.data.boundary = MessageBoundary::solo;
        header.data.destination_socket_id = response.packet.socket_id;
        header.payload = std::span {plain}.first(16);
        std::array<std::byte, 128> wire {};
        const auto encoded = encode_packet(header, wire);
        REQUIRE(encoded);
        handoff->arm(caller,
            Fa2Bytes(wire.begin(), wire.begin() + encoded.bytes_written));
    }
#endif
    REQUIRE(caller.udp.send_to(media_wire, caller.endpoint));
    send(true, crypto.key_material_response());

    pollfd event {listener.poll_fd, POLLIN, 0};
    REQUIRE_EQ(::poll(&event, 1, 1000), 1);
    REQUIRE(event.revents & POLLIN);
    robotweax_srt_private_ag1_prepared_v1* member = nullptr;
    robotweax_srt_private_ag1_snapshot_v1 snapshot {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   listener.watch, &member, &snapshot, sizeof(snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    const auto release = &robotweax_srt_private_ag1_release_v1;
    const std::unique_ptr<robotweax_srt_private_ag1_prepared_v1,
        decltype(release)>
        prepared(member, release);
    REQUIRE(member);
    REQUIRE_EQ(snapshot.relay_ticket_id, create ? 17U : 18U);
    REQUIRE(snapshot.attempt_id != 0);
    REQUIRE(snapshot.member_generation != 0);
    REQUIRE_EQ(snapshot.member_socket,
        static_cast<SRTSOCKET>(response.packet.socket_id));
    REQUIRE_EQ(srt_getsockstate(snapshot.member_socket), SRTS_CONNECTING);
    REQUIRE(compat::is_group_handle(snapshot.listener_group_socket));
    REQUIRE(snapshot.group_generation != 0);
    const auto group = snapshot.listener_group_socket;
    if (incumbent) {
        REQUIRE_EQ(group, incumbent->listener_group_socket);
        REQUIRE_EQ(snapshot.group_generation, incumbent->group_generation);
        require_ag1_rows(group, {incumbent->member_socket});
        require_unknown_ag1_statistics(snapshot.member_socket, SRTGROUP_MASK);
    } else {
        require_unknown_ag1_group(group);
        require_unknown_ag1_statistics(snapshot.member_socket, group);
        REQUIRE(!compat::GroupRegistry::instance().live_group_view(group));
    }
    REQUIRE_EQ(snapshot.caller_group_id, expected.caller_group);
    REQUIRE_EQ(snapshot.listener_group_id, expected.listener_group);
    REQUIRE_EQ(snapshot.operation, create ? 1 : 2);
    REQUIRE_EQ(snapshot.slot, expected.slot);
    REQUIRE(std::ranges::equal(
        std::as_bytes(std::span {snapshot.context}), expected.context));
    pa::Digest pin {};
    REQUIRE_EQ(caller.provider.sha256(public_key(1), pin), Error::none);
    REQUIRE(std::ranges::equal(
        std::as_bytes(std::span {snapshot.verified_key_id}), pin));
    const auto ids = create
        ? caller.proof.ag1_create_ids(pa::Message::confirmation)
        : std::make_optional(pa::Ag1CreateIds {{}, expected.incarnation});
    REQUIRE(ids);
    REQUIRE(std::ranges::equal(
        std::as_bytes(std::span {snapshot.creation_id}), ids->creation));
    REQUIRE(std::ranges::equal(
        std::as_bytes(std::span {snapshot.incarnation}), ids->incarnation));
    const auto child =
        compat::SocketRegistry::instance().find(snapshot.member_socket);
    REQUIRE(child);
    std::shared_ptr<compat::ConnectionRuntime> runtime;
    IpEndpoint caller_endpoint;
    {
        std::lock_guard lock(child->mutex);
        runtime = child->runtime;
        caller_endpoint = child->peer_endpoint;
    }
    REQUIRE(runtime);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    // Private alignment observation, judged while the member is still held.
    require_no_r6_alignment(snapshot, *runtime, caller.header.initial_sequence);
    if (incumbent && continued)
        require_r6_key_isolation(crypto, *runtime, *incumbent, *continued);
#endif
    const auto held_stamp = std::chrono::steady_clock::now();
    REQUIRE(caller.udp.send_to(media_wire, caller.endpoint));
    send(false, initial_request);
    REQUIRE_EQ(receive(true, true), initial_request);
    listener.require_empty();
    REQUIRE_EQ(runtime->buffer_packet_counts().available_receive, 0U);
    REQUIRE(!runtime->has_received_data());
    std::array<std::byte, 1500> held_read {};
    REQUIRE_EQ(runtime->receive_message(held_read, false, -1).status,
        compat::MessageIoStatus::invalid_state);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (receipt_mode) {
        std::shared_ptr<compat::ag1::PreparedMember> exact;
        {
            std::lock_guard lock(child->mutex);
            exact = child->live_ag1_prepared;
        }
        REQUIRE(exact);
        if (*receipt_mode >= R6ReceiptMode::counter) {
            exercise_r6_observations(*receipt_mode, listener, caller,
                make_piece, media_wire, runtime, member, snapshot,
                handoff.get());
            return snapshot;
        }
        exercise_r6_receipts(
            *receipt_mode, caller, media_wire, runtime, exact, member, group);
        return snapshot;
    }
#endif
    std::array<char, 1500> contributed {};
    REQUIRE_EQ(
        srt_recvmsg2(group, contributed.data(), contributed.size(), nullptr),
        SRT_ERROR);
    REQUIRE_EQ(
        srt_getlasterror(nullptr), incumbent ? SRT_EASYNCRCV : SRT_EINVSOCK);
    if (incumbent) {
        const auto held_view =
            compat::GroupRegistry::instance().live_group_view(group);
        REQUIRE(held_view);
        SRT_TRACEBSTATS held_statistics {};
        REQUIRE_EQ(srt_bstats(group, &held_statistics, 0), 0);
        REQUIRE_EQ(held_statistics.pktRecvUniqueTotal,
            1 + (continued ? continued->controls : 0));
        if (continued) {
            REQUIRE(
                continued->udp.send_to(continued->wire, continued->listener));
            SRT_EPOLL_EVENT pending {};
            REQUIRE_EQ(
                srt_epoll_uwait(listener.group_poll, &pending, 1, 800), 1);
            REQUIRE_EQ(pending.fd, group);
            REQUIRE_EQ(pending.events, SRT_EPOLL_IN);
            REQUIRE_EQ(srt_recvmsg2(group, contributed.data(),
                           contributed.size(), nullptr),
                static_cast<int>(media.size()));
            const auto progressed =
                compat::GroupRegistry::instance().live_group_view(group);
            REQUIRE(progressed);
            REQUIRE_EQ(progressed->size, 1U);
            REQUIRE_EQ(progressed->members[0].id, incumbent->member_socket);
            REQUIRE_EQ(progressed->receive_sequence,
                SequenceNumber {held_view->receive_sequence}
                    .advanced(1)
                    .value());
        }
    }

    if (deny || expire) {
        if (expire) {
            const auto latest = std::chrono::steady_clock::now()
                + std::chrono::nanoseconds(snapshot.remaining_ttl_ns)
                + std::chrono::milliseconds(1);
            std::this_thread::sleep_until(latest);
            REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member),
                ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED);
        } else {
            const auto target =
                incumbent ? incumbent->member_socket : snapshot.member_socket;
            REQUIRE_EQ(srt_close(target), 0);
            REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member),
                ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
        }
        if (incumbent && expire) {
            // A refused JOIN leaves the incumbent's Group exactly as it was.
            require_unknown_ag1_statistics(
                snapshot.member_socket, SRTGROUP_MASK);
            require_ag1_rows(group, {incumbent->member_socket});
            return snapshot;
        }
        require_unknown_ag1_statistics(snapshot.member_socket, group);
        require_unknown_ag1_group(group);
        return snapshot;
    }

    REQUIRE_EQ(srt_groupof(snapshot.member_socket), SRT_INVALID_SOCK);
    std::promise<void> resume_reader;
    std::promise<void> reader_sampled;
    auto reader = std::async(std::launch::async, [&] {
        auto pinned = compat::GroupRegistry::instance().live_group_view(group);
        reader_sampled.set_value();
        resume_reader.get_future().wait();
        return pinned;
    });
    reader_sampled.get_future().wait();
    const auto commit = robotweax_srt_private_ag1_commit_v1(member);
    resume_reader.set_value();
    REQUIRE_EQ(commit, ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    const auto before = reader.get();
    REQUIRE_EQ(srt_groupof(snapshot.member_socket), group);
    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member),
        ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED);
    const auto after = compat::GroupRegistry::instance().live_group_view(group);
    REQUIRE(after);
    if (incumbent) {
        require_ag1_rows(
            group, {incumbent->member_socket, snapshot.member_socket});
        REQUIRE(before);
        REQUIRE_EQ(before->size, 1U);
        REQUIRE_EQ(before->members[0].id, incumbent->member_socket);
        REQUIRE(
            before->receive_sequence != caller.header.initial_sequence.value());
        REQUIRE_EQ(before->send_sequence, after->send_sequence);
        REQUIRE_EQ(before->receive_sequence, after->receive_sequence);
    } else {
        REQUIRE(!before);
        require_ag1_rows(group, {snapshot.member_socket});
        REQUIRE_EQ(
            after->receive_sequence, caller.header.initial_sequence.value());
    }
    const auto decoded_media = decode_packet(media_wire);
    REQUIRE(decoded_media);
    // A delayed pre-commit receipt and a missing stamp must still be dropped.
    runtime->process_packet(decoded_media.packet, caller_endpoint, held_stamp);
    runtime->process_packet(decoded_media.packet, caller_endpoint);
    REQUIRE(!runtime->has_received_data());
    REQUIRE_EQ(runtime->buffer_packet_counts().available_receive, 0U);
    REQUIRE_EQ(srt_recvmsg2(snapshot.member_socket, contributed.data(),
                   contributed.size(), nullptr),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    const int readable = SRT_EPOLL_IN | SRT_EPOLL_OUT;
    if (create)
        REQUIRE_EQ(
            srt_epoll_add_usock(listener.group_poll, group, &readable), 0);
    REQUIRE(caller.udp.send_to(media_wire, caller.endpoint));

    auto delivered_sequence = caller.header.initial_sequence;
    if (overlap) {
        // The JOIN repeats a sequence the incumbent already delivered. It
        // reaches the member, but it cannot wake or rewind Group receive.
        const auto limit =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
        while (!runtime->has_received_data()
            && std::chrono::steady_clock::now() < limit)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        REQUIRE(runtime->has_received_data());
        REQUIRE_EQ(srt_recvmsg2(
                       group, contributed.data(), contributed.size(), nullptr),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
        const auto cursor =
            compat::GroupRegistry::instance().live_group_view(group);
        REQUIRE(cursor);
        REQUIRE_EQ(cursor->receive_sequence, after->receive_sequence);
        delivered_sequence = delivered_sequence.advanced(1);
        REQUIRE(caller.udp.send_to(
            make_media(delivered_sequence, 2), caller.endpoint));
    }
    SRT_EPOLL_EVENT ready {};
    REQUIRE_EQ(srt_epoll_uwait(listener.group_poll, &ready, 1, 800), 1);
    REQUIRE_EQ(ready.fd, group);
    REQUIRE_EQ(ready.events, SRT_EPOLL_IN);
    std::array<SRT_SOCKGROUPDATA, 2> delivered_rows {};
    auto control = srt_msgctrl_default;
    control.grpdata = delivered_rows.data();
    control.grpdata_size = delivered_rows.size();
    REQUIRE_EQ(
        srt_recvmsg2(group, contributed.data(), contributed.size(), &control),
        static_cast<int>(media.size()));
    REQUIRE_EQ(std::string_view(contributed.data(), media.size()), media);
    REQUIRE_EQ(control.pktseq, static_cast<int>(delivered_sequence.value()));
    REQUIRE_EQ(control.grpdata_size, incumbent ? 2U : 1U);
    REQUIRE_EQ(delivered_rows[incumbent ? 1 : 0].id, snapshot.member_socket);
    const auto advanced =
        compat::GroupRegistry::instance().live_group_view(group);
    REQUIRE(advanced);
    REQUIRE_EQ(
        advanced->receive_sequence, delivered_sequence.advanced(1).value());
    REQUIRE_EQ(advanced->send_sequence, after->send_sequence);
    REQUIRE_EQ(
        srt_sendmsg2(group, media.data(), media.size(), nullptr), SRT_ERROR);
    REQUIRE_EQ(srt_sendmsg2(
                   snapshot.member_socket, media.data(), media.size(), nullptr),
        SRT_ERROR);
    SRT_TRACEBSTATS statistics {};
    REQUIRE_EQ(srt_bstats(group, &statistics, 0), 0);
    REQUIRE_EQ(statistics.pktRecvUniqueTotal,
        incumbent ? (continued ? 3 + continued->controls : 2) : 1);
    REQUIRE_EQ(statistics.pktRecvTotal, 0); // Group accounting is logical.
    REQUIRE_EQ(statistics.pktSentTotal, 0);
    REQUIRE_EQ(srt_bstats(snapshot.member_socket, &statistics, 0), 0);
    REQUIRE_EQ(statistics.pktRecvTotal, overlap ? 2 : 1);
    REQUIRE_EQ(statistics.pktSentTotal, 0);
    REQUIRE_EQ(srt_accept(listener.sockets.listener, nullptr, nullptr),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    if (create && continued) {
        continued->listener = caller.endpoint;
        continued->wire = make_media(delivered_sequence.advanced(1), 2);
        continued->following = make_media(delivered_sequence.advanced(2), 3);
        std::array<std::byte, 1500> first_flight {};
        const auto encoded_offer = encode_peer_authentication_datagram(
            caller.offer, PacketTimestamp {}, 0, first_flight);
        REQUIRE(encoded_offer);
        continued->first_flight.assign(first_flight.begin(),
            first_flight.begin() + encoded_offer.bytes_written);
        continued->udp = std::move(caller.udp);
    }
    return snapshot;
}
#endif

} // namespace

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#ifndef ROBOTWEAX_SRT_AG1_R6_FIXTURES
TEST(ag1_pre_commit_dropped_selector_is_absent_without_fixture_seam)
{
    PublicPeerSockets sockets;
    for (const SRTSOCKET socket : {sockets.listener, sockets.caller}) {
        std::uint64_t value = 0x1122334455667788ULL;
        int size = sizeof(value);
        REQUIRE_EQ(srt_getsockflag(socket,
                       compat::private_ag1_pre_commit_dropped, &value, &size),
            SRT_ERROR);
        REQUIRE_EQ(value, 0x1122334455667788ULL);
        REQUIRE_EQ(size, static_cast<int>(sizeof(value)));
        REQUIRE_EQ(
            srt_setsockflag(socket, compat::private_ag1_pre_commit_dropped,
                &value, sizeof(value)),
            SRT_ERROR);
    }
}
#endif

TEST(ag1_live_create_prepared_after_mutual_initial_keys)
{
    LiveAg1Listener listener;
    const auto snapshot = live_ag1_prepares_after_initial_keys(listener);
    REQUIRE_EQ(srt_close(snapshot.listener_group_socket), 0);
    require_unknown_ag1_group(snapshot.listener_group_socket);
    require_unknown_ag1_statistics(
        snapshot.member_socket, snapshot.listener_group_socket);
}

static Fa2Binding live_join_binding(
    const robotweax_srt_private_ag1_snapshot_v1& first)
{
    const auto record =
        compat::SocketRegistry::instance().find(first.member_socket);
    REQUIRE(record);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(2);
    for (;;) {
        {
            std::lock_guard lock(record->mutex);
            if (!record->connect_handshake_operation)
                break;
        }
        REQUIRE(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    Fa2Binding binding;
    binding.slot = 1;
    std::ranges::copy(std::as_bytes(std::span {first.incarnation}),
        binding.incarnation.begin());
    return binding;
}

TEST(ag1_live_repeated_m1_and_key_retry_yield_one_prepared_event)
{
    LiveAg1Listener listener;
    IncumbentContribution continued;
    // The helper already repeats the initial key request while the member is
    // held and requires the exact cached response and an empty watch.
    const auto first = live_ag1_prepares_after_initial_keys(
        listener, {}, nullptr, false, false, false, &continued);
    const auto group = first.listener_group_socket;
    REQUIRE_EQ(listener.selections.load(), 1U);
    // The same M1 again, twice, after the member was admitted.
    for (int repeat = 0; repeat < 2; ++repeat)
        REQUIRE(
            continued.udp.send_to(continued.first_flight, continued.listener));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    // Each repeat is a new attempt for the listener and may reach the
    // admission callback. It must not yield a prepared event, a second
    // member, or an accept notification.
    const auto repeated_selections = listener.selections.load() - 1U;
    std::cout << "R6_REPEATED_M1 repeats=2 further_selections="
              << repeated_selections << '\n';
    REQUIRE(repeated_selections <= 2U);
    listener.require_empty();
    require_ag1_rows(group, {first.member_socket});
    REQUIRE_EQ(srt_accept(listener.sockets.listener, nullptr, nullptr),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
    // The admitted member is undisturbed and still contributes.
    while (continued.udp.wait_readable(0).ready) {
        std::array<std::byte, 1500> ignored {};
        (void)continued.udp.receive_from(ignored);
    }
    REQUIRE(continued.udp.send_to(continued.wire, continued.listener));
    SRT_EPOLL_EVENT ready {};
    REQUIRE_EQ(srt_epoll_uwait(listener.group_poll, &ready, 1, 800), 1);
    std::array<char, 1500> bytes {};
    REQUIRE(srt_recvmsg2(group, bytes.data(), bytes.size(), nullptr) > 0);
    listener.require_empty();
    require_ag1_rows(group, {first.member_socket});
}

#ifdef ROBOTWEAX_SRT_AG1_CALLER_FIXTURE_PATH
// Runs the command-line caller fixture as its own process against this
// test's listener. Key, pin and passphrase reach it through files only.
struct CallerFixtureProcess {
    std::string directory = "/tmp/ag1-caller-fixture-XXXXXX";
    std::string key_hex, pin_hex, output_file;
    std::vector<std::string> files;
    pid_t child = -1;
    bool reaped = false;
    static constexpr std::string_view passphrase =
        "public peer socket test passphrase";

    static std::string to_hex(std::span<const std::byte> bytes)
    {
        constexpr std::string_view digits = "0123456789abcdef";
        std::string text;
        for (const auto byte : bytes) {
            text += digits[std::to_integer<unsigned>(byte) >> 4U];
            text += digits[std::to_integer<unsigned>(byte) & 15U];
        }
        return text;
    }

    CallerFixtureProcess(const LiveAg1Listener& listener,
        unsigned trusted_listener_key, std::vector<std::string> extra)
    {
        REQUIRE(::mkdtemp(directory.data()) != nullptr);
        key_hex = to_hex(scalar(1));
        pin_hex = to_hex(public_key(trusted_listener_key));
        const auto write = [&](const char* name, std::string_view text) {
            files.push_back(directory + "/" + name);
            std::FILE* file = std::fopen(files.back().c_str(), "w");
            REQUIRE(file != nullptr);
            REQUIRE_EQ(
                std::fwrite(text.data(), 1, text.size(), file), text.size());
            REQUIRE_EQ(std::fclose(file), 0);
            return files.back();
        };
        const auto key_file = write("caller.key", key_hex + "\n");
        const auto pin_file = write("listener.pin", pin_hex + "\n");
        const auto passphrase_file =
            write("passphrase", std::string(passphrase) + "\n");
        output_file = directory + "/output.jsonl";
        files.push_back(output_file);
        const Fa2Binding binding;
        std::vector<std::string> arguments {
            ROBOTWEAX_SRT_AG1_CALLER_FIXTURE_PATH, "--relay",
            "127.0.0.1:"
                + std::to_string(ntohs(listener.sockets.address.sin_port)),
            "--stream-id", std::string(child_ag1_channel), "--key-file",
            key_file, "--pin-file", pin_file, "--passphrase-file",
            passphrase_file, "--context-hex", to_hex(binding.context),
            "--caller-group", "0x40000011", "--listener-group", "0x40000022"};
        arguments.insert(arguments.end(), extra.begin(), extra.end());
        child = ::fork();
        REQUIRE(child >= 0);
        if (child == 0) {
            if (std::freopen(output_file.c_str(), "w", stdout) == nullptr)
                ::_exit(97);
            std::vector<char*> argv;
            for (auto& argument : arguments)
                argv.push_back(argument.data());
            argv.push_back(nullptr);
            ::execv(argv[0], argv.data());
            ::_exit(98);
        }
    }
    ~CallerFixtureProcess()
    {
        if (!reaped) {
            (void)::kill(child, SIGKILL);
            (void)::waitpid(child, nullptr, 0);
        }
        for (const auto& path : files)
            (void)::unlink(path.c_str());
        (void)::rmdir(directory.c_str());
    }
    CallerFixtureProcess(const CallerFixtureProcess&) = delete;
    CallerFixtureProcess& operator=(const CallerFixtureProcess&) = delete;

    // Waits for the tool, prints what it wrote and returns its exit status.
    int finish(std::string& output)
    {
        int status = 0;
        REQUIRE_EQ(::waitpid(child, &status, 0), child);
        reaped = true;
        std::FILE* file = std::fopen(output_file.c_str(), "r");
        REQUIRE(file != nullptr);
        std::array<char, 4096> chunk {};
        for (std::size_t size;
            (size = std::fread(chunk.data(), 1, chunk.size(), file)) > 0;)
            output.append(chunk.data(), size);
        (void)std::fclose(file);
        std::cout << output;
        REQUIRE(WIFEXITED(status));
        // Nothing secret is echoed.
        REQUIRE(output.find(key_hex) == std::string::npos);
        REQUIRE(output.find(pin_hex) == std::string::npos);
        REQUIRE(output.find(passphrase) == std::string::npos);
        return WEXITSTATUS(status);
    }

    // The member result line for one role, or empty.
    static std::string_view member_line(
        std::string_view output, std::string_view role)
    {
        const auto wanted = "\"role\":\"" + std::string(role) + "\"";
        std::string_view found;
        for (std::size_t begin = 0; begin < output.size();) {
            const auto end = std::min(output.find('\n', begin), output.size());
            const auto line = output.substr(begin, end - begin);
            begin = end + 1;
            if (line.find("\"event\":\"member\"") != std::string_view::npos
                && line.find(wanted) != std::string_view::npos)
                found = line;
        }
        return found;
    }
};

TEST(ag1_live_caller_fixture_tool_creates_joins_and_contributes)
{
    LiveAg1Listener listener;
    CallerFixtureProcess tool(listener, 2,
        {"--marker", "e2e", "--messages", "8", "--interval-ms", "25",
            "--join-delay-ms", "400", "--join-attempts", "3", "--linger-ms",
            "200"});

    // This test plays the relay: one prepared event per member, then commit.
    const auto admit = [&](int operation, std::uint8_t slot) {
        pollfd event {listener.poll_fd, POLLIN, 0};
        REQUIRE_EQ(::poll(&event, 1, 4000), 1);
        robotweax_srt_private_ag1_prepared_v1* member = nullptr;
        robotweax_srt_private_ag1_snapshot_v1 snapshot {};
        REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                       listener.watch, &member, &snapshot, sizeof(snapshot)),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        REQUIRE_EQ(snapshot.operation, operation);
        REQUIRE_EQ(snapshot.slot, slot);
        REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        robotweax_srt_private_ag1_release_v1(member);
        return snapshot;
    };
    const auto first = admit(1, 0);
    const auto group = first.listener_group_socket;
    const int readable = SRT_EPOLL_IN;
    REQUIRE_EQ(srt_epoll_add_usock(listener.group_poll, group, &readable), 0);
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.create = false;
        listener.binding = live_join_binding(first);
    }
    const auto second = admit(2, 1);
    REQUIRE_EQ(second.listener_group_socket, group);
    require_ag1_rows(group, {first.member_socket, second.member_socket});

    // Marked contribution reaches the Group reader.
    std::size_t marked = 0;
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    while (std::chrono::steady_clock::now() < until) {
        std::array<char, 1500> bytes {};
        const auto size =
            srt_recvmsg2(group, bytes.data(), bytes.size(), nullptr);
        if (size < 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            continue;
        }
        const std::string_view data(
            bytes.data(), static_cast<std::size_t>(size));
        REQUIRE(data.starts_with("AG1-FIXTURE marker=e2e slot="));
        ++marked;
    }
    REQUIRE(marked >= 1);

    std::string output;
    REQUIRE_EQ(tool.finish(output), 0);
    // One result per member: proof, initial keys, connected but unconfirmed.
    for (const std::string_view role : {"create", "join"}) {
        const auto line = CallerFixtureProcess::member_line(output, role);
        REQUIRE(line.find("\"state\":\"connected_unconfirmed\"")
            != std::string_view::npos);
        REQUIRE(line.find("\"proof\":true") != std::string_view::npos);
        REQUIRE(line.find("\"initial_km\":true") != std::string_view::npos);
    }
    REQUIRE(output.find("\"incarnation\":\""
                + CallerFixtureProcess::to_hex(
                    std::as_bytes(std::span {first.incarnation}))
                + "\"")
        != std::string::npos);
}

TEST(ag1_live_caller_fixture_tool_reports_a_failed_proof)
{
    LiveAg1Listener listener;
    // The caller trusts a key the listener does not hold, so it cannot
    // accept the listener's proof.
    CallerFixtureProcess tool(listener, 3,
        {"--mode", "create", "--messages", "2", "--connect-timeout-ms",
            "1500"});
    std::string output;
    REQUIRE_EQ(tool.finish(output), 1);
    const auto line = CallerFixtureProcess::member_line(output, "create");
    REQUIRE(line.find("\"state\":\"failed\"") != std::string_view::npos);
    REQUIRE(line.find("\"proof\":false") != std::string_view::npos);
    REQUIRE(line.find("\"initial_km\":false") != std::string_view::npos);
    REQUIRE(output.find("\"event\":\"data\"") == std::string::npos);
    listener.require_empty();
}
#endif

TEST(ag1_live_join_prepared_after_mutual_initial_keys)
{
    LiveAg1Listener listener;
    IncumbentContribution continued;
    const auto first = live_ag1_prepares_after_initial_keys(
        listener, {}, nullptr, false, false, false, &continued);
    const auto joined = live_ag1_prepares_after_initial_keys(listener,
        live_join_binding(first), &first, false, false, false, &continued);
    REQUIRE(joined.member_generation != first.member_generation);
    REQUIRE_EQ(srt_close(joined.listener_group_socket), 0);
}

TEST(ag1_live_group_receive_discards_incumbent_sequence_repeated_by_join)
{
    LiveAg1Listener listener;
    const auto first = live_ag1_prepares_after_initial_keys(listener);
    const auto joined = live_ag1_prepares_after_initial_keys(
        listener, live_join_binding(first), &first, false, false, true);
    REQUIRE_EQ(srt_close(joined.listener_group_socket), 0);
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
TEST(ag1_r6_private_crypto_refuses_shared_schedule_in_both_orders)
{
    const R6ScheduleGuardMutant guard_mutant;
    CreateExchange exchange;
    exchange.complete();
    const CryptoConfiguration configuration {
        .passphrase = "synthetic fixture passphrase",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32};
    auto schedule = std::make_shared<SharedTransmitKeySchedule>(
        SharedTransmitKeySchedule::Configuration {.key_length = 32,
            .mode = CryptoMode::aes_gcm,
            .refresh_rate_packets = 64,
            .preannouncement_packets = 16,
            .origin = SequenceNumber {1}});
    // Normal directional setup provides a positive shared-schedule control.
    CryptoSession original(configuration), normal(configuration);
    REQUIRE_EQ(original.start_initiator(), Error::none);
    REQUIRE_EQ(
        normal.accept_key_material(original.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(normal.attach_shared_transmit_schedule(schedule), Error::none);
    REQUIRE_EQ(normal.start_peer_authentication(exchange.caller),
        Error::invalid_state);
    REQUIRE(!normal.session_authentication());
    std::cout << "R6_SCHEDULE_GUARD start_refused=1 refused_by_schedule_guard="
              << ag1_r6::start_refused_by_schedule_guard.load() << '\n';
    // The session's key state refuses this call as well, so the return value
    // cannot show the schedule guard is kept. Its own refusal is observed.
    REQUIRE(ag1_r6::start_refused_by_schedule_guard.load());
    CryptoSession authenticated(configuration);
    REQUIRE_EQ(
        authenticated.start_peer_authentication(exchange.caller), Error::none);
    REQUIRE(!ag1_r6::start_refused_by_schedule_guard.load());
    REQUIRE_EQ(authenticated.attach_shared_transmit_schedule(schedule),
        Error::invalid_state);
    REQUIRE(authenticated.session_authentication());
}

TEST(ag1_r6_private_crypto_isolates_create_incarnations)
{
    CreateExchange first(0, false), other(1, false);
    first.complete();
    other.complete();
    const CryptoConfiguration configuration {
        .passphrase = "synthetic fixture passphrase",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32};
    CryptoSession first_caller(configuration), first_listener(configuration);
    CryptoSession other_caller(configuration), other_listener(configuration);
    REQUIRE_EQ(
        first_caller.start_peer_authentication(first.caller), Error::none);
    REQUIRE_EQ(
        first_listener.start_peer_authentication(first.listener), Error::none);
    REQUIRE_EQ(
        other_caller.start_peer_authentication(other.caller), Error::none);
    REQUIRE_EQ(
        other_listener.start_peer_authentication(other.listener), Error::none);
    REQUIRE(other_listener.accept_key_material(
                first_caller.pending_key_material(), false)
        != Error::none);
    const auto install = [](CryptoSession& sender, CryptoSession& receiver) {
        const Fa2Bytes initial(sender.pending_key_material().begin(),
            sender.pending_key_material().end());
        REQUIRE_EQ(receiver.accept_key_material(initial, false), Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
    };
    install(first_caller, first_listener);
    install(other_caller, other_listener);
    DataHeader header {.sequence = SequenceNumber {7},
        .message_number = 1,
        .boundary = MessageBoundary::solo,
        .encryption_key = first_caller.sender_key_for(SequenceNumber {7}),
        .destination_socket_id = 42};
    const std::array<std::byte, 3> payload {
        std::byte {1}, std::byte {2}, std::byte {3}};
    std::array<std::byte, payload.size()> ciphertext {}, recovered {};
    std::array<std::byte, 16> tag {};
    EncryptionKey key {};
    REQUIRE_EQ(
        first_caller.seal(header, payload, ciphertext, tag, key), Error::none);
    REQUIRE_EQ(other_listener.open(header, ciphertext, tag, recovered),
        Error::authentication_failure);
    REQUIRE_EQ(
        first_listener.open(header, ciphertext, tag, recovered), Error::none);
    REQUIRE_EQ(recovered, payload);
}

TEST(ag1_r6_no_resend_black_box_discards_held_marker)
{
    using Clock = R6Receipts::Clock;
    // Fixture guard G and the judgment period P = L + 1000 ms.
    constexpr auto guard = std::chrono::milliseconds(1);
    constexpr int latency_ms = 240;
    constexpr auto period = std::chrono::milliseconds(latency_ms + 1000);
    LiveAg1Listener listener;
    R6WireShim shim(listener.sockets.address);
    const auto socket = listener.sockets.caller;
    const int key_length = 32;
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_PBKEYLEN, &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_LATENCY, &latency_ms, sizeof(latency_ms)),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_STREAMID, child_ag1_channel.data(),
                   child_ag1_channel.size()),
        0);
    auto binding = p1_binding();
    binding.incarnation = {};
    REQUIRE(compat::ag1::configure_live_caller(socket, binding, true));
    REQUIRE_EQ(
        srt_connect(socket, reinterpret_cast<const sockaddr*>(&shim.address),
            sizeof(shim.address)),
        0);
    pollfd event {listener.poll_fd, POLLIN, 0};
    REQUIRE_EQ(::poll(&event, 1, 1000), 1);
    robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
    robotweax_srt_private_ag1_snapshot_v1 snap {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   listener.watch, &handle, &snap, sizeof(snap)),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    const auto release = &robotweax_srt_private_ag1_release_v1;
    const std::unique_ptr<robotweax_srt_private_ag1_prepared_v1,
        decltype(release)>
        owned(handle, release);

    const auto sender = compat::SocketRegistry::instance().find(socket);
    const auto child =
        compat::SocketRegistry::instance().find(snap.member_socket);
    REQUIRE(sender && child);
    std::shared_ptr<compat::ConnectionRuntime> tx, rx;
    std::shared_ptr<compat::ag1::PreparedMember> prepared;
    std::shared_ptr<compat::ag1::ReceiveObservations> seen;
    {
        std::lock_guard lock(sender->mutex);
        tx = sender->runtime;
    }
    {
        std::lock_guard lock(child->mutex);
        rx = child->runtime;
        prepared = child->live_ag1_prepared;
        seen = child->ag1_receive_observations;
    }
    REQUIRE(tx && rx && prepared && seen);
    tx->disable_ag1_resends_for_testing();
    const auto mutant = std::getenv("ROBOTWEAX_AG1_R6_MG_E1A_1");
    const bool retain = mutant && std::string_view(mutant) == "1";
    if (retain)
        rx->retain_ag1_data_for_testing();
    const auto trace = std::make_shared<R6Receipts>();
    const auto probe =
        std::make_shared<compat::ConnectionRuntime::ReceiptProbe>();
    probe->after = R6Receipts::observe;
    probe->context = trace;
    rx->set_ag1_receipt_probe(probe);

    // Three complete marked messages are held; one fresh message follows.
    constexpr std::array<std::string_view, 3> markers {
        "held-r6-marker-0", "held-r6-marker-1", "held-r6-marker-2"};
    constexpr std::string_view fresh = "fresh-r6-control";
    const auto began = Clock::now();
    for (const auto marker : markers)
        REQUIRE_EQ(srt_sendmsg2(socket, marker.data(), marker.size(), nullptr),
            static_cast<int>(marker.size()));
    trace->require_count(markers.size());
    for (std::size_t index = 0; index < markers.size(); ++index)
        REQUIRE(!trace->samples[index].eligible);
    // The shim, not the library, says every marker crossed the wire once.
    auto wire = shim.caller_data();
    for (const auto limit = Clock::now() + std::chrono::milliseconds(400);
        wire.size() < markers.size() && Clock::now() < limit;
        wire = shim.caller_data())
        std::this_thread::sleep_for(std::chrono::microseconds(200));
    REQUIRE_EQ(wire.size(), markers.size());
    const auto last_marked = wire.back().at;
    std::this_thread::sleep_until(
        last_marked + guard + std::chrono::microseconds(200));

    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(handle),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    const auto commit = prepared->commit_time_for_testing();
    const auto hold =
        std::chrono::duration_cast<std::chrono::microseconds>(commit - began);
    REQUIRE(hold < std::chrono::milliseconds(80)); // well inside the latency
    REQUIRE_EQ(rx->release_ag1_retained_for_testing(), retain);
    const auto released = Clock::now();
    REQUIRE_EQ(srt_sendmsg2(socket, fresh.data(), fresh.size(), nullptr),
        static_cast<int>(fresh.size()));

    // The receiver's own playout deadline for the oldest marker, from the
    // timestamp the shim saw on the wire.
    const auto oldest_deadline = rx->ag1_playout_deadline_for_testing(
        PacketTimestamp {wire.front().timestamp});
    REQUIRE(oldest_deadline);

    bool fresh_delivered = false;
    std::size_t markers_delivered = 0;
    std::optional<Clock::time_point> marker_playout, fresh_playout;
    const auto end = released + period;
    while (Clock::now() < end) {
        std::array<char, 1500> bytes {};
        const auto size = srt_recvmsg2(
            snap.listener_group_socket, bytes.data(), bytes.size(), nullptr);
        if (size < 0) {
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EASYNCRCV);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            continue;
        }
        const auto at = Clock::now();
        const std::string_view data(
            bytes.data(), static_cast<std::size_t>(size));
        const bool marked = std::ranges::find(markers, data) != markers.end();
        REQUIRE(marked || data == fresh);
        if (marked) {
            ++markers_delivered;
            if (!marker_playout)
                marker_playout = at;
        } else {
            fresh_delivered = true;
            fresh_playout = at;
        }
    }
    const auto judged = Clock::now();
    const bool marker_delivered = markers_delivered != 0;

    SRT_TRACEBSTATS stats {};
    REQUIRE_EQ(srt_bstats(socket, &stats, 0), 0);
    wire = shim.caller_data();
    const auto dropped = r6_pre_commit_dropped(snap.member_socket);
    R6Record arrival;
    std::vector<R6Record> arrivals;
    while (seen->read(arrivals.size(), arrival))
        arrivals.push_back(arrival);
    const auto all = shim.snapshot();

    for (const auto& entry : wire)
        std::cout << "R6_WIRE_DATA sequence=" << entry.sequence
                  << " message=" << entry.message
                  << " retransmitted=" << entry.retransmitted
                  << " packet_timestamp=" << entry.timestamp
                  << " captured_ns=" << R6WireShim::ns(entry.at)
                  << " before_commit=" << (entry.at < commit) << '\n';
    for (const auto& entry : all)
        if (!entry.to_listener)
            std::cout << "R6_WIRE_TO_MEMBER data=" << entry.data
                      << " control=0x" << std::hex << entry.control
                      << " subtype=0x" << entry.subtype << std::dec
                      << " captured_ns=" << R6WireShim::ns(entry.at)
                      << " before_commit=" << (entry.at < commit) << '\n';
    print_r6_arrivals(arrivals);
    std::cout << "R6_PRE_COMMIT_DROPPED child=" << snap.member_socket
              << " count=" << dropped << '\n';
    std::cout << "R6_NO_RESEND hold_us=" << hold.count()
              << " negotiated_ms=" << latency_ms
              << " guard_ns=" << std::chrono::nanoseconds(guard).count()
              << " arrivals=" << trace->count.load(std::memory_order_acquire)
              << " sent=" << stats.pktSentTotal
              << " retrans=" << stats.pktRetransTotal
              << " fresh_delivered=" << fresh_delivered
              << " marker_delivered=" << marker_delivered << '\n';
    std::cout << "R6_TIMELINE last_marked_ns=" << R6WireShim::ns(last_marked)
              << " commit_ns=" << R6WireShim::ns(commit)
              << " release_ns=" << R6WireShim::ns(released)
              << " oldest_deadline_ns=" << R6WireShim::ns(*oldest_deadline)
              << " marker_playout_ns="
              << (marker_playout ? R6WireShim::ns(*marker_playout) : 0)
              << " fresh_playout_ns="
              << (fresh_playout ? R6WireShim::ns(*fresh_playout) : 0)
              << " judge_ns=" << R6WireShim::ns(judged)
              << " period_ms=" << period.count() << '\n';
    REQUIRE_EQ(srt_close(snap.listener_group_socket), 0);

    // Validity of the schedule, identical for the positive and the mutant.
    // Without these the row is inconclusive, whatever was delivered.
    REQUIRE_EQ(stats.pktRetransTotal, 0);
    REQUIRE_EQ(stats.pktSentTotal,
        static_cast<decltype(stats.pktSentTotal)>(markers.size() + 1));
    REQUIRE_EQ(wire.size(), markers.size() + 1);
    for (std::size_t index = 0; index < wire.size(); ++index) {
        REQUIRE(!wire[index].retransmitted);
        REQUIRE_EQ(wire[index].sequence,
            wire[0].sequence + static_cast<std::uint32_t>(index));
        if (index < markers.size())
            REQUIRE(wire[index].at < commit - guard);
        else
            REQUIRE(wire[index].at > commit);
    }
    REQUIRE(last_marked < commit - guard);
    REQUIRE(commit <= released);
    REQUIRE(released < *oldest_deadline - 4 * guard);
    REQUIRE(judged - released >= period);
    // Nothing but setup, the authenticated key exchange, keepalive or
    // shutdown reaches a held member, and no DATA reaches a member at all.
    for (const auto& entry : all) {
        if (entry.to_listener)
            continue;
        REQUIRE(!entry.data);
        if (entry.at >= commit)
            continue;
        const auto type = static_cast<ControlType>(entry.control);
        const bool key_exchange = type == ControlType::user_defined
            && (entry.subtype == authenticated_key_request_subtype
                || entry.subtype == authenticated_key_response_subtype);
        REQUIRE(type == ControlType::handshake || type == ControlType::keepalive
            || type == ControlType::shutdown || key_exchange);
    }

    // The judged outcome.
    REQUIRE(fresh_delivered);
    REQUIRE(!marker_delivered);
    // The library's own statement agrees with the black-box result: every
    // held marker was discarded once and only the fresh arrival was stored.
    REQUIRE(!seen->overflowed());
    REQUIRE_EQ(dropped, markers.size());
    REQUIRE_EQ(arrivals.size(), markers.size() + 1);
    for (std::size_t index = 0; index < arrivals.size(); ++index) {
        const bool post = index == markers.size();
        require_r6_arrival(arrivals[index], R6Stage::runtime,
            wire[index].sequence, post, post);
    }
    // The fresh message played out no earlier than its own deadline, so the
    // deadline used above is the receiver's real one.
    const auto fresh_deadline = rx->ag1_playout_deadline_for_testing(
        PacketTimestamp {wire.back().timestamp});
    REQUIRE(fresh_deadline && fresh_playout);
    REQUIRE(*fresh_playout >= *fresh_deadline);
}

TEST(ag1_r6_held_join_keys_and_controls_are_isolated_beside_incumbent)
{
    const R6ScheduleGuardMutant guard_mutant;
    const R6SetupScheduleOffer offer;
    LiveAg1Listener listener;
    IncumbentContribution continued;
    const auto first = live_ag1_prepares_after_initial_keys(
        listener, {}, nullptr, false, false, false, &continued);
    // Only the joining member goes through the shim; the incumbent keeps its
    // own path and keeps contributing while the JOIN is held.
    R6WireShim shim(listener.sockets.address);
    listener.via = &shim.address;
    const auto joined = live_ag1_prepares_after_initial_keys(listener,
        live_join_binding(first), &first, false, false, false, &continued);
    listener.via = nullptr;
    const auto record =
        compat::SocketRegistry::instance().find(joined.member_socket);
    REQUIRE(record);
    std::shared_ptr<compat::ag1::PreparedMember> prepared;
    {
        std::lock_guard lock(record->mutex);
        prepared = record->live_ag1_prepared;
    }
    REQUIRE(prepared);
    offer.require_refused(2);
    require_r6_held_controls(shim, prepared->commit_time_for_testing());
}

TEST(ag1_r6_refused_join_keys_and_controls_are_isolated_beside_incumbent)
{
    const R6ScheduleGuardMutant guard_mutant;
    const R6SetupScheduleOffer offer;
    LiveAg1Listener listener;
    IncumbentContribution continued;
    const auto first = live_ag1_prepares_after_initial_keys(
        listener, {}, nullptr, false, false, false, &continued);
    R6WireShim shim(listener.sockets.address);
    listener.via = &shim.address;
    // The JOIN expires at its ticket deadline and is never committed.
    (void)live_ag1_prepares_after_initial_keys(listener,
        live_join_binding(first), &first, false, true, false, &continued);
    listener.via = nullptr;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    offer.require_refused(2);
    require_r6_held_controls(shim, std::nullopt);
    // The incumbent still contributes after the refusal.
    const auto group = first.listener_group_socket;
    const auto before =
        compat::GroupRegistry::instance().live_group_view(group);
    REQUIRE(before);
    REQUIRE(continued.udp.send_to(continued.following, continued.listener));
    SRT_EPOLL_EVENT ready {};
    REQUIRE_EQ(srt_epoll_uwait(listener.group_poll, &ready, 1, 800), 1);
    std::array<char, 1500> bytes {};
    REQUIRE(srt_recvmsg2(group, bytes.data(), bytes.size(), nullptr) > 0);
    const auto after = compat::GroupRegistry::instance().live_group_view(group);
    REQUIRE(after);
    REQUIRE_EQ(after->receive_sequence,
        SequenceNumber {before->receive_sequence}.advanced(1).value());
}

TEST(ag1_r6_held_join_applies_no_alignment_beside_active_incumbent)
{
    struct Restore {
        ~Restore()
        {
            compat::ag1::align_pending_member_for_testing.store(false);
        }
    } restore;
    const auto mutant = std::getenv("ROBOTWEAX_AG1_R6_MG_E1A_2");
    const bool early = mutant && std::string_view(mutant) == "1";
    LiveAg1Listener listener;
    IncumbentContribution continued;
    const auto first = live_ag1_prepares_after_initial_keys(
        listener, {}, nullptr, false, false, false, &continued);
    const auto group = first.listener_group_socket;

    // Incumbent-only control: one contribution moves the Group cursor by one.
    const auto before =
        compat::GroupRegistry::instance().live_group_view(group);
    REQUIRE(before);
    REQUIRE(continued.udp.send_to(continued.wire, continued.listener));
    SRT_EPOLL_EVENT ready {};
    REQUIRE_EQ(srt_epoll_uwait(listener.group_poll, &ready, 1, 800), 1);
    std::array<char, 1500> bytes {};
    REQUIRE(srt_recvmsg2(group, bytes.data(), bytes.size(), nullptr) > 0);
    const auto control =
        compat::GroupRegistry::instance().live_group_view(group);
    REQUIRE(control);
    REQUIRE_EQ(control->receive_sequence,
        SequenceNumber {before->receive_sequence}.advanced(1).value());
    REQUIRE_EQ(control->send_sequence, before->send_sequence);
    std::cout << "R6_INCUMBENT_CONTROL cursor_before="
              << before->receive_sequence
              << " cursor_after=" << control->receive_sequence << '\n';
    continued.wire = continued.following;
    continued.controls = 1;

    // The helper repeats the same step while the JOIN is held and requires
    // the same single advance, after judging the alignment observation.
    compat::ag1::align_pending_member_for_testing.store(early);
    const auto joined = live_ag1_prepares_after_initial_keys(listener,
        live_join_binding(first), &first, false, false, false, &continued);
    REQUIRE_EQ(joined.listener_group_socket, group);
}

TEST(ag1_r6_measure_native_receipt_to_leaf)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, false,
        false, false, nullptr, R6ReceiptMode::measure);
}

TEST(ag1_r6_pre_commit_drop_counter_is_exact_size_and_persistent)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, false,
        false, false, nullptr, R6ReceiptMode::counter);
}

TEST(ag1_r6_promotion_drain_discards_queued_data)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, false,
        false, false, nullptr, R6ReceiptMode::queued);
}

TEST(ag1_r6_handoff_arrival_keeps_original_stamp)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, false,
        false, false, nullptr, R6ReceiptMode::handoff);
}

TEST(ag1_r6_fragment_across_commit_needs_fresh_arrivals)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, false,
        false, false, nullptr, R6ReceiptMode::fragments);
}

TEST(ag1_r6_native_receipt_paused_across_commit)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, false,
        false, false, nullptr, R6ReceiptMode::pause);
}

TEST(ag1_r6_native_receipt_races_commit_under_load)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, false,
        false, false, nullptr, R6ReceiptMode::race);
}
#endif

TEST(ag1_live_application_caller_connect_reports_member_keys_before_commit)
{
    LiveAg1Listener listener;
    auto connect = [&](SRTSOCKET socket, bool create, const Fa2Binding& binding,
                       std::optional<std::uint32_t> initial_sequence =
                           std::nullopt) {
        {
            std::lock_guard lock(listener.selection_mutex);
            listener.create = create;
            listener.binding = binding;
        }
        const pa::Ag1Binding selected {binding.context,
            create ? std::array<std::byte, 16> {} : binding.incarnation,
            binding.caller_group, binding.listener_group, binding.slot};
        const int key_length = 32;
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_PBKEYLEN, &key_length, sizeof(key_length)),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_STREAMID,
                       child_ag1_channel.data(), child_ag1_channel.size()),
            0);
        REQUIRE(compat::ag1::configure_live_caller(
            socket, selected, create, initial_sequence));
        REQUIRE(!compat::ag1::configure_live_caller(
            socket, selected, create, initial_sequence));
        REQUIRE_EQ(
            srt_connect(socket,
                reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                sizeof(listener.sockets.address)),
            0);
        REQUIRE_EQ(srt_getsockstate(socket), SRTS_CONNECTED);
        REQUIRE_EQ(srt_groupof(socket), SRT_INVALID_SOCK);

        pollfd event {listener.poll_fd, POLLIN, 0};
        REQUIRE_EQ(::poll(&event, 1, 1000), 1);
        robotweax_srt_private_ag1_prepared_v1* member = nullptr;
        robotweax_srt_private_ag1_snapshot_v1 snapshot {};
        REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                       listener.watch, &member, &snapshot, sizeof(snapshot)),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        const auto release = &robotweax_srt_private_ag1_release_v1;
        const std::unique_ptr<robotweax_srt_private_ag1_prepared_v1,
            decltype(release)>
            prepared(member, release);
        REQUIRE_EQ(srt_getsockstate(snapshot.member_socket), SRTS_CONNECTING);
        const auto record = compat::SocketRegistry::instance().find(socket);
        REQUIRE(record);
        {
            std::lock_guard lock(record->mutex);
            REQUIRE(record->live_ag1_caller_ids);
            REQUIRE(std::ranges::equal(record->live_ag1_caller_ids->incarnation,
                std::as_bytes(std::span {snapshot.incarnation})));
        }
        if (create) {
            require_unknown_ag1_group(snapshot.listener_group_socket);
            REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member),
                ROBOTWEAX_SRT_PRIVATE_AG1_OK);
            constexpr std::string_view contribution =
                "private application contribution";
            REQUIRE_EQ(srt_sendmsg2(socket, contribution.data(),
                           contribution.size(), nullptr),
                static_cast<int>(contribution.size()));
            const int readable = SRT_EPOLL_IN;
            REQUIRE_EQ(srt_epoll_add_usock(listener.group_poll,
                           snapshot.listener_group_socket, &readable),
                0);
            SRT_EPOLL_EVENT ready {};
            REQUIRE_EQ(srt_epoll_uwait(listener.group_poll, &ready, 1, 800), 1);
            std::array<char, 1500> output {};
            REQUIRE_EQ(srt_recvmsg2(snapshot.listener_group_socket,
                           output.data(), output.size(), nullptr),
                static_cast<int>(contribution.size()));
            REQUIRE_EQ(std::string_view(output.data(), contribution.size()),
                contribution);
        } else {
            REQUIRE_EQ(robotweax_srt_private_ag1_cancel_v1(member),
                ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        }
        return snapshot;
    };
    const auto first = connect(listener.sockets.caller, true, {});
    std::uint32_t first_isn = 0;
    {
        const auto record =
            compat::SocketRegistry::instance().find(listener.sockets.caller);
        REQUIRE(record);
        std::lock_guard lock(record->mutex);
        first_isn = record->connection_initial_sequence;
    }
    listener.sockets.child = srt_create_socket();
    REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(listener.sockets.child, true);
    const auto join = connect(
        listener.sockets.child, false, live_join_binding(first), first_isn);
    REQUIRE_EQ(join.listener_group_socket, first.listener_group_socket);
    require_ag1_rows(first.listener_group_socket, {first.member_socket});
    REQUIRE_EQ(srt_close(first.listener_group_socket), 0);
}

TEST(
    ag1_live_application_caller_waits_for_matching_authenticated_initial_response)
{
    PublicPeerCallback callback;
    LiveAg1Listener listener;
    const auto listener_record =
        compat::SocketRegistry::instance().find(listener.sockets.listener);
    REQUIRE(listener_record);
    struct WithheldResponse {
        std::shared_ptr<compat::DatagramChannel> channel;
        std::atomic<bool> allow {false};
        std::atomic<unsigned> withheld {0};

        explicit WithheldResponse(
            std::shared_ptr<compat::DatagramChannel> source)
            : channel(std::move(source))
        {
            channel->set_send_hook_for_testing(send, this);
        }
        ~WithheldResponse()
        {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }

        static UdpIoResult send(std::span<const std::byte> bytes,
            IpEndpoint peer, void* opaque) noexcept
        {
            auto& test = *static_cast<WithheldResponse*>(opaque);
            const auto packet = decode_packet(bytes);
            if (packet && packet.packet.kind == PacketKind::control
                && packet.packet.control.type == ControlType::user_defined
                && packet.packet.control.subtype
                    == authenticated_key_response_subtype
                && !test.allow.load()) {
                if (test.withheld.fetch_add(1) == 0) {
                    std::array<std::byte, 1500> changed {};
                    std::ranges::copy(bytes, changed.begin());
                    changed[bytes.size() - 1] ^= std::byte {1};
                    return test.channel->socket.send_to(
                        std::span {changed}.first(bytes.size()), peer);
                }
                return {.bytes_transferred = bytes.size()};
            }
            return test.channel->socket.send_to(bytes, peer);
        }
    } held(listener_record->channel);

    const auto socket = listener.sockets.caller;
    const int key_length = 32, async = 0;
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_PBKEYLEN, &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVSYN, &async, sizeof(async)), 0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_STREAMID, child_ag1_channel.data(),
                   child_ag1_channel.size()),
        0);
    auto binding = p1_binding();
    binding.incarnation = {};
    REQUIRE(compat::ag1::configure_live_caller(socket, binding, true));
    auto completed = callback.promise.get_future();
    REQUIRE_EQ(
        srt_connect_callback(socket, PublicPeerCallback::observe, &callback),
        0);
    REQUIRE_EQ(listener.sockets.connect(), 0);
    pollfd event {listener.poll_fd, POLLIN, 0};
    REQUIRE_EQ(::poll(&event, 1, 1000), 1);
    REQUIRE(held.withheld.load() != 0);
    REQUIRE_EQ(srt_getsockstate(socket), SRTS_CONNECTING);
    REQUIRE(completed.wait_for(std::chrono::milliseconds(0))
        == std::future_status::timeout);
    REQUIRE_EQ(srt_sendmsg2(socket, "x", 1, nullptr), SRT_ERROR);

    held.allow.store(true);
    REQUIRE(wait_for_connected_state(socket));
    REQUIRE(completed.wait_for(std::chrono::seconds {0})
        == std::future_status::timeout);
    std::array<std::byte, 64> identity {};
    int identity_size = identity.size();
    REQUIRE_EQ(srt_getsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                   identity.data(), &identity_size),
        0);
    REQUIRE_EQ(identity, public_key(2));
    robotweax_srt_private_ag1_prepared_v1* member = nullptr;
    robotweax_srt_private_ag1_snapshot_v1 snapshot {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   listener.watch, &member, &snapshot, sizeof(snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    require_unknown_ag1_group(snapshot.listener_group_socket);
    robotweax_srt_private_ag1_release_v1(member);
}

TEST(ag1_live_denied_create_keeps_reserved_identifiers_private)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(listener, {}, nullptr, true);
}

TEST(ag1_live_expired_create_keeps_reserved_identifiers_private)
{
    LiveAg1Listener listener;
    (void)live_ag1_prepares_after_initial_keys(
        listener, {}, nullptr, false, true);
}

TEST(ag1_live_last_incumbent_close_cancels_held_join)
{
    LiveAg1Listener listener;
    const auto first = live_ag1_prepares_after_initial_keys(listener);
    (void)live_ag1_prepares_after_initial_keys(
        listener, live_join_binding(first), &first, true);
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
// Key lifetime of a live AG1 member (compat/ag1_key_lifetime.hpp). The tests
// lower E, W and M through the fixture seam so the end is reached with a few
// dozen packets. Each scenario is run unchanged, where its check must hold,
// and once with a mutant of the library, where the same check must fail.
namespace {
using KeyLifetimeMutant = ag1_r6::KeyLifetimeMutant;
constexpr std::uint64_t test_lifetime_positions = 48;
constexpr std::uint64_t test_lifetime_window = 8;
constexpr std::uint64_t test_lifetime_margin_us = 150'000;

struct KeyLifetimeSeam {
    explicit KeyLifetimeSeam(KeyLifetimeMutant mutant = KeyLifetimeMutant::none,
        std::uint64_t positions = test_lifetime_positions,
        std::uint64_t window = test_lifetime_window,
        std::uint64_t margin_us = test_lifetime_margin_us)
    {
        ag1_r6::key_lifetime_test_positions.store(positions);
        ag1_r6::key_lifetime_test_window.store(window);
        ag1_r6::key_lifetime_test_drain_margin_us.store(margin_us);
        ag1_r6::key_lifetime_mutant.store(mutant);
    }
    ~KeyLifetimeSeam()
    {
        ag1_r6::key_lifetime_test_positions.store(0);
        ag1_r6::key_lifetime_test_window.store(0);
        ag1_r6::key_lifetime_test_drain_margin_us.store(0);
        ag1_r6::key_lifetime_test_sender_overrun.store(false);
        ag1_r6::key_lifetime_test_release_hold_us.store(0);
        ag1_r6::key_lifetime_mutant.store(KeyLifetimeMutant::none);
    }
};

using PreparedHandle = std::unique_ptr<robotweax_srt_private_ag1_prepared_v1,
    void (*)(robotweax_srt_private_ag1_prepared_v1*)>;

struct LifetimeMember {
    SRTSOCKET caller = SRT_INVALID_SOCK;
    robotweax_srt_private_ag1_snapshot_v1 snapshot {};
    PreparedHandle prepared {nullptr, &robotweax_srt_private_ag1_release_v1};
    int32_t commit_result = ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
};

// Connects one live member and takes its prepared event. Commits it unless
// the test wants to race or withhold the commit itself.
LifetimeMember connect_lifetime_member(LiveAg1Listener& listener,
    SRTSOCKET socket, bool create, const Fa2Binding& binding,
    bool commit = true)
{
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.create = create;
        listener.binding = binding;
    }
    const pa::Ag1Binding selected {binding.context,
        create ? std::array<std::byte, 16> {} : binding.incarnation,
        binding.caller_group, binding.listener_group, binding.slot};
    const int key_length = 32;
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_PBKEYLEN, &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_STREAMID, child_ag1_channel.data(),
                   child_ag1_channel.size()),
        0);
    REQUIRE(compat::ag1::configure_live_caller(socket, selected, create));
    REQUIRE_EQ(srt_connect(socket,
                   reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                   sizeof(listener.sockets.address)),
        0);
    REQUIRE_EQ(srt_getsockstate(socket), SRTS_CONNECTED);
    pollfd event {listener.poll_fd, POLLIN, 0};
    REQUIRE_EQ(::poll(&event, 1, 1000), 1);
    LifetimeMember member;
    member.caller = socket;
    robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(listener.watch,
                   &handle, &member.snapshot, sizeof(member.snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    member.prepared.reset(handle);
    if (commit) {
        member.commit_result =
            robotweax_srt_private_ag1_commit_v1(member.prepared.get());
        REQUIRE_EQ(member.commit_result, ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    }
    return member;
}

int32_t lifetime_socket_reason(SRTSOCKET socket)
{
    int32_t reason = -99;
    REQUIRE_EQ(robotweax_srt_private_ag1_socket_end_reason_v1(socket, &reason),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    return reason;
}

int32_t lifetime_member_reason(const LifetimeMember& member)
{
    int32_t reason = -99;
    REQUIRE_EQ(robotweax_srt_private_ag1_member_end_reason_v1(
                   member.prepared.get(), &reason),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    return reason;
}

std::uint64_t lifetime_remaining(SRTSOCKET socket)
{
    std::uint64_t remaining = ~std::uint64_t {0};
    REQUIRE_EQ(
        robotweax_srt_private_ag1_remaining_positions_v1(socket, &remaining),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    return remaining;
}

template <class Predicate>
bool lifetime_wait(Predicate predicate, std::chrono::milliseconds limit)
{
    const auto deadline = std::chrono::steady_clock::now() + limit;
    while (!predicate()) {
        if (std::chrono::steady_clock::now() >= deadline)
            return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return true;
}

// Every "ended" event that reaches the watch within the limit.
std::vector<robotweax_srt_private_ag1_ended_v1> lifetime_take_ended(
    LiveAg1Listener& listener, std::chrono::milliseconds limit,
    std::size_t stop_after = 1)
{
    std::vector<robotweax_srt_private_ag1_ended_v1> events;
    const auto deadline = std::chrono::steady_clock::now() + limit;
    for (;;) {
        robotweax_srt_private_ag1_ended_v1 event {};
        const auto result = robotweax_srt_private_ag1_take_ended_v1(
            listener.watch, &event, sizeof(event));
        if (result == ROBOTWEAX_SRT_PRIVATE_AG1_OK) {
            events.push_back(event);
            if (events.size() >= stop_after)
                return events;
            continue;
        }
        REQUIRE_EQ(result, ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY);
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return events;
        pollfd wait {listener.poll_fd, POLLIN, 0};
        (void)::poll(&wait, 1,
            static_cast<int>(std::min<std::int64_t>(20,
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    deadline - now)
                        .count()
                    + 1)));
    }
}

// Sends one-packet messages until the socket refuses one.
unsigned lifetime_send(SRTSOCKET socket, unsigned count, unsigned base = 0)
{
    unsigned accepted = 0;
    for (unsigned i = 0; i < count; ++i) {
        std::array<char, 16> payload {};
        std::snprintf(payload.data(), payload.size(), "m%05u", base + i);
        if (srt_sendmsg2(socket, payload.data(), 8, nullptr) != 8)
            break;
        ++accepted;
    }
    return accepted;
}

// Reads what the listener group delivers until it stays quiet.
std::vector<unsigned> lifetime_receive(LiveAg1Listener& listener,
    SRTSOCKET group, std::chrono::milliseconds quiet,
    std::chrono::steady_clock::time_point* first_at = nullptr,
    std::chrono::steady_clock::time_point* last_at = nullptr,
    std::vector<std::chrono::steady_clock::time_point>* times = nullptr)
{
    std::vector<unsigned> delivered;
    const int readable = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    (void)srt_epoll_add_usock(listener.group_poll, group, &readable);
    for (;;) {
        SRT_EPOLL_EVENT ready {};
        if (srt_epoll_uwait(
                listener.group_poll, &ready, 1, static_cast<int>(quiet.count()))
            != 1)
            break;
        std::array<char, 1500> output {};
        const int size =
            srt_recvmsg2(group, output.data(), output.size(), nullptr);
        if (size != 8)
            break;
        unsigned index = 0;
        if (std::sscanf(output.data(), "m%05u", &index) == 1) {
            const auto now = std::chrono::steady_clock::now();
            if (first_at && delivered.empty())
                *first_at = now;
            if (last_at)
                *last_at = now;
            if (times)
                times->push_back(now);
            delivered.push_back(index);
        }
    }
    (void)srt_epoll_remove_usock(listener.group_poll, group);
    return delivered;
}

struct LifetimeLimitRun {
    int32_t caller_reason = -1;
    int32_t member_reason = -1;
    std::vector<robotweax_srt_private_ag1_ended_v1> events;
    std::vector<unsigned> delivered;
    unsigned accepted = 0;
    std::uint64_t caller_remaining = 99;
    bool caller_ended = false;

    void print(const char* label) const
    {
        std::fprintf(stderr,
            "[KEY_LIFETIME] {\"run\":\"%s\",\"accepted\":%u,"
            "\"delivered\":%zu,\"caller_ended\":%d,\"caller_reason\":%d,"
            "\"member_reason\":%d,\"events\":%zu,\"event_reason\":%d,"
            "\"event_positions\":%llu,\"caller_remaining\":%llu}\n",
            label, accepted, delivered.size(), caller_ended ? 1 : 0,
            caller_reason, member_reason, events.size(),
            events.empty() ? -1 : events[0].reason,
            static_cast<unsigned long long>(
                events.empty() ? 0 : events[0].positions),
            static_cast<unsigned long long>(caller_remaining));
    }
    [[nodiscard]] bool ends_at_the_limit_on_both_sides() const
    {
        return caller_ended
            && caller_reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME
            && member_reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME
            && events.size() == 1
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME
            && events[0].positions == test_lifetime_positions
            && delivered.size() == test_lifetime_positions
            && caller_remaining == 0;
    }
};

// One committed member sends more messages than the key lifetime allows.
LifetimeLimitRun run_lifetime_limit(KeyLifetimeMutant mutant)
{
    const KeyLifetimeSeam seam(mutant);
    LiveAg1Listener listener;
    auto member =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    LifetimeLimitRun run;
    run.accepted = lifetime_send(member.caller, test_lifetime_positions + 16);
    run.delivered = lifetime_receive(listener,
        member.snapshot.listener_group_socket, std::chrono::milliseconds(700));
    run.caller_ended = lifetime_wait(
        [&] {
            return lifetime_socket_reason(member.caller)
                != ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
        },
        std::chrono::milliseconds(2000));
    run.events = lifetime_take_ended(listener, std::chrono::milliseconds(2000));
    run.caller_reason = lifetime_socket_reason(member.caller);
    run.member_reason = lifetime_member_reason(member);
    run.caller_remaining = lifetime_remaining(member.caller);
    (void)srt_close(member.snapshot.listener_group_socket);
    return run;
}
} // namespace

TEST(ag1_key_lifetime_ends_both_sides_at_the_limit)
{
    const auto run = run_lifetime_limit(KeyLifetimeMutant::none);
    run.print("limit");
    REQUIRE(run.accepted >= test_lifetime_positions);
    REQUIRE(run.ends_at_the_limit_on_both_sides());
    // Exactly positions 1 to E were delivered, in order, nothing beyond.
    for (unsigned i = 0; i < run.delivered.size(); ++i)
        REQUIRE_EQ(run.delivered[i], i);
    // MG-KL-1: a sender that does not end at E fails this check.
    REQUIRE(!run_lifetime_limit(KeyLifetimeMutant::sender_ignores_limit)
            .ends_at_the_limit_on_both_sides());
}

namespace {
// Drops chosen control packets on one socket's channel.
struct LifetimeDrop {
    std::shared_ptr<compat::DatagramChannel> channel;
    std::atomic<bool> shutdown {false};
    std::atomic<bool> acknowledgements {false};
    std::atomic<unsigned> dropped {0};

    explicit LifetimeDrop(SRTSOCKET socket)
    {
        const auto record = compat::SocketRegistry::instance().find(socket);
        REQUIRE(record);
        {
            std::lock_guard lock(record->mutex);
            channel = record->channel;
        }
        REQUIRE(channel);
        channel->set_send_hook_for_testing(send, this);
    }
    ~LifetimeDrop()
    {
        channel->set_send_hook_for_testing(nullptr, nullptr);
    }
    static UdpIoResult send(std::span<const std::byte> bytes, IpEndpoint peer,
        void* opaque) noexcept
    {
        auto& test = *static_cast<LifetimeDrop*>(opaque);
        const auto packet = decode_packet(bytes);
        if (packet && packet.packet.kind == PacketKind::control) {
            const auto type = packet.packet.control.type;
            if ((type == ControlType::shutdown && test.shutdown.load())
                || (type == ControlType::acknowledgement
                    && test.acknowledgements.load())) {
                test.dropped.fetch_add(1);
                return {.bytes_transferred = bytes.size()};
            }
        }
        return test.channel->socket.send_to(bytes, peer);
    }
};

bool lifetime_watch_readable(const LiveAg1Listener& listener)
{
    pollfd wait {listener.poll_fd, POLLIN, 0};
    return ::poll(&wait, 1, 0) == 1 && (wait.revents & POLLIN) != 0;
}
} // namespace

TEST(ag1_key_lifetime_reason_survives_a_lost_shutdown)
{
    // The receiver must name the key lifetime from its own authenticated
    // count. The caller's SHUTDOWN never arrives here.
    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        LifetimeDrop caller_drop(member.caller);
        caller_drop.shutdown.store(true);
        (void)lifetime_send(member.caller, test_lifetime_positions + 8);
        const auto delivered =
            lifetime_receive(listener, member.snapshot.listener_group_socket,
                std::chrono::milliseconds(700));
        const auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(2500));
        const bool reported = events.size() == 1
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME
            && delivered.size() == test_lifetime_positions;
        const auto dropped = caller_drop.dropped.load();
        (void)srt_close(member.snapshot.listener_group_socket);
        return std::pair {reported, dropped};
    };
    const auto kept = run(KeyLifetimeMutant::none);
    REQUIRE(kept.first);
    // The receiver now ends as soon as its buffer has released the data, and
    // its own SHUTDOWN can reach the caller before the caller sends one. So
    // the number of dropped SHUTDOWNs is recorded, not required: either way
    // no SHUTDOWN from the caller reaches the receiver.
    std::fprintf(stderr,
        "[KEY_LIFETIME] {\"run\":\"lost_shutdown\",\"dropped\":%u}\n",
        kept.second);
    REQUIRE(!run(KeyLifetimeMutant::receiver_reason_from_shutdown).first);
}

TEST(ag1_key_lifetime_early_shutdown_is_ordinary)
{
    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        constexpr unsigned early = 10; // Well below E - W.
        REQUIRE_EQ(lifetime_send(member.caller, early), early);
        const auto delivered =
            lifetime_receive(listener, member.snapshot.listener_group_socket,
                std::chrono::milliseconds(500));
        REQUIRE_EQ(delivered.size(), std::size_t {early});
        REQUIRE_EQ(srt_close(member.caller), 0);
        listener.sockets.caller = srt_create_socket();
        const auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(2500));
        const bool ordinary = events.size() == 1
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_ORDINARY
            && events[0].positions == early
            && lifetime_member_reason(member)
                == ROBOTWEAX_SRT_PRIVATE_AG1_END_ORDINARY;
        (void)srt_close(member.snapshot.listener_group_socket);
        return ordinary;
    };
    REQUIRE(run(KeyLifetimeMutant::none));
    // MG-KL-3: without the window W every end is called "key lifetime".
    REQUIRE(!run(KeyLifetimeMutant::receiver_ignores_window));
}

TEST(ag1_key_lifetime_drain_is_bounded_under_loss)
{
    // No acknowledgement and no SHUTDOWN reaches the caller, so only its own
    // deadline D = peer latency + M can end the drain.
    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        LifetimeDrop listener_drop(listener.sockets.listener);
        listener_drop.acknowledgements.store(true);
        listener_drop.shutdown.store(true);
        (void)lifetime_send(member.caller, test_lifetime_positions + 8);
        REQUIRE(lifetime_wait(
            [&] {
                return lifetime_remaining(member.caller) == 0;
            },
            std::chrono::milliseconds(2000)));
        const auto reached = std::chrono::steady_clock::now();
        int latency_ms = 0;
        int size = sizeof(latency_ms);
        REQUIRE_EQ(srt_getsockflag(
                       member.caller, SRTO_PEERLATENCY, &latency_ms, &size),
            0);
        const auto bound = std::chrono::milliseconds(latency_ms)
            + std::chrono::microseconds(test_lifetime_margin_us)
            + std::chrono::milliseconds(500); // Scheduling slack.
        const bool ended = lifetime_wait(
            [&] {
                return lifetime_socket_reason(member.caller)
                    != ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
            },
            std::chrono::duration_cast<std::chrono::milliseconds>(bound));
        const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - reached);
        std::fprintf(stderr,
            "[KEY_LIFETIME] {\"run\":\"drain\",\"mutant\":%d,"
            "\"peer_latency_ms\":%d,\"margin_ms\":%llu,\"ended\":%d,"
            "\"drain_ms\":%lld,\"dropped\":%u}\n",
            static_cast<int>(mutant), latency_ms,
            static_cast<unsigned long long>(test_lifetime_margin_us / 1000),
            ended ? 1 : 0, static_cast<long long>(took.count()),
            listener_drop.dropped.load());
        const bool bounded = ended
            && lifetime_socket_reason(member.caller)
                == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
        (void)srt_close(member.snapshot.listener_group_socket);
        return bounded;
    };
    REQUIRE(run(KeyLifetimeMutant::none));
    // MG-KL-4: a drain without a deadline is still running at the bound.
    REQUIRE(!run(KeyLifetimeMutant::drain_without_deadline));
}

TEST(ag1_key_lifetime_refuses_a_lower_refresh_rate)
{
    // With the profile constant E = 2^24 in force.
    const auto refused = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant, 0, 0, 0);
        PublicPeerSockets sockets;
        const int below = 1 << 20;
        REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_KMREFRESHRATE, &below,
                       sizeof(below)),
            0);
        const Fa2Binding binding;
        const pa::Ag1Binding selected {binding.context,
            std::array<std::byte, 16> {}, binding.caller_group,
            binding.listener_group, binding.slot};
        return !compat::ag1::configure_live_caller(
            sockets.caller, selected, true);
    };
    REQUIRE(refused(KeyLifetimeMutant::none));
    // MG-KL-6: without the check a member would run past its own setting.
    REQUIRE(!refused(KeyLifetimeMutant::setup_accepts_low_refresh_rate));

    // The default rate and a higher one are accepted; a rate lowered after
    // configuration is refused at connect.
    const KeyLifetimeSeam seam(KeyLifetimeMutant::none, 0, 0, 0);
    LiveAg1Listener listener;
    const Fa2Binding binding;
    const pa::Ag1Binding selected {binding.context,
        std::array<std::byte, 16> {}, binding.caller_group,
        binding.listener_group, binding.slot};
    const int key_length = 32;
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_PBKEYLEN,
                   &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    REQUIRE(compat::ag1::configure_live_caller(
        listener.sockets.caller, selected, true));
    const int below = 1 << 20;
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_KMREFRESHRATE,
                   &below, sizeof(below)),
        0);
    REQUIRE_EQ(srt_connect(listener.sockets.caller,
                   reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                   sizeof(listener.sockets.address)),
        SRT_ERROR);
    REQUIRE_EQ(listener.selections.load(), 0U);

    // F-1: the listener side is a separate entry point. A child whose
    // refresh rate is below E is not staged: no prepared member appears.
    const auto listener_refuses = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam inner(mutant, 0, 0, 0);
        LiveAg1Listener side;
        side.child_refresh_rate.store(1 << 20);
        const Fa2Binding join;
        const pa::Ag1Binding choice {join.context, std::array<std::byte, 16> {},
            join.caller_group, join.listener_group, join.slot};
        const int length = 32;
        REQUIRE_EQ(srt_setsockflag(side.sockets.caller, SRTO_PBKEYLEN, &length,
                       sizeof(length)),
            0);
        REQUIRE_EQ(srt_setsockflag(side.sockets.caller, SRTO_STREAMID,
                       child_ag1_channel.data(), child_ag1_channel.size()),
            0);
        REQUIRE(compat::ag1::configure_live_caller(
            side.sockets.caller, choice, true));
        const int connected = srt_connect(side.sockets.caller,
            reinterpret_cast<const sockaddr*>(&side.sockets.address),
            sizeof(side.sockets.address));
        pollfd event {side.poll_fd, POLLIN, 0};
        const bool prepared = ::poll(&event, 1, 300) == 1;
        robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
        robotweax_srt_private_ag1_snapshot_v1 snapshot {};
        const auto taken = robotweax_srt_private_ag1_take_prepared_v1(
            side.watch, &handle, &snapshot, sizeof(snapshot));
        if (handle)
            robotweax_srt_private_ag1_release_v1(handle);
        // The caller may call itself connected: the first key response
        // leaves before the member is staged and carries no admission
        // meaning. A refusal is not signalled to it; it sees silence until
        // its own idle timeout. Recorded, not required.
        const bool caller_left = connected == SRT_ERROR
            || srt_getsockstate(side.sockets.caller) != SRTS_CONNECTED;
        std::fprintf(stderr,
            "[KEY_LIFETIME] {\"run\":\"listener_refusal\",\"mutant\":%d,"
            "\"selections\":%u,\"connect_result\":%d,\"prepared\":%d,"
            "\"taken\":%d,\"caller_left\":%d}\n",
            static_cast<int>(mutant), side.selections.load(), connected,
            prepared ? 1 : 0, taken, caller_left ? 1 : 0);
        // The admission callback ran, so the refusal is the staging check.
        return side.selections.load() >= 1U && !prepared
            && taken == ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY;
    };
    REQUIRE(listener_refuses(KeyLifetimeMutant::none));
    REQUIRE(
        !listener_refuses(KeyLifetimeMutant::setup_accepts_low_refresh_rate));
}

TEST(ag1_key_lifetime_ended_event_arrives_exactly_once)
{
    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        (void)lifetime_send(member.caller, test_lifetime_positions + 8);
        (void)lifetime_receive(listener, member.snapshot.listener_group_socket,
            std::chrono::milliseconds(700));
        auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(2500));
        REQUIRE_EQ(events.size(), std::size_t {1});
        // Further terminal transitions of the same member: its socket and
        // its group are closed.
        (void)srt_close(member.snapshot.member_socket);
        (void)srt_close(member.snapshot.listener_group_socket);
        const auto later =
            lifetime_take_ended(listener, std::chrono::milliseconds(400));
        return later.empty();
    };
    REQUIRE(run(KeyLifetimeMutant::none));
    // MG-KL-8: an event on every terminal transition arrives twice.
    REQUIRE(!run(KeyLifetimeMutant::event_on_every_transition));
}

TEST(ag1_key_lifetime_reason_is_set_once)
{
    // The member itself: a second terminal transition with another reason
    // changes nothing and reports that it changed nothing.
    const auto kept = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        robotweax_srt_private_ag1_snapshot_v1 snapshot {};
        snapshot.attempt_id = 1;
        snapshot.member_generation = 1;
        const auto member = compat::ag1::PreparedMember::prepare(snapshot,
            std::chrono::steady_clock::now() + std::chrono::seconds(1));
        REQUIRE(member);
        REQUIRE_EQ(member->end_reason(), ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE);
        REQUIRE(member->end(ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME, 5));
        const bool changed =
            member->end(ROBOTWEAX_SRT_PRIVATE_AG1_END_ORDINARY, 6);
        return !changed
            && member->end_reason()
            == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
    };
    REQUIRE(kept(KeyLifetimeMutant::none));
    // MG-KL-9: a reason that can be overwritten becomes "ordinary".
    REQUIRE(!kept(KeyLifetimeMutant::reason_overwritten));

    // End to end: after the key-lifetime end, closing the member's group is
    // another terminal transition. Both reasons stay as first set.
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener;
    auto member =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    (void)lifetime_send(member.caller, test_lifetime_positions + 8);
    (void)lifetime_receive(listener, member.snapshot.listener_group_socket,
        std::chrono::milliseconds(700));
    REQUIRE(lifetime_wait(
        [&] {
            return lifetime_member_reason(member)
                != ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
        },
        std::chrono::milliseconds(2500)));
    REQUIRE_EQ(lifetime_member_reason(member),
        ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME);
    REQUIRE_EQ(lifetime_socket_reason(member.snapshot.member_socket),
        ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME);
    REQUIRE(lifetime_wait(
        [&] {
            return lifetime_socket_reason(member.caller)
                != ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
        },
        std::chrono::milliseconds(2500)));
    (void)srt_close(member.snapshot.listener_group_socket);
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    REQUIRE_EQ(lifetime_member_reason(member),
        ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME);
    REQUIRE_EQ(lifetime_socket_reason(member.caller),
        ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME);
}

TEST(ag1_key_lifetime_watch_with_only_ended_events_returns_them)
{
    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        (void)lifetime_send(member.caller, test_lifetime_positions + 8);
        (void)lifetime_receive(listener, member.snapshot.listener_group_socket,
            std::chrono::milliseconds(700));
        REQUIRE(lifetime_wait(
            [&] {
                return lifetime_member_reason(member)
                    != ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
            },
            std::chrono::milliseconds(2500)));
        // Only an "ended" event is waiting. The watch is readable, and it
        // stays readable while a consumer asks only for prepared members.
        bool holds = lifetime_wait(
            [&] {
                return lifetime_watch_readable(listener);
            },
            std::chrono::milliseconds(500));
        listener.require_empty();
        holds = holds && lifetime_watch_readable(listener);
        robotweax_srt_private_ag1_ended_v1 event {};
        // While readable, take_ended never reports EMPTY.
        holds = holds
            && robotweax_srt_private_ag1_take_ended_v1(
                   listener.watch, &event, sizeof(event))
                == ROBOTWEAX_SRT_PRIVATE_AG1_OK
            && event.member_socket == member.snapshot.member_socket;
        // Drained: EMPTY, and no longer readable.
        const bool drained = robotweax_srt_private_ag1_take_ended_v1(
                                 listener.watch, &event, sizeof(event))
                == ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY
            && !lifetime_watch_readable(listener);
        (void)srt_close(member.snapshot.listener_group_socket);
        return holds && (mutant != KeyLifetimeMutant::none || drained);
    };
    REQUIRE(run(KeyLifetimeMutant::none));
    // MG-KL-11: EMPTY while the watch is readable.
    REQUIRE(!run(KeyLifetimeMutant::ended_take_reports_empty));
}

TEST(ag1_key_lifetime_refuses_a_position_beyond_the_limit)
{
    const auto run = [](KeyLifetimeMutant mutant) {
        // Both ends start with a large limit, so the sender's key allows the
        // overrun. Then the profile limit is lowered and the sender is told
        // to ignore it. The receiver is unchanged library code.
        const KeyLifetimeSeam seam(KeyLifetimeMutant::none, 1'000);
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        ag1_r6::key_lifetime_test_positions.store(test_lifetime_positions);
        ag1_r6::key_lifetime_test_sender_overrun.store(true);
        ag1_r6::key_lifetime_mutant.store(mutant);
        (void)lifetime_send(member.caller, test_lifetime_positions + 12);
        const auto delivered =
            lifetime_receive(listener, member.snapshot.listener_group_socket,
                std::chrono::milliseconds(700));
        const auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(2500));
        const bool nothing_beyond = delivered.size() <= test_lifetime_positions
            && std::ranges::all_of(delivered, [](unsigned index) {
                   return index < test_lifetime_positions;
               });
        const bool refused = nothing_beyond && events.size() == 1
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_LIMIT_EXCEEDED;
        (void)srt_close(member.snapshot.listener_group_socket);
        return refused;
    };
    REQUIRE(run(KeyLifetimeMutant::none));
    // MG-KL-10: a receiver that accepts the position delivers it.
    REQUIRE(!run(KeyLifetimeMutant::receiver_accepts_beyond_limit));
}

TEST(ag1_key_lifetime_base_isn_is_bound_by_the_transcript)
{
    // Positions count from the ISN in the handshake header of M1. That
    // header is part of the transcript, so a changed ISN ends the proof.
    CreateExchange control;
    control.complete();

    CreateExchange exchange;
    auto changed = exchange.m1;
    const auto before = decode_handshake_payload(changed);
    REQUIRE(before);
    changed[11] ^= std::byte {1}; // Lowest byte of the ISN field.
    const auto after = decode_handshake_payload(changed);
    REQUIRE(after);
    REQUIRE(after.handshake.initial_sequence.value()
        != before.handshake.initial_sequence.value());
    // The listener answers the M1 it received, with the changed ISN.
    pa::Record response;
    REQUIRE_EQ(
        exchange.listener.prepare_response(changed, 32, response), Error::none);
    exchange.m2 = exchange.frame(exchange.listener, response);
    REQUIRE_EQ(exchange.listener.seal_response(exchange.m2), Error::none);
    // The caller hashed its own M1: the listener's proof does not verify.
    pa::Record confirmation;
    REQUIRE(exchange.caller.prepare_confirmation(exchange.m2, confirmation)
        != Error::none);
    REQUIRE(!exchange.caller.ready_for_key_exchange());
    REQUIRE(!exchange.listener.ready_for_key_exchange());
}

TEST(ag1_key_lifetime_positions_agree_on_both_ends)
{
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener;
    auto member =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    REQUIRE_EQ(lifetime_remaining(member.caller), test_lifetime_positions);
    REQUIRE_EQ(lifetime_remaining(member.snapshot.member_socket),
        test_lifetime_positions);
    constexpr unsigned sent = 10;
    REQUIRE_EQ(lifetime_send(member.caller, sent), sent);
    const auto delivered = lifetime_receive(listener,
        member.snapshot.listener_group_socket, std::chrono::milliseconds(500));
    REQUIRE_EQ(delivered.size(), std::size_t {sent});
    // Both ends count from the ISN that M1 carried.
    REQUIRE_EQ(
        lifetime_remaining(member.caller), test_lifetime_positions - sent);
    REQUIRE_EQ(lifetime_remaining(member.snapshot.member_socket),
        test_lifetime_positions - sent);
    REQUIRE_EQ(lifetime_socket_reason(member.caller),
        ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE);
    REQUIRE_EQ(
        lifetime_member_reason(member), ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE);
    (void)srt_close(member.snapshot.listener_group_socket);
}

TEST(ag1_key_lifetime_event_follows_commit_and_survives_races)
{
    // A member that never commits yields no "ended" event.
    const auto silent_without_commit = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {}, false);
        REQUIRE_EQ(robotweax_srt_private_ag1_cancel_v1(member.prepared.get()),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        const auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(500));
        return events.empty()
            && lifetime_member_reason(member)
            != ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
    };
    REQUIRE(silent_without_commit(KeyLifetimeMutant::none));
    // MG-KL-5: an event queued without reading the commit state.
    REQUIRE(!silent_without_commit(KeyLifetimeMutant::event_ignores_commit));

    // Commit races the member's end, and cancel races commit. Whatever the
    // order, a commit that succeeded is followed by exactly one event and a
    // commit that did not succeed by none.
    const KeyLifetimeSeam seam;
    unsigned committed = 0, refused = 0;
    for (unsigned round = 0; round < 24; ++round) {
        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {}, false);
        std::atomic<bool> go {false};
        int32_t commit_result = ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
        std::thread committer([&] {
            while (!go.load())
                std::this_thread::yield();
            // Vary the head start so that both orders occur.
            std::this_thread::sleep_for(
                std::chrono::microseconds((round % 4) * 150));
            commit_result =
                robotweax_srt_private_ag1_commit_v1(member.prepared.get());
        });
        std::thread other([&] {
            while (!go.load())
                std::this_thread::yield();
            std::this_thread::sleep_for(
                std::chrono::microseconds(((round / 4) % 3) * 150));
            if (round % 2 == 0) {
                // The caller leaves: its SHUTDOWN ends the member.
                (void)srt_close(member.caller);
            } else {
                (void)robotweax_srt_private_ag1_cancel_v1(
                    member.prepared.get());
            }
        });
        go.store(true);
        committer.join();
        other.join();
        if (round % 2 == 0)
            listener.sockets.caller = srt_create_socket();
        else
            (void)srt_close(member.caller), // Now end the member for sure.
                listener.sockets.caller = srt_create_socket();
        const bool ok = commit_result == ROBOTWEAX_SRT_PRIVATE_AG1_OK;
        (ok ? committed : refused) += 1;
        const auto events = lifetime_take_ended(
            listener, std::chrono::milliseconds(ok ? 2500 : 300), 2);
        REQUIRE_EQ(events.size(), std::size_t {ok ? 1U : 0U});
        if (ok) {
            REQUIRE_EQ(events[0].member_socket, member.snapshot.member_socket);
            REQUIRE_EQ(
                events[0].reason, ROBOTWEAX_SRT_PRIVATE_AG1_END_ORDINARY);
            (void)srt_close(member.snapshot.listener_group_socket);
        }
    }
    std::fprintf(stderr,
        "[KEY_LIFETIME] {\"run\":\"race\",\"rounds\":24,\"committed\":%u,"
        "\"refused\":%u}\n",
        committed, refused);
}

TEST(ag1_key_lifetime_other_member_keeps_delivering)
{
    // Members of one group share its sequence space, and each member's
    // lifetime is counted from its own ISN. The second member therefore
    // joins at the sequence where the first one ends. Two members that
    // joined at the same sequence would reach the limit together.
    struct Result {
        bool delivered_after_end = false;
        unsigned first_accepted = 0;
        std::size_t first_delivered = 0;
        std::size_t second_delivered = 0;
        long long gap_ms = -1;
    };
    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        auto first = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        std::uint32_t first_isn = 0;
        {
            const auto record =
                compat::SocketRegistry::instance().find(first.caller);
            REQUIRE(record);
            std::lock_guard lock(record->mutex);
            first_isn = record->connection_initial_sequence;
        }
        // The second member: JOIN, with its ISN at the first one's end.
        listener.sockets.child = srt_create_socket();
        REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
        PublicPeerSockets::configure(listener.sockets.child, true);
        const auto binding = live_join_binding(first.snapshot);
        {
            std::lock_guard lock(listener.selection_mutex);
            listener.create = false;
            listener.binding = binding;
        }
        const pa::Ag1Binding selected {binding.context, binding.incarnation,
            binding.caller_group, binding.listener_group, binding.slot};
        const int key_length = 32;
        REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_PBKEYLEN,
                       &key_length, sizeof(key_length)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_STREAMID,
                       child_ag1_channel.data(), child_ag1_channel.size()),
            0);
        REQUIRE(compat::ag1::configure_live_caller(
            listener.sockets.child, selected, false));
        const auto second_isn = static_cast<int>(
            (first_isn + test_lifetime_positions) & 0x7fff'ffffU);
        REQUIRE_EQ(
            srt_connect_debug(listener.sockets.child,
                reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                sizeof(listener.sockets.address), second_isn),
            0);
        pollfd event {listener.poll_fd, POLLIN, 0};
        REQUIRE_EQ(::poll(&event, 1, 1000), 1);
        LifetimeMember second;
        second.caller = listener.sockets.child;
        robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
        REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(listener.watch,
                       &handle, &second.snapshot, sizeof(second.snapshot)),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        second.prepared.reset(handle);
        REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(second.prepared.get()),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        const auto group = first.snapshot.listener_group_socket;
        REQUIRE_EQ(second.snapshot.listener_group_socket, group);

        Result result;
        result.first_accepted =
            lifetime_send(first.caller, test_lifetime_positions + 8);
        std::chrono::steady_clock::time_point last_from_first {};
        const auto from_first = lifetime_receive(listener, group,
            std::chrono::milliseconds(600), nullptr, &last_from_first);
        result.first_delivered = from_first.size();
        // The device notices the end through the reason and switches.
        REQUIRE(lifetime_wait(
            [&] {
                return lifetime_socket_reason(first.caller)
                    != ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
            },
            std::chrono::milliseconds(2500)));
        const auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(2500));
        constexpr unsigned after = 10;
        const auto second_accepted = lifetime_send(second.caller, after);
        std::chrono::steady_clock::time_point first_from_second {};
        const auto from_second = lifetime_receive(listener, group,
            std::chrono::milliseconds(600), &first_from_second);
        result.second_delivered = from_second.size();
        if (!from_first.empty() && !from_second.empty())
            result.gap_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    first_from_second - last_from_first)
                    .count();
        result.delivered_after_end = events.size() == 1
            && events[0].member_socket == first.snapshot.member_socket
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME
            && second_accepted == after && from_second.size() == after
            && lifetime_member_reason(second)
                == ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
        (void)srt_close(group);
        return result;
    };
    const auto kept = run(KeyLifetimeMutant::none);
    // C-2: the figures of the switch, disclosed. Nothing here is hitless:
    // messages the first member accepted beyond its limit are not sent, and
    // the gap is the time from the first member's last delivery to the
    // second member's first. In this test the device switches only after it
    // has seen the first member's end, so the gap contains that wait.
    std::fprintf(stderr,
        "[KEY_LIFETIME] {\"run\":\"switch\",\"first_accepted\":%u,"
        "\"first_delivered\":%zu,\"accepted_but_never_sent\":%zu,"
        "\"second_delivered\":%zu,\"delivery_gap_ms\":%lld}\n",
        kept.first_accepted, kept.first_delivered,
        static_cast<std::size_t>(kept.first_accepted) - kept.first_delivered,
        kept.second_delivered, kept.gap_ms);
    REQUIRE_EQ(kept.first_delivered, std::size_t {test_lifetime_positions});
    REQUIRE(kept.delivered_after_end);
    // MG-KL-7: ending one member must not close its group.
    REQUIRE(!run(KeyLifetimeMutant::end_closes_group).delivered_after_end);
}

TEST(ag1_key_lifetime_replacement_before_the_limit)
{
    // Make before break. When the first member's remaining positions fall to
    // T = E / 8, a fresh member joins at the sequence where the first one
    // ends and is committed. The first member then runs to E, and the device
    // continues on the fresh one without waiting for an end reason.
    struct Result {
        bool continuous = false;
        std::size_t delivered = 0;
        std::size_t lost = 0;
        long long gap_ms = -1;
        long long largest_step_ms = -1;
    };
    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        constexpr unsigned threshold = test_lifetime_positions / 8;
        constexpr unsigned after = 12;
        LiveAg1Listener listener;
        auto first = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        std::uint32_t first_isn = 0;
        {
            const auto record =
                compat::SocketRegistry::instance().find(first.caller);
            REQUIRE(record);
            std::lock_guard lock(record->mutex);
            first_isn = record->connection_initial_sequence;
        }
        const auto group = first.snapshot.listener_group_socket;
        const unsigned before = test_lifetime_positions - threshold;
        REQUIRE_EQ(lifetime_send(first.caller, before), before);
        REQUIRE(lifetime_wait(
            [&] {
                return lifetime_remaining(first.caller) <= threshold;
            },
            std::chrono::milliseconds(2000)));

        // The fresh member, while the first one still has positions left.
        listener.sockets.child = srt_create_socket();
        REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
        PublicPeerSockets::configure(listener.sockets.child, true);
        const auto binding = live_join_binding(first.snapshot);
        {
            std::lock_guard lock(listener.selection_mutex);
            listener.create = false;
            listener.binding = binding;
        }
        const pa::Ag1Binding selected {binding.context, binding.incarnation,
            binding.caller_group, binding.listener_group, binding.slot};
        const int key_length = 32;
        REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_PBKEYLEN,
                       &key_length, sizeof(key_length)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_STREAMID,
                       child_ag1_channel.data(), child_ag1_channel.size()),
            0);
        REQUIRE(compat::ag1::configure_live_caller(
            listener.sockets.child, selected, false));
        REQUIRE_EQ(
            srt_connect_debug(listener.sockets.child,
                reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                sizeof(listener.sockets.address),
                static_cast<int>(
                    (first_isn + test_lifetime_positions) & 0x7fff'ffffU)),
            0);
        pollfd event {listener.poll_fd, POLLIN, 0};
        REQUIRE_EQ(::poll(&event, 1, 1000), 1);
        LifetimeMember fresh;
        fresh.caller = listener.sockets.child;
        robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
        REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(listener.watch,
                       &handle, &fresh.snapshot, sizeof(fresh.snapshot)),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        fresh.prepared.reset(handle);
        REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(fresh.prepared.get()),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        // Only now may the first member reach E.
        REQUIRE(lifetime_remaining(first.caller) > 0);
        REQUIRE_EQ(lifetime_send(first.caller, threshold, before), threshold);
        const auto continued =
            lifetime_send(fresh.caller, after, test_lifetime_positions);

        std::vector<std::chrono::steady_clock::time_point> times;
        const auto delivered = lifetime_receive(listener, group,
            std::chrono::milliseconds(700), nullptr, nullptr, &times);
        const auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(2500));

        Result result;
        result.delivered = delivered.size();
        const std::size_t expected = test_lifetime_positions + after;
        result.lost =
            expected > delivered.size() ? expected - delivered.size() : 0;
        bool ordered = delivered.size() == expected;
        for (std::size_t i = 0; ordered && i < delivered.size(); ++i)
            ordered = delivered[i] == i;
        for (std::size_t i = 1; i < times.size(); ++i) {
            const auto step = static_cast<long long>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    times[i] - times[i - 1])
                    .count());
            result.largest_step_ms = std::max(result.largest_step_ms, step);
            if (delivered[i] == test_lifetime_positions
                && delivered[i - 1] == test_lifetime_positions - 1)
                result.gap_ms = step;
        }
        result.continuous = ordered && continued == after && events.size() == 1
            && events[0].member_socket == first.snapshot.member_socket
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME
            && lifetime_member_reason(fresh)
                == ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
        (void)srt_close(group);
        return result;
    };
    const auto kept = run(KeyLifetimeMutant::none);
    // Disclosed figures. No hitless claim: this is one loopback run with a
    // 120 ms latency, and the device here already knows the first member's
    // limit and does not offer it more than that.
    std::fprintf(stderr,
        "[KEY_LIFETIME] {\"run\":\"replacement\",\"delivered\":%zu,"
        "\"lost\":%zu,\"gap_at_switch_ms\":%lld,"
        "\"largest_delivery_step_ms\":%lld}\n",
        kept.delivered, kept.lost, kept.gap_ms, kept.largest_step_ms);
    REQUIRE(kept.continuous);
    // MG-KL-7: a group closed by the first member's end stops the fresh one.
    REQUIRE(!run(KeyLifetimeMutant::end_closes_group).continuous);
}

TEST(ag1_key_lifetime_receiver_waits_for_its_own_latency)
{
    // The receiver's latency is longer than the sender's. The caller's
    // SHUTDOWN is lost, so only the receiver itself ends the member. A relay
    // closes the member socket as soon as it has the "ended" event, so that
    // event may come only after every position up to E has left the
    // member's receive buffer.
    static const int receiver_latency_ms = 900;
    static const std::uint64_t release_hold_us = 400'000;
    struct Result {
        std::size_t delivered = 0;
        bool ordered = false;
        bool key_lifetime = false;
        long long end_after_last_send_ms = -1;
        long long last_delivery_after_last_send_ms = -1;

        // The frozen criterion of this test.
        [[nodiscard]] bool holds() const
        {
            return ordered && key_lifetime
                && end_after_last_send_ms >= receiver_latency_ms;
        }
        void print(const char* label) const
        {
            std::fprintf(stderr,
                "[KEY_LIFETIME] {\"run\":\"%s\",\"receiver_ms\":%d,"
                "\"delivered\":%zu,"
                "\"last_delivery_after_last_send_ms\":%lld,"
                "\"end_after_last_send_ms\":%lld}\n",
                label, receiver_latency_ms, delivered,
                last_delivery_after_last_send_ms, end_after_last_send_ms);
        }
    };
    const auto run = [](KeyLifetimeMutant mutant, std::uint64_t hold_us) {
        const KeyLifetimeSeam seam(mutant);
        // Stimulus: the receiving member's delivery clock runs this much
        // later, so its buffer releases later than arrival plus its delay.
        ag1_r6::key_lifetime_test_release_hold_us.store(hold_us);
        LiveAg1Listener listener;
        // The caller asks its peer to buffer longer than it does itself.
        REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_PEERLATENCY,
                       &receiver_latency_ms, sizeof(receiver_latency_ms)),
            0);
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        LifetimeDrop caller_drop(member.caller);
        caller_drop.shutdown.store(true);
        (void)lifetime_send(member.caller, test_lifetime_positions + 8);
        const auto sent = std::chrono::steady_clock::now();
        std::vector<robotweax_srt_private_ag1_ended_v1> events;
        std::chrono::steady_clock::time_point ended {};
        std::thread relay([&] {
            events =
                lifetime_take_ended(listener, std::chrono::milliseconds(5000));
            ended = std::chrono::steady_clock::now();
            // As the relay does: close the member at once.
            if (!events.empty())
                (void)srt_close(member.snapshot.member_socket);
        });
        std::chrono::steady_clock::time_point last_delivery {};
        const auto delivered = lifetime_receive(listener,
            member.snapshot.listener_group_socket,
            std::chrono::milliseconds(
                receiver_latency_ms + static_cast<int>(hold_us / 1000) + 700),
            nullptr, &last_delivery);
        relay.join();
        Result result;
        result.delivered = delivered.size();
        result.ordered = delivered.size() == test_lifetime_positions;
        for (std::size_t i = 0; result.ordered && i < delivered.size(); ++i)
            result.ordered = delivered[i] == i;
        result.key_lifetime = events.size() == 1
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
        if (!events.empty())
            result.end_after_last_send_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    ended - sent)
                    .count();
        if (!delivered.empty())
            result.last_delivery_after_last_send_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    last_delivery - sent)
                    .count();
        (void)srt_close(member.snapshot.listener_group_socket);
        return result;
    };
    const auto kept = run(KeyLifetimeMutant::none, 0);
    kept.print("receiver_latency");
    REQUIRE(kept.holds());
    // MG-KL-12: a timer on the sender's shorter latency ends the member, and
    // the relay closes it, while its data is still in the receive buffer.
    const auto short_timer =
        run(KeyLifetimeMutant::receiver_waits_peer_latency, 0);
    short_timer.print("receiver_latency_mg_kl_12");
    REQUIRE(!short_timer.holds());

    // The buffer releases later than arrival plus the receiver's delay plus
    // M. The member still ends only after the release.
    const auto held = run(KeyLifetimeMutant::none, release_hold_us);
    held.print("receiver_latency_held_release");
    REQUIRE(held.holds());
    // MG-KL-13: a timer on the receiver's own latency plus M ends the member
    // before that release.
    const auto own_timer =
        run(KeyLifetimeMutant::receiver_timer_only, release_hold_us);
    own_timer.print("receiver_latency_mg_kl_13");
    REQUIRE(!own_timer.holds());
}

TEST(ag1_key_lifetime_slow_reader_is_capped)
{
    // FU-CAP: a reader taking one message every (own delay + M) / 2 keeps
    // restarting the per-read bound, so without a cap the member stays alive
    // until all E positions are drained. With the cap at S + 2 * (delay + M),
    // the member ends within [cap - 50 ms, cap + 250 ms] with KEY_LIFETIME.
    static constexpr int delay_ms = 250;
    static constexpr int margin_ms = 150;
    static constexpr int cap_ms = 2 * (delay_ms + margin_ms);
    static constexpr int step_ms = (delay_ms + margin_ms) / 2;

    struct Result {
        bool key_lifetime = false;
        std::size_t delivered = 0;
        long long end_after_first_delivery_ms = -1;

        [[nodiscard]] bool holds() const
        {
            return key_lifetime && delivered > 0
                && delivered < test_lifetime_positions
                && end_after_first_delivery_ms >= cap_ms - 50
                && end_after_first_delivery_ms <= cap_ms + 250;
        }
    };

    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_PEERLATENCY,
                       &delay_ms, sizeof(delay_ms)),
            0);
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        LifetimeDrop caller_drop(member.caller);
        caller_drop.shutdown.store(true);
        (void)lifetime_send(member.caller, test_lifetime_positions + 8);

        const auto group = member.snapshot.listener_group_socket;
        const int readable = SRT_EPOLL_IN | SRT_EPOLL_ERR;
        REQUIRE_EQ(
            srt_epoll_add_usock(listener.group_poll, group, &readable), 0);

        std::vector<robotweax_srt_private_ag1_ended_v1> events;
        std::chrono::steady_clock::time_point ended {};
        std::atomic<bool> ended_seen {false};
        std::thread relay([&] {
            events = lifetime_take_ended(
                listener, std::chrono::milliseconds(cap_ms + 900));
            ended = std::chrono::steady_clock::now();
            ended_seen.store(true, std::memory_order_release);
            if (!events.empty())
                (void)srt_close(member.snapshot.member_socket);
        });

        std::optional<std::chrono::steady_clock::time_point> first_delivery;
        std::size_t delivered = 0;
        const auto stop_at = std::chrono::steady_clock::now()
            + std::chrono::milliseconds(delay_ms + cap_ms + 700);
        char buffer[SRT_LIVE_MAX_PLSIZE] {};
        while (!ended_seen.load(std::memory_order_acquire)
            && std::chrono::steady_clock::now() < stop_at) {
            SRT_EPOLL_EVENT ready {};
            const int wait_ms = static_cast<int>(std::min<long long>(50,
                std::max<long long>(1,
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        stop_at - std::chrono::steady_clock::now())
                        .count())));
            if (srt_epoll_uwait(listener.group_poll, &ready, 1, wait_ms) != 1)
                continue;
            if ((ready.events & SRT_EPOLL_IN) == 0)
                break;
            const int n = srt_recvmsg2(group, buffer, sizeof(buffer), nullptr);
            if (n > 0) {
                if (!first_delivery)
                    first_delivery = std::chrono::steady_clock::now();
                ++delivered;
                std::this_thread::sleep_for(std::chrono::milliseconds(step_ms));
            } else {
                break;
            }
        }
        relay.join();
        Result result;
        result.delivered = delivered;
        result.key_lifetime = events.size() == 1
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
        if (!events.empty() && first_delivery) {
            result.end_after_first_delivery_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    ended - *first_delivery)
                    .count();
        }
        std::fprintf(stderr,
            "[KEY_LIFETIME] {\"run\":\"slow_reader_cap\",\"mutant\":%d,"
            "\"delay_ms\":%d,\"margin_ms\":%d,\"cap_ms\":%d,"
            "\"delivered\":%zu,\"end_after_first_delivery_ms\":%lld}\n",
            static_cast<int>(mutant), delay_ms, margin_ms, cap_ms,
            result.delivered, result.end_after_first_delivery_ms);
        (void)srt_close(group);
        return result;
    };

    const auto kept = run(KeyLifetimeMutant::none);
    REQUIRE(kept.holds());
    // MG-KL-14: without the cap, slow reads keep extending the bound past cap.
    const auto uncapped = run(KeyLifetimeMutant::receiver_no_cap);
    REQUIRE(!uncapped.holds());
}

TEST(ag1_key_lifetime_two_members_end_after_release)
{
    // A-3 and KD-AG1-S0: in a two-member redundant Backup group, slot 0
    // reaches E while slot 1 stays connected. Every position up to E is
    // delivered once in order, slot 0's ended event arrives promptly after
    // its buffer releases the last position (within M), and while slot 1
    // remains connected there is no SRT_EPOLL_ERR on the group handle,
    // srt_group_data lists slot 1 as connected, and the group keeps delivering.
    static constexpr int delay_ms = 250;
    static constexpr int margin_ms = 150;
    static constexpr unsigned overlap_start = 16;
    static constexpr unsigned after_limit = 8;
    static constexpr std::size_t total_expected =
        test_lifetime_positions + after_limit;

    struct Result {
        bool ordered = false;
        bool key_lifetime = false;
        bool within_bound = false;
        bool no_group_err = true;
        bool group_data_ok = false;
        std::size_t delivered = 0;
        long long end_after_release_ms = -1;

        [[nodiscard]] bool holds() const
        {
            return ordered && key_lifetime && within_bound && no_group_err
                && group_data_ok;
        }
    };

    const auto run = [](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        LiveAg1Listener listener;
        REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_PEERLATENCY,
                       &delay_ms, sizeof(delay_ms)),
            0);
        auto first = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        std::uint32_t first_isn = 0;
        {
            const auto record =
                compat::SocketRegistry::instance().find(first.caller);
            REQUIRE(record);
            std::lock_guard lock(record->mutex);
            first_isn = record->connection_initial_sequence;
        }
        const auto group = first.snapshot.listener_group_socket;
        const int readable = SRT_EPOLL_IN | SRT_EPOLL_ERR;
        REQUIRE_EQ(
            srt_epoll_add_usock(listener.group_poll, group, &readable), 0);

        // Join slot 1 at first_isn + overlap_start so both members carry
        // redundant positions [overlap_start, E) and slot 1 remains live past E.
        listener.sockets.child = srt_create_socket();
        REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
        PublicPeerSockets::configure(listener.sockets.child, true);
        REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_PEERLATENCY,
                       &delay_ms, sizeof(delay_ms)),
            0);
        const auto binding = live_join_binding(first.snapshot);
        {
            std::lock_guard lock(listener.selection_mutex);
            listener.create = false;
            listener.binding = binding;
        }
        const pa::Ag1Binding selected {binding.context, binding.incarnation,
            binding.caller_group, binding.listener_group, binding.slot};
        const int key_length = 32;
        REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_PBKEYLEN,
                       &key_length, sizeof(key_length)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_STREAMID,
                       child_ag1_channel.data(), child_ag1_channel.size()),
            0);
        REQUIRE(compat::ag1::configure_live_caller(
            listener.sockets.child, selected, false));
        REQUIRE_EQ(
            srt_connect_debug(listener.sockets.child,
                reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                sizeof(listener.sockets.address),
                static_cast<int>((first_isn + overlap_start) & 0x7fff'ffffU)),
            0);
        pollfd event {listener.poll_fd, POLLIN, 0};
        REQUIRE_EQ(::poll(&event, 1, 1000), 1);
        LifetimeMember second;
        second.caller = listener.sockets.child;
        robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
        REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(listener.watch,
                       &handle, &second.snapshot, sizeof(second.snapshot)),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        second.prepared.reset(handle);
        REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(second.prepared.get()),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);

        // Send 0..overlap_start-1 on slot 0, then redundant overlap_start..E-1
        // on both slots, then E..E+after_limit-1 on slot 1 while reading.
        REQUIRE_EQ(
            lifetime_send(first.caller, overlap_start, 0), overlap_start);
        const unsigned overlap_count = test_lifetime_positions - overlap_start;
        REQUIRE_EQ(lifetime_send(first.caller, overlap_count, overlap_start),
            overlap_count);
        REQUIRE_EQ(lifetime_send(second.caller, overlap_count, overlap_start),
            overlap_count);

        std::vector<robotweax_srt_private_ag1_ended_v1> events;
        std::chrono::steady_clock::time_point ended {};
        std::atomic<bool> slot0_ended {false};
        std::thread relay([&] {
            events =
                lifetime_take_ended(listener, std::chrono::milliseconds(2500));
            ended = std::chrono::steady_clock::now();
            slot0_ended.store(true, std::memory_order_release);
        });

        // Continue sending on slot 1 across and after slot 0's end.
        std::thread slot1_sender([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            for (unsigned i = 0; i < after_limit; ++i) {
                (void)lifetime_send(
                    second.caller, 1, test_lifetime_positions + i);
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
        });

        Result result;
        std::vector<unsigned> delivered;
        std::optional<std::chrono::steady_clock::time_point> slot0_last_release;
        bool slot0_closed = false;
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(3000);
        while (std::chrono::steady_clock::now() < deadline
            && (delivered.size() < total_expected
                || !slot0_ended.load(std::memory_order_acquire))) {
            SRT_EPOLL_EVENT ready {};
            const int got = srt_epoll_uwait(listener.group_poll, &ready, 1, 20);
            if (got == 1) {
                if ((ready.events & SRT_EPOLL_ERR) != 0)
                    result.no_group_err = false;
                if ((ready.events & SRT_EPOLL_IN) != 0) {
                    std::array<char, 1500> output {};
                    const int size = srt_recvmsg2(
                        group, output.data(), output.size(), nullptr);
                    if (size == 8) {
                        unsigned index = 0;
                        if (std::sscanf(output.data(), "m%05u", &index) == 1) {
                            delivered.push_back(index);
                            if (index == test_lifetime_positions - 1)
                                slot0_last_release =
                                    std::chrono::steady_clock::now();
                        }
                    }
                }
            }
            if (!slot0_closed && slot0_ended.load(std::memory_order_acquire)) {
                // Poll once before closing slot 0 to catch any member->group
                // SRT_EPOLL_ERR leak while slot 0 is broken and slot 1 is live.
                SRT_EPOLL_EVENT check {};
                if (srt_epoll_uwait(listener.group_poll, &check, 1, 10) == 1
                    && (check.events & SRT_EPOLL_ERR) != 0)
                    result.no_group_err = false;
                (void)srt_close(first.snapshot.member_socket);
                slot0_closed = true;
            }
        }
        slot1_sender.join();
        relay.join();
        if (!slot0_closed)
            (void)srt_close(first.snapshot.member_socket);

        // Verify srt_group_data lists slot 1 as connected after slot 0 ended.
        std::array<SRT_SOCKGROUPDATA, 4> rows {};
        std::size_t row_count = rows.size();
        if (srt_group_data(group, rows.data(), &row_count) >= 0) {
            for (std::size_t i = 0; i < row_count; ++i) {
                if (rows[i].id == second.snapshot.member_socket
                    && rows[i].sockstate == SRTS_CONNECTED)
                    result.group_data_ok = true;
            }
        }
        // One more epoll check while slot 1 is still connected.
        SRT_EPOLL_EVENT after_check {};
        if (srt_epoll_uwait(listener.group_poll, &after_check, 1, 10) == 1
            && (after_check.events & SRT_EPOLL_ERR) != 0)
            result.no_group_err = false;

        result.delivered = delivered.size();
        result.ordered = delivered.size() == total_expected;
        for (std::size_t i = 0; result.ordered && i < delivered.size(); ++i)
            result.ordered = delivered[i] == i;
        result.key_lifetime = events.size() == 1
            && events[0].member_socket == first.snapshot.member_socket
            && events[0].reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
        if (!events.empty() && slot0_last_release) {
            result.end_after_release_ms =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    ended - *slot0_last_release)
                    .count();
            result.within_bound = result.end_after_release_ms <= margin_ms;
        }
        std::fprintf(stderr,
            "[KEY_LIFETIME] {\"run\":\"two_members\",\"mutant\":%d,"
            "\"delivered\":%zu,\"end_after_release_ms\":%lld,"
            "\"no_group_err\":%s,\"group_data_ok\":%s}\n",
            static_cast<int>(mutant), result.delivered,
            result.end_after_release_ms, result.no_group_err ? "true" : "false",
            result.group_data_ok ? "true" : "false");
        (void)srt_close(group);
        return result;
    };

    const auto kept = run(KeyLifetimeMutant::none);
    REQUIRE(kept.holds());
    // MG-KL-15: slot 0 ignores buffer release and waits past M for the timer.
    REQUIRE(
        !run(KeyLifetimeMutant::receiver_two_member_ignores_release).holds());
    // MG-KL-16: group epoll leaks SRT_EPOLL_ERR from ended slot 0.
    REQUIRE(!run(KeyLifetimeMutant::group_err_on_single_member_end).holds());
}

TEST(ag1_key_lifetime_first_data_uses_directional_key)
{
    // Both directions of a live AG1 member derive distinct directional
    // transmit/receive keys under the #458 selector rule (opposite of the
    // handshake key's receive slot). Neither side can open a packet sealed
    // by the opposite direction's key, and the first wire DATA carries the
    // expected #458 selector.
    struct WireKeyObserver {
        std::shared_ptr<compat::DatagramChannel> channel;
        std::atomic<int> first_data_key {-1};

        explicit WireKeyObserver(SRTSOCKET socket)
        {
            const auto record = compat::SocketRegistry::instance().find(socket);
            REQUIRE(record);
            {
                std::lock_guard lock(record->mutex);
                channel = record->channel;
            }
            REQUIRE(channel);
            channel->set_send_hook_for_testing(send, this);
        }
        ~WireKeyObserver()
        {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }
        static UdpIoResult send(std::span<const std::byte> bytes,
            IpEndpoint peer, void* opaque) noexcept
        {
            auto& observer = *static_cast<WireKeyObserver*>(opaque);
            const auto decoded = decode_packet(bytes);
            if (decoded && decoded.packet.kind == PacketKind::data) {
                int expected = -1;
                (void)observer.first_data_key.compare_exchange_strong(expected,
                    static_cast<int>(decoded.packet.data.encryption_key),
                    std::memory_order_acq_rel);
            }
            return observer.channel->socket.send_to(bytes, peer);
        }
    };

    const auto key_name = [](EncryptionKey key) -> const char* {
        if (key == EncryptionKey::even)
            return "even";
        if (key == EncryptionKey::odd)
            return "odd";
        return "none";
    };

    struct Result {
        bool c2l_ok = false;
        bool l2c_ok = false;
        bool cross_open_tx = true;
        bool cross_open_rx = true;
        bool delivered_one = false;
        bool selector_matches = false;

        [[nodiscard]] bool holds() const
        {
            return c2l_ok && l2c_ok && !cross_open_tx && !cross_open_rx
                && delivered_one && selector_matches;
        }
    };

    const auto run = [&](KeyLifetimeMutant mutant) {
        const KeyLifetimeSeam seam(mutant);
        // At start_peer_authentication(), no receive slot is ready yet; the
        // #458 rule chooses the opposite of the handshake receive slot.
        const EncryptionKey handshake_slot = EncryptionKey::none;
        const EncryptionKey expected_selector =
            handshake_slot == EncryptionKey::odd ? EncryptionKey::even
                                                 : EncryptionKey::odd;

        LiveAg1Listener listener;
        auto member = connect_lifetime_member(
            listener, listener.sockets.caller, true, {});
        std::shared_ptr<CryptoSession> caller_crypto;
        std::shared_ptr<CryptoSession> listener_crypto;
        {
            const auto caller_record =
                compat::SocketRegistry::instance().find(member.caller);
            const auto listener_record =
                compat::SocketRegistry::instance().find(
                    member.snapshot.member_socket);
            REQUIRE(caller_record);
            REQUIRE(listener_record);
            std::lock_guard c_lock(caller_record->mutex);
            std::lock_guard l_lock(listener_record->mutex);
            caller_crypto = caller_record->crypto;
            listener_crypto = listener_record->crypto;
        }
        REQUIRE(caller_crypto);
        REQUIRE(listener_crypto);

        // Verify both directions seal with their own derived transmit key
        // under the #458 selector rule and that cross-direction opening fails.
        const auto check_direction = [&](CryptoSession& sender,
                                         CryptoSession& receiver,
                                         std::uint32_t seq, bool& cross_open) {
            DataHeader header {};
            header.sequence = SequenceNumber {seq};
            header.message_number = 1U;
            header.boundary = MessageBoundary::solo;
            header.timestamp = PacketTimestamp {1'000U};
            header.destination_socket_id = 42U;
            header.encryption_key = sender.active_sender_key();
            const std::array<std::byte, 16> plain {std::byte {0x41},
                std::byte {0x47}, std::byte {0x31}, std::byte {0x2d},
                std::byte {0x4b}, std::byte {0x45}, std::byte {0x59},
                std::byte {0x2d}, std::byte {0x31}, std::byte {0x32},
                std::byte {0x33}, std::byte {0x34}, std::byte {0x35},
                std::byte {0x36}, std::byte {0x37}, std::byte {0x38}};
            std::array<std::byte, 16> cipher {};
            std::array<std::byte, 16> tag {};
            std::array<std::byte, 16> opened {};
            EncryptionKey used = EncryptionKey::none;
            if (sender.seal(header, plain, cipher, tag, used) != Error::none)
                return false;
            if (used != expected_selector
                || header.encryption_key != expected_selector)
                return false;
            // Opposite direction's receive key must reject this ciphertext.
            std::array<std::byte, 16> wrong {};
            cross_open = sender.open(header, cipher, tag, wrong) == Error::none;
            if (receiver.open(header, cipher, tag, opened) != Error::none
                || !std::ranges::equal(plain, opened))
                return false;
            return !cross_open;
        };

        Result result;
        result.c2l_ok = check_direction(
            *caller_crypto, *listener_crypto, 100U, result.cross_open_tx);
        result.l2c_ok = check_direction(
            *listener_crypto, *caller_crypto, 200U, result.cross_open_rx);

        WireKeyObserver wire(member.caller);
        REQUIRE_EQ(lifetime_send(member.caller, 1), 1U);
        const auto delivered =
            lifetime_receive(listener, member.snapshot.listener_group_socket,
                std::chrono::milliseconds(600));
        const int wire_key =
            wire.first_data_key.load(std::memory_order_acquire);
        result.delivered_one = delivered.size() == 1U;
        result.selector_matches =
            wire_key == static_cast<int>(expected_selector);
        if (mutant == KeyLifetimeMutant::none) {
            std::fprintf(stderr,
                "[KEY_TEST] {\"selector\":\"%s\",\"handshake_slot\":\"%s\","
                "\"cross_open_tx\":%s,\"cross_open_rx\":%s}\n",
                key_name(static_cast<EncryptionKey>(wire_key)),
                key_name(handshake_slot),
                result.cross_open_tx ? "true" : "false",
                result.cross_open_rx ? "true" : "false");
        }
        (void)srt_close(member.snapshot.listener_group_socket);
        return result;
    };

    REQUIRE(run(KeyLifetimeMutant::none).holds());
    // MG-KL-17: sealing with the receive key slot instead of transmit must fail.
    REQUIRE(!run(KeyLifetimeMutant::ag1_seal_uses_receive_key).holds());
}

TEST(ag1_join_refuses_different_verified_key)
{
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener;
    {
        std::lock_guard lock(listener.selection_mutex);
        const auto pin_a = public_key(1);
        const auto pin_b = public_key(3);
        std::vector<std::byte> both;
        both.insert(both.end(), pin_a.begin(), pin_a.end());
        both.insert(both.end(), pin_b.begin(), pin_b.end());
        listener.trusted_pins = std::move(both);
    }

    auto first =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    const auto group = first.snapshot.listener_group_socket;
    std::uint32_t first_isn = 0;
    {
        const auto record =
            compat::SocketRegistry::instance().find(first.caller);
        REQUIRE(record);
        std::lock_guard lock(record->mutex);
        first_isn = record->connection_initial_sequence;
    }

    // Attempt JOIN with a second trusted key (key 3 instead of key 1).
    listener.sockets.child = srt_create_socket();
    REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(listener.sockets.child, true);
    const auto key_b = scalar(3);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child,
                   SRTO_ROBOTWEAX_PEERAUTH_KEY, key_b.data(), key_b.size()),
        0);
    const auto binding = live_join_binding(first.snapshot);
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.create = false;
        listener.binding = binding;
    }
    const pa::Ag1Binding selected {binding.context, binding.incarnation,
        binding.caller_group, binding.listener_group, binding.slot};
    const int key_length = 32;
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_PBKEYLEN,
                   &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    REQUIRE(compat::ag1::configure_live_caller(
        listener.sockets.child, selected, false));
    (void)srt_connect_debug(listener.sockets.child,
        reinterpret_cast<const sockaddr*>(&listener.sockets.address),
        sizeof(listener.sockets.address), static_cast<int>(first_isn));

    // Listener must refuse the JOIN before offering a prepared member.
    pollfd event {listener.poll_fd, POLLIN, 0};
    REQUIRE_EQ(::poll(&event, 1, 250), 0);
    listener.require_empty();

    // The CREATE member keeps delivering.
    REQUIRE_EQ(lifetime_send(first.caller, 3), 3U);
    const auto delivered =
        lifetime_receive(listener, group, std::chrono::milliseconds(600));
    REQUIRE_EQ(delivered.size(), 3U);
    (void)srt_close(group);
}

TEST(ag1_key_lifetime_refuses_writes_beyond_limit_in_burst)
{
    // Use a long drain margin (2 s) so ending on ACK of E is clearly
    // distinguishable from waiting for the drain deadline.
    const KeyLifetimeSeam seam(KeyLifetimeMutant::none, test_lifetime_positions,
        test_lifetime_window, 2'000'000);
    LiveAg1Listener listener;
    auto member =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    const auto group = member.snapshot.listener_group_socket;

    // Queue E - 3 packets, then burst across E - 2 .. E + 4 in one tight loop.
    constexpr unsigned prefix = test_lifetime_positions - 3U;
    REQUIRE_EQ(lifetime_send(member.caller, prefix, 0U), prefix);

    unsigned accepted_in_burst = 0;
    unsigned refused_in_burst = 0;
    for (unsigned i = 0; i < 7U; ++i) {
        std::array<char, 16> payload {};
        std::snprintf(payload.data(), payload.size(), "m%05u", prefix + i);
        if (srt_sendmsg2(member.caller, payload.data(), 8, nullptr) == 8)
            ++accepted_in_burst;
        else
            ++refused_in_burst;
    }
    REQUIRE_EQ(accepted_in_burst, 3U);
    REQUIRE_EQ(refused_in_burst, 4U);

    const auto burst_done = std::chrono::steady_clock::now();
    REQUIRE(lifetime_wait(
        [&] {
            return lifetime_socket_reason(member.caller)
                == ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
        },
        std::chrono::milliseconds(1500)));
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - burst_done)
            .count();
    REQUIRE(elapsed_ms < 1500);

    const auto delivered =
        lifetime_receive(listener, group, std::chrono::milliseconds(800));
    REQUIRE_EQ(delivered.size(), test_lifetime_positions);
    (void)srt_close(group);
}

TEST(ag1_join_refuses_misaligned_initial_sequence)
{
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener;
    auto first =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    const auto group = first.snapshot.listener_group_socket;
    std::uint32_t first_isn = 0;
    {
        const auto record =
            compat::SocketRegistry::instance().find(first.caller);
        REQUIRE(record);
        std::lock_guard lock(record->mutex);
        first_isn = record->connection_initial_sequence;
    }

    REQUIRE_EQ(lifetime_send(first.caller, 3), 3U);
    REQUIRE_EQ(lifetime_receive(listener, group, std::chrono::milliseconds(600))
                   .size(),
        3U);

    const auto binding = live_join_binding(first.snapshot);
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.create = false;
        listener.binding = binding;
    }
    const pa::Ag1Binding selected {binding.context, binding.incarnation,
        binding.caller_group, binding.listener_group, binding.slot};
    const int key_length = 32;

    // Misaligned JOIN (+10000 packets ahead of group window) must be refused.
    const std::uint32_t misaligned_isn = (first_isn + 10'000U) & 0x7fff'ffffU;
    const SRTSOCKET bad_join = srt_create_socket();
    REQUIRE(bad_join != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(bad_join, true);
    REQUIRE_EQ(srt_setsockflag(
                   bad_join, SRTO_PBKEYLEN, &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(bad_join, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    REQUIRE(compat::ag1::configure_live_caller(
        bad_join, selected, false, misaligned_isn));
    (void)srt_connect(bad_join,
        reinterpret_cast<const sockaddr*>(&listener.sockets.address),
        sizeof(listener.sockets.address));

    pollfd event {listener.poll_fd, POLLIN, 0};
    REQUIRE_EQ(::poll(&event, 1, 250), 0);
    listener.require_empty();
    (void)srt_close(bad_join);

    // CREATE member keeps delivering normally.
    REQUIRE_EQ(lifetime_send(first.caller, 3, 100U), 3U);
    REQUIRE_EQ(lifetime_receive(listener, group, std::chrono::milliseconds(600))
                   .size(),
        3U);

    // Aligned JOIN using the caller interface succeeds and commits.
    const std::uint32_t aligned_isn = (first_isn + 6U) & 0x7fff'ffffU;
    listener.sockets.child = srt_create_socket();
    REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(listener.sockets.child, true);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_PBKEYLEN,
                   &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    REQUIRE(compat::ag1::configure_live_caller(
        listener.sockets.child, selected, false, aligned_isn));
    REQUIRE_EQ(srt_connect(listener.sockets.child,
                   reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                   sizeof(listener.sockets.address)),
        0);
    REQUIRE_EQ(::poll(&event, 1, 1000), 1);
    robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
    robotweax_srt_private_ag1_snapshot_v1 join_snapshot {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(listener.watch,
                   &handle, &join_snapshot, sizeof(join_snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    PreparedHandle join_prepared {
        handle, &robotweax_srt_private_ag1_release_v1};
    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(join_prepared.get()),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    (void)srt_close(group);
}

TEST(ag1_precommit_shutdown_retires_child_immediately)
{
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener(15'000);
    {
        std::lock_guard lock(listener.selection_mutex);
        // Long ticket lifetime so only immediate retirement can remove the
        // child socket within the short wait below.
        listener.ticket_lifetime_ns = 15'000'000'000ULL;
    }

    auto member = connect_lifetime_member(
        listener, listener.sockets.caller, true, {}, /*commit=*/false);
    const SRTSOCKET child_sock = member.snapshot.member_socket;

    std::uint32_t child_protocol_id = 0;
    std::shared_ptr<compat::DatagramChannel> caller_channel;
    IpEndpoint listener_endpoint {};
    {
        const auto child_record =
            compat::SocketRegistry::instance().find(child_sock);
        REQUIRE(child_record);
        std::lock_guard lock(child_record->mutex);
        child_protocol_id = child_record->protocol_socket_id;
    }
    {
        const auto caller_record =
            compat::SocketRegistry::instance().find(member.caller);
        REQUIRE(caller_record);
        std::lock_guard lock(caller_record->mutex);
        caller_channel = caller_record->channel;
        listener_endpoint = caller_record->peer_endpoint;
    }
    REQUIRE(caller_channel);

    // Inject a spoofed pre-commit SHUTDOWN targeting the unpublished child.
    MutablePacketView shutdown_packet {};
    shutdown_packet.kind = PacketKind::control;
    shutdown_packet.control.type = ControlType::shutdown;
    shutdown_packet.control.destination_socket_id = child_protocol_id;
    std::array<std::byte, 64> encoded {};
    const auto encoded_result = encode_packet(shutdown_packet, encoded);
    REQUIRE(encoded_result);
    REQUIRE(caller_channel->socket.send_to(
        std::span {encoded}.first(encoded_result.bytes_written),
        listener_endpoint));

    // The child socket must be retired promptly without waiting for ticket expiry.
    REQUIRE(lifetime_wait(
        [&] {
            return !compat::SocketRegistry::instance().find(child_sock);
        },
        std::chrono::milliseconds(1000)));
    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member.prepared.get()),
        ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
}

TEST(ag1_precommit_keepalive_prevents_caller_idle_drop)
{
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener(30'000);
    {
        std::lock_guard lock(listener.selection_mutex);
        // Maximum 30 s relay ticket deadline.
        listener.ticket_lifetime_ns = 30'000'000'000ULL;
    }

    // Caller with a 1500 ms peer idle timeout; listener keeps default 5 s
    // (1 s keepalive cadence) and withholds commit for 2.2 s.
    const int caller_idle_ms = 1500;
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_PEERIDLETIMEO,
                   &caller_idle_ms, sizeof(caller_idle_ms)),
        0);

    auto member = connect_lifetime_member(
        listener, listener.sockets.caller, true, {}, /*commit=*/false);
    const auto group = member.snapshot.listener_group_socket;

    // Wait well past caller's peer idle timeout while prepared member waits.
    std::this_thread::sleep_for(std::chrono::milliseconds(2200));
    REQUIRE_EQ(srt_getsockstate(member.caller), SRTS_CONNECTED);

    // Now commit and verify media flows cleanly.
    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member.prepared.get()),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(lifetime_send(member.caller, 3), 3U);
    REQUIRE_EQ(lifetime_receive(listener, group, std::chrono::milliseconds(600))
                   .size(),
        3U);
    (void)srt_close(group);
}

TEST(ag1_commit_after_a_long_pending_phase_is_not_idle)
{
    // Before the commit the member drops every peer packet unread, so its
    // peer activity is not refreshed. A pending phase longer than the idle
    // expiry (at least 17 x 300 ms = 5.1 s) must not make the first poll
    // after the commit shut the member down as idle.
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener(30'000);
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.ticket_lifetime_ns = 30'000'000'000ULL;
    }
    auto member = connect_lifetime_member(
        listener, listener.sockets.caller, true, {}, /*commit=*/false);
    const auto group = member.snapshot.listener_group_socket;
    std::this_thread::sleep_for(std::chrono::milliseconds(5'600));
    REQUIRE_EQ(srt_getsockstate(member.caller), SRTS_CONNECTED);
    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(member.prepared.get()),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    // Give the member's runtime more than one pending keepalive interval
    // (at most 1 s) to run its first poll after the commit.
    std::this_thread::sleep_for(std::chrono::milliseconds(1'300));
    const auto member_reason = lifetime_member_reason(member);
    const auto caller_state = srt_getsockstate(member.caller);
    const auto sent = lifetime_send(member.caller, 3);
    const auto delivered =
        lifetime_receive(listener, group, std::chrono::milliseconds(600));
    std::fprintf(stderr,
        "[KEY_LIFETIME] {\"run\":\"commit_idle\",\"member_reason\":%d,"
        "\"caller_state\":%d,\"sent\":%u,\"delivered\":%zu}\n",
        member_reason, static_cast<int>(caller_state), sent, delivered.size());
    REQUIRE_EQ(member_reason, ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE);
    REQUIRE_EQ(caller_state, SRTS_CONNECTED);
    REQUIRE_EQ(sent, 3U);
    REQUIRE_EQ(delivered.size(), std::size_t {3});
    (void)srt_close(group);
}

namespace {
// Shapes the caller's DATA by message index (0 = position 1). Indices in
// [lost_first, held_first) never arrive. DROPREQs are held until
// release_drop_requests(). Indices in [held_first, last) are held back until
// release_data(). The last index passes at once, so it reaches the receiver
// beyond its window with the buffer empty; release_data() sends it again.
struct LifetimeTailHold {
    std::shared_ptr<compat::DatagramChannel> channel;
    unsigned lost_first = 0, held_first = 0, last = 0;
    std::mutex mutex;
    std::optional<std::uint32_t> first_sequence;
    std::vector<std::vector<std::byte>> held;
    std::vector<std::vector<std::byte>> held_drops;
    std::vector<std::byte> last_copy;
    IpEndpoint peer {};
    bool holding_drops = true;
    bool holding_data = true;

    LifetimeTailHold(
        SRTSOCKET socket, unsigned lost, unsigned hold, unsigned final_index)
        : lost_first(lost)
        , held_first(hold)
        , last(final_index)
    {
        const auto record = compat::SocketRegistry::instance().find(socket);
        REQUIRE(record);
        {
            std::lock_guard lock(record->mutex);
            channel = record->channel;
        }
        REQUIRE(channel);
        channel->set_send_hook_for_testing(send, this);
    }
    ~LifetimeTailHold()
    {
        channel->set_send_hook_for_testing(nullptr, nullptr);
    }
    static UdpIoResult send(std::span<const std::byte> bytes, IpEndpoint peer,
        void* opaque) noexcept
    {
        auto& test = *static_cast<LifetimeTailHold*>(opaque);
        const auto packet = decode_packet(bytes);
        std::lock_guard lock(test.mutex);
        test.peer = peer;
        if (packet && packet.packet.kind == PacketKind::data) {
            const auto sequence = packet.packet.data.sequence.value();
            if (!test.first_sequence)
                test.first_sequence = sequence;
            const auto index = (sequence - *test.first_sequence) & 0x7fff'ffffU;
            if (index >= test.lost_first && index < test.held_first)
                return {.bytes_transferred = bytes.size()};
            if (index >= test.held_first && index < test.last
                && test.holding_data) {
                test.held.emplace_back(bytes.begin(), bytes.end());
                return {.bytes_transferred = bytes.size()};
            }
            if (index == test.last && test.holding_data) {
                if (!test.last_copy.empty())
                    return {.bytes_transferred = bytes.size()};
                test.last_copy.assign(bytes.begin(), bytes.end());
            }
        } else if (packet && packet.packet.kind == PacketKind::control) {
            if (packet.packet.control.type == ControlType::shutdown)
                return {.bytes_transferred = bytes.size()};
            if (packet.packet.control.type == ControlType::drop_request
                && test.holding_drops) {
                test.held_drops.emplace_back(bytes.begin(), bytes.end());
                return {.bytes_transferred = bytes.size()};
            }
        }
        return test.channel->socket.send_to(bytes, peer);
    }
    bool release_drop_requests()
    {
        std::lock_guard lock(mutex);
        holding_drops = false;
        for (const auto& bytes : held_drops) {
            if (channel->socket.send_to(bytes, peer).bytes_transferred
                != bytes.size())
                return false;
        }
        return true;
    }
    // Sends the held DATA, in order, then the last packet once more.
    bool release_data()
    {
        std::lock_guard lock(mutex);
        holding_data = false;
        for (const auto& bytes : held) {
            if (channel->socket.send_to(bytes, peer).bytes_transferred
                != bytes.size())
                return false;
        }
        return !last_copy.empty()
            && channel->socket.send_to(last_copy, peer).bytes_transferred
            == last_copy.size();
    }
};

void exercise_ag1_tail_beyond_window(bool discard_tail)
{
    // The receiver keeps 32 packets. The caller's packets 11 to 42 are lost
    // and dropped by the caller as too late, and its DROPREQs are lost too,
    // so the receiver's window still starts at 11. Packets 43 to 47 are held
    // back and the last one, 48, passes: it authenticates but lies beyond
    // the window and is not stored. The receiver must not start its end
    // then: with nothing buffered that would end it at once, and 43 to 48,
    // which arrive after the next DROPREQ, would be lost.
    constexpr unsigned before = 10;
    constexpr unsigned window = 32;
    constexpr unsigned last = test_lifetime_positions - 1;
    const KeyLifetimeSeam seam(KeyLifetimeMutant::none, test_lifetime_positions,
        test_lifetime_window, 1'000'000);
    LiveAg1Listener listener(0, 0, 1);
    auto member =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    const auto group = member.snapshot.listener_group_socket;
    const auto member_socket = member.snapshot.member_socket;
    const auto record = compat::SocketRegistry::instance().find(member_socket);
    REQUIRE(record);
    std::shared_ptr<compat::ConnectionRuntime> receiver;
    {
        std::lock_guard lock(record->mutex);
        receiver = record->runtime;
    }
    REQUIRE(receiver);
    const auto initial_sequence = receiver->receive_floor_sequence();
    LifetimeTailHold hold(member.caller, before, before + window, last);
    REQUIRE_EQ(lifetime_send(member.caller, before), before);
    auto delivered =
        lifetime_receive(listener, group, std::chrono::milliseconds(400));
    REQUIRE_EQ(delivered.size(), std::size_t {before});
    REQUIRE_EQ(lifetime_send(member.caller, window, before), window);
    // The caller drops them as too late (after at least 1.02 s) once new
    // DATA waits behind them: the tail.
    std::this_thread::sleep_for(std::chrono::milliseconds(1'300));
    constexpr unsigned tail = last + 1 - before - window;
    REQUIRE_EQ(lifetime_send(member.caller, tail, before + window), tail);
    REQUIRE(lifetime_wait(
        [&] {
            return lifetime_remaining(member_socket) == 0;
        },
        std::chrono::milliseconds(2'000)));
    REQUIRE_EQ(
        receiver->receive_floor_sequence(), initial_sequence.advanced(before));
    REQUIRE(!receiver->has_buffered_receive_data());
    // Drive the drain check after the first copy was processed and before
    // either drops or held DATA can advance the receive cursor.
    (void)receiver->poll();
    REQUIRE_EQ(
        lifetime_member_reason(member), ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE);

    REQUIRE(hold.release_drop_requests());
    REQUIRE(lifetime_wait(
        [&] {
            return receiver->receive_floor_sequence()
                == initial_sequence.advanced(before + window);
        },
        std::chrono::milliseconds(2'000)));

    if (discard_tail) {
        // Retire this member's missing tail as the group would when its
        // read cursor reaches the corresponding position on another member.
        // Leave the terminal DATA retransmissions and SHUTDOWN held back.
        const auto next = initial_sequence.advanced(last + 1U);
        REQUIRE(receiver->discard_received_before(next));
        REQUIRE_EQ(receiver->receive_floor_sequence(), next);
        (void)receiver->poll();
        const auto events =
            lifetime_take_ended(listener, std::chrono::milliseconds(500));
        REQUIRE_EQ(events.size(), std::size_t {1});
        REQUIRE_EQ(
            events[0].reason, ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME);
        (void)srt_close(group);
        return;
    }
    REQUIRE(hold.release_data());
    const auto rest =
        lifetime_receive(listener, group, std::chrono::milliseconds(700));
    delivered.insert(delivered.end(), rest.begin(), rest.end());
    const auto events =
        lifetime_take_ended(listener, std::chrono::milliseconds(2'500));
    std::vector<unsigned> expected;
    for (unsigned i = 0; i < before; ++i)
        expected.push_back(i);
    for (unsigned i = before + window; i <= last; ++i)
        expected.push_back(i);
    REQUIRE(delivered == expected);
    REQUIRE_EQ(events.size(), std::size_t {1});
    REQUIRE_EQ(events[0].reason, ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME);
    (void)srt_close(group);
}
} // namespace

TEST(ag1_key_lifetime_receiver_waits_for_the_tail_beyond_its_window)
{
    exercise_ag1_tail_beyond_window(false);
}

TEST(ag1_key_lifetime_receiver_ends_when_the_group_discards_the_final_position)
{
    exercise_ag1_tail_beyond_window(true);
}

TEST(ag1_post_m3_km_wait_is_capped_separately)
{
    const KeyLifetimeSeam seam;
    const int long_timeout_ms = 30'000;
    // Cap per-IP pending setups to 1 so caller 2 must wait for caller 1's
    // separate ~3 s post-M3 KM cap to abort caller 1's setup rather than
    // entering a second parallel slot immediately.
    LiveAg1Listener listener(long_timeout_ms, 1);
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.ticket_lifetime_ns = 30'000'000'000ULL;
    }

    // Grab caller 1's protocol socket ID so the listener send hook drops only
    // KM packets destined to caller 1 after M3 succeeds.
    std::uint32_t stalled_peer_id = 0;
    {
        const auto caller_record =
            compat::SocketRegistry::instance().find(listener.sockets.caller);
        REQUIRE(caller_record);
        std::lock_guard lock(caller_record->mutex);
        stalled_peer_id = caller_record->protocol_socket_id;
    }

    struct KmDropHook {
        std::shared_ptr<compat::DatagramChannel> channel;
        std::uint32_t target_id = 0;
        std::atomic<bool> km_seen {false};

        KmDropHook(SRTSOCKET listener_socket, std::uint32_t id)
            : target_id(id)
        {
            const auto record =
                compat::SocketRegistry::instance().find(listener_socket);
            REQUIRE(record);
            {
                std::lock_guard lock(record->mutex);
                channel = record->channel;
            }
            REQUIRE(channel);
            channel->set_send_hook_for_testing(send, this);
        }
        ~KmDropHook()
        {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }
        static UdpIoResult send(std::span<const std::byte> bytes,
            IpEndpoint peer, void* opaque) noexcept
        {
            auto& hook = *static_cast<KmDropHook*>(opaque);
            const auto decoded = decode_packet(bytes);
            if (decoded && decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type == ControlType::user_defined
                && decoded.packet.control.destination_socket_id
                    == hook.target_id) {
                hook.km_seen.store(true, std::memory_order_release);
                return {.bytes_transferred = bytes.size()};
            }
            return hook.channel->socket.send_to(bytes, peer);
        }
    };
    KmDropHook hook(listener.sockets.listener, stalled_peer_id);

    // Start caller 1 nonblocking; it completes M1-M3 and then stalls in KM.
    const int nonblocking = 0;
    const int key_length = 32;
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_SNDSYN,
                   &nonblocking, sizeof(nonblocking)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_RCVSYN,
                   &nonblocking, sizeof(nonblocking)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_CONNTIMEO,
                   &long_timeout_ms, sizeof(long_timeout_ms)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_PBKEYLEN,
                   &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    const Fa2Binding binding {};
    const pa::Ag1Binding selected {binding.context, {}, binding.caller_group,
        binding.listener_group, binding.slot};
    REQUIRE(compat::ag1::configure_live_caller(
        listener.sockets.caller, selected, true));
    REQUIRE_EQ(srt_connect(listener.sockets.caller,
                   reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                   sizeof(listener.sockets.address)),
        0);

    // Wait for listener to verify M3 and emit its first KM packet.
    REQUIRE(lifetime_wait(
        [&] {
            return hook.km_seen.load(std::memory_order_acquire);
        },
        std::chrono::milliseconds(1500)));
    const auto km_started = std::chrono::steady_clock::now();

    // A second genuine caller must be admitted once the separate ~3 s KM cap
    // aborts caller 1's setup, long before the 30 s ticket deadline.
    listener.sockets.child = srt_create_socket();
    REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(listener.sockets.child, true);
    const int caller2_timeout_ms = 6000;
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_CONNTIMEO,
                   &caller2_timeout_ms, sizeof(caller2_timeout_ms)),
        0);
    auto second =
        connect_lifetime_member(listener, listener.sockets.child, true, {});
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - km_started)
            .count();
    REQUIRE(elapsed_ms >= 2500);
    REQUIRE(elapsed_ms < 6000);

    const auto group = second.snapshot.listener_group_socket;
    REQUIRE_EQ(lifetime_send(second.caller, 3), 3U);
    REQUIRE_EQ(lifetime_receive(listener, group, std::chrono::milliseconds(600))
                   .size(),
        3U);
    (void)srt_close(group);
}

TEST(ag1_concurrent_listener_setups_admit_in_parallel)
{
    const KeyLifetimeSeam seam;
    const int long_timeout_ms = 30'000;
    // Default per-IP pending setup limit is 2: a stalled AG1 caller in slot 1
    // must not delay a second genuine AG1 CREATE caller entering slot 2.
    LiveAg1Listener listener(long_timeout_ms);
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.ticket_lifetime_ns = 30'000'000'000ULL;
    }

    std::uint32_t stalled_peer_id = 0;
    {
        const auto caller_record =
            compat::SocketRegistry::instance().find(listener.sockets.caller);
        REQUIRE(caller_record);
        std::lock_guard lock(caller_record->mutex);
        stalled_peer_id = caller_record->protocol_socket_id;
    }

    struct KmDropHook {
        std::shared_ptr<compat::DatagramChannel> channel;
        std::uint32_t target_id = 0;
        std::atomic<bool> km_seen {false};

        KmDropHook(SRTSOCKET listener_socket, std::uint32_t id)
            : target_id(id)
        {
            const auto record =
                compat::SocketRegistry::instance().find(listener_socket);
            REQUIRE(record);
            {
                std::lock_guard lock(record->mutex);
                channel = record->channel;
            }
            REQUIRE(channel);
            channel->set_send_hook_for_testing(send, this);
        }
        ~KmDropHook()
        {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }
        static UdpIoResult send(std::span<const std::byte> bytes,
            IpEndpoint peer, void* opaque) noexcept
        {
            auto& hook = *static_cast<KmDropHook*>(opaque);
            const auto decoded = decode_packet(bytes);
            if (decoded && decoded.packet.kind == PacketKind::control
                && decoded.packet.control.destination_socket_id
                    == hook.target_id
                && decoded.packet.control.type == ControlType::user_defined
                && (decoded.packet.control.subtype == 0x7f03U
                    || decoded.packet.control.subtype == 0x7f04U)) {
                hook.km_seen.store(true, std::memory_order_release);
                return {.bytes_transferred = bytes.size()};
            }
            return hook.channel->socket.send_to(bytes, peer);
        }
    };
    KmDropHook hook(listener.sockets.listener, stalled_peer_id);

    const int nonblocking = 0;
    const int key_length = 32;
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_SNDSYN,
                   &nonblocking, sizeof(nonblocking)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_RCVSYN,
                   &nonblocking, sizeof(nonblocking)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_CONNTIMEO,
                   &long_timeout_ms, sizeof(long_timeout_ms)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_PBKEYLEN,
                   &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.caller, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    const Fa2Binding binding {};
    const pa::Ag1Binding selected {binding.context, {}, binding.caller_group,
        binding.listener_group, binding.slot};
    REQUIRE(compat::ag1::configure_live_caller(
        listener.sockets.caller, selected, true));
    REQUIRE_EQ(srt_connect(listener.sockets.caller,
                   reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                   sizeof(listener.sockets.address)),
        0);

    REQUIRE(lifetime_wait(
        [&] {
            return hook.km_seen.load(std::memory_order_acquire);
        },
        std::chrono::milliseconds(1500)));
    const auto started = std::chrono::steady_clock::now();

    listener.sockets.child = srt_create_socket();
    REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(listener.sockets.child, true);
    auto second =
        connect_lifetime_member(listener, listener.sockets.child, true, {});
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started)
            .count();
    // Caller 2 enters slot 2 in parallel without waiting for caller 1's ~3 s
    // post-M3 KM cap.
    REQUIRE(elapsed_ms < 1500);

    const auto group = second.snapshot.listener_group_socket;
    REQUIRE_EQ(lifetime_send(second.caller, 3), 3U);
    REQUIRE_EQ(lifetime_receive(listener, group, std::chrono::milliseconds(600))
                   .size(),
        3U);
    (void)srt_close(group);
}

TEST(ag1_domain_separation_rejects_cross_profile_proofs_keys_and_macs)
{
    auto& provider = default_crypto_provider();

    // 1. Signing contexts: AG1 and ordinary PEERAUTH must not cross-verify
    //    even on the exact same key and transcript hash.
    pa::Digest hash {};
    for (std::size_t i = 0; i < hash.size(); ++i)
        hash[i] = std::byte(0x40U + i);

    const auto make_signed = [&](std::string_view context,
                                 std::array<std::byte, 160>& buffer) {
        std::fill_n(buffer.begin(), 64, std::byte {0x20});
        for (std::size_t i = 0; i < context.size(); ++i)
            buffer[64 + i] = std::byte(static_cast<unsigned char>(context[i]));
        buffer[64 + context.size()] = std::byte {};
        std::copy(
            hash.begin(), hash.end(), buffer.data() + 65 + context.size());
        return std::span {buffer}.first(65 + context.size() + hash.size());
    };

    std::unique_ptr<P256Key> identity;
    REQUIRE_EQ(provider.import_p256_key(scalar(1), identity), Error::none);
    std::array<std::byte, 64> pub {};
    REQUIRE_EQ(identity->public_key(pub), Error::none);

    for (const bool caller : {false, true}) {
        const std::string_view ord_ctx = caller
            ? "Robotweax SRT peer authentication 1, caller"
            : "Robotweax SRT peer authentication 1, listener";
        const std::string_view ag1_ctx = caller
            ? "Robotweax SRT AG1 peer authentication 1, caller"
            : "Robotweax SRT AG1 peer authentication 1, listener";
        std::array<std::byte, 160> ord_msg {}, ag1_msg {};
        const auto ord_span = make_signed(ord_ctx, ord_msg);
        const auto ag1_span = make_signed(ag1_ctx, ag1_msg);

        std::array<std::byte, 64> ord_sig {}, ag1_sig {};
        REQUIRE_EQ(identity->sign_sha256(ord_span, ord_sig), Error::none);
        REQUIRE_EQ(identity->sign_sha256(ag1_span, ag1_sig), Error::none);
        REQUIRE_EQ(
            provider.verify_p256_sha256(pub, ord_span, ord_sig), Error::none);
        REQUIRE_EQ(
            provider.verify_p256_sha256(pub, ag1_span, ag1_sig), Error::none);
        REQUIRE(
            provider.verify_p256_sha256(pub, ord_span, ag1_sig) != Error::none);
        REQUIRE(
            provider.verify_p256_sha256(pub, ag1_span, ord_sig) != Error::none);
    }

    // 2. KeySchedule (HKDF-Expand + PBKDF2 salt): same inputs must derive
    //    distinct confirmation tags, session keys, and wrapping keys.
    pa::Digest shared {}, caller_nonce {}, listener_nonce {}, caller_hash {};
    for (std::size_t i = 0; i < 32U; ++i) {
        shared[i] = std::byte(0x10U + i);
        caller_nonce[i] = std::byte(0x20U + i);
        listener_nonce[i] = std::byte(0x30U + i);
        caller_hash[i] = std::byte(0x50U + i);
    }
    const auto passphrase = std::as_bytes(std::span {"shared-test-pass", 16});
    std::array<std::byte, 64> fake_sig {};
    fake_sig[0] = std::byte {1};

    pa::KeySchedule ord_sched(provider, false);
    pa::KeySchedule ag1_sched(provider, true);
    REQUIRE_EQ(ord_sched.start(shared, hash), Error::none);
    REQUIRE_EQ(ag1_sched.start(shared, hash), Error::none);

    pa::Digest ord_ltag {}, ag1_ltag {};
    REQUIRE_EQ(
        ord_sched.listener_confirmation(fake_sig, ord_ltag), Error::none);
    REQUIRE_EQ(
        ag1_sched.listener_confirmation(fake_sig, ag1_ltag), Error::none);
    REQUIRE(!std::ranges::equal(ord_ltag, ag1_ltag));

    REQUIRE_EQ(ord_sched.derive_authenticated_keys(
                   passphrase, caller_nonce, listener_nonce, caller_hash, 32),
        Error::none);
    REQUIRE_EQ(ag1_sched.derive_authenticated_keys(
                   passphrase, caller_nonce, listener_nonce, caller_hash, 32),
        Error::none);

    pa::Digest ord_ctag {}, ag1_ctag {};
    REQUIRE_EQ(ord_sched.caller_confirmation(fake_sig, ord_ctag), Error::none);
    REQUIRE_EQ(ag1_sched.caller_confirmation(fake_sig, ag1_ctag), Error::none);
    REQUIRE(!std::ranges::equal(ord_ctag, ag1_ctag));
    REQUIRE(
        !std::ranges::equal(ord_sched.session_key(), ag1_sched.session_key()));
    REQUIRE(!std::ranges::equal(
        ord_sched.wrapping_key(true), ag1_sched.wrapping_key(true)));
    REQUIRE(!std::ranges::equal(
        ord_sched.wrapping_key(false), ag1_sched.wrapping_key(false)));

    // 3. Runtime KM & FEC MAC headers: an AG1 envelope or FEC packet must not
    //    verify under ordinary PEERAUTH and the reverse.
    LiveAg1Listener listener;
    auto member =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    std::shared_ptr<CryptoSession> ag1_crypto;
    {
        const auto record =
            compat::SocketRegistry::instance().find(member.caller);
        REQUIRE(record);
        std::lock_guard lock(record->mutex);
        ag1_crypto = record->crypto;
    }
    REQUIRE(ag1_crypto && ag1_crypto->session_authentication());

    std::array<std::byte, 16> km_payload {};
    km_payload[0] = std::byte {0x5a};
    std::array<std::byte, 128> ag1_km_env {};
    std::size_t ag1_km_written = 0;
    REQUIRE_EQ(ag1_crypto->session_authentication()->seal(
                   true, km_payload, ag1_km_env, ag1_km_written),
        Error::none);

    PublicPeerSockets ord_sockets;
    ord_sockets.listen();
    REQUIRE_EQ(ord_sockets.connect(), 0);
    ord_sockets.child = srt_accept(ord_sockets.listener, nullptr, nullptr);
    REQUIRE(ord_sockets.child != SRT_INVALID_SOCK);
    std::shared_ptr<CryptoSession> ord_listener_crypto;
    std::shared_ptr<CryptoSession> ord_caller_crypto;
    {
        const auto lrec =
            compat::SocketRegistry::instance().find(ord_sockets.child);
        REQUIRE(lrec);
        std::lock_guard lock(lrec->mutex);
        ord_listener_crypto = lrec->crypto;
    }
    {
        const auto crec =
            compat::SocketRegistry::instance().find(ord_sockets.caller);
        REQUIRE(crec);
        std::lock_guard lock(crec->mutex);
        ord_caller_crypto = crec->crypto;
    }
    REQUIRE(
        ord_listener_crypto && ord_listener_crypto->session_authentication());
    REQUIRE(ord_caller_crypto && ord_caller_crypto->session_authentication());

    std::array<std::byte, 128> ord_km_env {};
    std::size_t ord_km_written = 0;
    REQUIRE_EQ(ord_caller_crypto->session_authentication()->seal(
                   true, km_payload, ord_km_env, ord_km_written),
        Error::none);

    std::span<const std::byte> opened;
    REQUIRE(!ord_listener_crypto->session_authentication()->open(
        true, std::span {ag1_km_env}.first(ag1_km_written), opened));
    REQUIRE(!ag1_crypto->session_authentication()->open(
        true, std::span {ord_km_env}.first(ord_km_written), opened));

    DataHeader fec_header {};
    fec_header.sequence = SequenceNumber {100U};
    fec_header.message_number = 0U;
    std::array<std::byte, 16> parity {};
    parity[0] = std::byte {0xa5};
    std::array<std::byte, 128> ag1_fec {}, ord_fec {};
    std::size_t ag1_fec_len = 0, ord_fec_len = 0;
    REQUIRE_EQ(ag1_crypto->session_authentication()->seal_fec(
                   fec_header, parity, ag1_fec, ag1_fec_len),
        Error::none);
    REQUIRE_EQ(ord_caller_crypto->session_authentication()->seal_fec(
                   fec_header, parity, ord_fec, ord_fec_len),
        Error::none);
    REQUIRE(!ord_listener_crypto->session_authentication()->open_fec(
        fec_header, std::span {ag1_fec}.first(ag1_fec_len), opened));
    REQUIRE(!ag1_crypto->session_authentication()->open_fec(
        fec_header, std::span {ord_fec}.first(ord_fec_len), opened));

    (void)srt_close(member.snapshot.listener_group_socket);
}

TEST(ag1_join_sequence_window_follows_receive_capacity)
{
    const KeyLifetimeSeam seam;
    LiveAg1Listener listener;
    auto first =
        connect_lifetime_member(listener, listener.sockets.caller, true, {});
    const auto group = first.snapshot.listener_group_socket;
    std::uint32_t first_isn = 0;
    {
        const auto record =
            compat::SocketRegistry::instance().find(first.caller);
        REQUIRE(record);
        std::lock_guard lock(record->mutex);
        first_isn = record->connection_initial_sequence;
    }

    const auto binding = live_join_binding(first.snapshot);
    {
        std::lock_guard lock(listener.selection_mutex);
        listener.create = false;
        listener.binding = binding;
    }
    const pa::Ag1Binding selected {binding.context, binding.incarnation,
        binding.caller_group, binding.listener_group, binding.slot};
    const int key_length = 32;

    // Default receive buffer capacity is 8192 packets: a JOIN at +9000 lies
    // outside the capacity bound and must be refused.
    const std::uint32_t outside_isn = (first_isn + 9000U) & 0x7fff'ffffU;
    const SRTSOCKET outside_join = srt_create_socket();
    REQUIRE(outside_join != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(outside_join, true);
    REQUIRE_EQ(srt_setsockflag(outside_join, SRTO_PBKEYLEN, &key_length,
                   sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(outside_join, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    REQUIRE(compat::ag1::configure_live_caller(
        outside_join, selected, false, outside_isn));
    (void)srt_connect(outside_join,
        reinterpret_cast<const sockaddr*>(&listener.sockets.address),
        sizeof(listener.sockets.address));

    pollfd event {listener.poll_fd, POLLIN, 0};
    REQUIRE_EQ(::poll(&event, 1, 250), 0);
    listener.require_empty();
    (void)srt_close(outside_join);

    // CREATE member keeps delivering normally.
    REQUIRE_EQ(lifetime_send(first.caller, 3), 3U);
    REQUIRE_EQ(lifetime_receive(listener, group, std::chrono::milliseconds(600))
                   .size(),
        3U);

    // A JOIN at +5000 (above the old fixed 4096, but inside the 8192-packet
    // receive capacity) must be accepted and commit cleanly.
    const std::uint32_t inside_isn = (first_isn + 5000U) & 0x7fff'ffffU;
    listener.sockets.child = srt_create_socket();
    REQUIRE(listener.sockets.child != SRT_INVALID_SOCK);
    PublicPeerSockets::configure(listener.sockets.child, true);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_PBKEYLEN,
                   &key_length, sizeof(key_length)),
        0);
    REQUIRE_EQ(srt_setsockflag(listener.sockets.child, SRTO_STREAMID,
                   child_ag1_channel.data(), child_ag1_channel.size()),
        0);
    REQUIRE(compat::ag1::configure_live_caller(
        listener.sockets.child, selected, false, inside_isn));
    REQUIRE_EQ(srt_connect(listener.sockets.child,
                   reinterpret_cast<const sockaddr*>(&listener.sockets.address),
                   sizeof(listener.sockets.address)),
        0);
    REQUIRE_EQ(::poll(&event, 1, 1000), 1);
    robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
    robotweax_srt_private_ag1_snapshot_v1 join_snapshot {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(listener.watch,
                   &handle, &join_snapshot, sizeof(join_snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    PreparedHandle join_prepared {
        handle, &robotweax_srt_private_ag1_release_v1};
    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(join_prepared.get()),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    (void)srt_close(group);
}
#endif
#endif

TEST(ag1_child_profile_matching_ordinary_channel)
{
    g2_ag1_p1_ordinary_byte_identity();
    Ag1ChildListener fixture;
    fixture.ordinary_caller(child_ordinary_channel);
    REQUIRE_EQ(fixture.sockets.connect(), 0);
    fixture.sockets.child =
        srt_accept(fixture.sockets.listener, nullptr, nullptr);
    REQUIRE(fixture.sockets.child != SRT_INVALID_SOCK);
    REQUIRE_EQ(fixture.chosen.load(), 1U);
    REQUIRE(fixture.stable_selection.load());
}

TEST(ag1_child_profile_matching_ag1_channel)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.bind();
    caller.send(caller.offer);
    const auto response = caller.response();
    REQUIRE_EQ(fixture.chosen.load(), 2U);
    REQUIRE(fixture.stable_selection.load());
    caller.require_m2_binding(response);
    caller.confirm(response);
    fixture.require_private_proof();
}

TEST(ag1_child_profile_ag1_caller_on_ordinary_channel)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.set_stream(caller.offer, child_ordinary_channel);
    caller.bind();
    caller.send(caller.offer);
    caller.require_refusal();
    REQUIRE_EQ(fixture.chosen.load(), 1U);
    fixture.require_no_proof();
}

TEST(ag1_child_profile_ordinary_caller_on_ag1_channel)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address, false);
    caller.bind();
    caller.send(caller.offer);
    caller.require_refusal();
    REQUIRE_EQ(fixture.chosen.load(), 2U);
    fixture.require_no_proof();
}

TEST(ag1_child_profile_stream_id_changed_in_transit)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.bind();
    auto changed = caller.offer;
    caller.set_stream(changed, child_ordinary_channel);
    caller.send(changed);
    caller.require_refusal();
    REQUIRE_EQ(fixture.chosen.load(), 1U);
    fixture.require_no_proof();
}

TEST(ag1_child_profile_unknown_stream_id)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.set_stream(caller.offer, child_unknown_channel);
    caller.bind();
    caller.send(caller.offer);
    caller.require_refusal();
    REQUIRE_EQ(fixture.chosen.load(), 3U);
    fixture.require_no_proof();
    std::lock_guard lock(fixture.child->mutex);
    REQUIRE(!fixture.child->selected_child_profile);
}

TEST(ag1_child_profile_callback_success_without_profile_refused)
{
    Ag1ChildListener fixture(true, true);
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.set_stream(caller.offer, child_unknown_channel);
    caller.bind();
    caller.send(caller.offer);
    caller.require_refusal();
    REQUIRE_EQ(fixture.chosen.load(), 3U);
    REQUIRE(fixture.installed_credentials_without_profile.load());
    fixture.require_no_proof();
    std::lock_guard lock(fixture.child->mutex);
    REQUIRE(!fixture.child->selected_child_profile);
}

TEST(ag1_child_profile_private_listener_without_callback_refused)
{
    Ag1ChildListener fixture(false);
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.bind();
    caller.send(caller.offer);
    REQUIRE(!caller.udp.wait_readable(500).ready);
    const int asynchronous = 0;
    REQUIRE_EQ(srt_setsockflag(fixture.sockets.listener, SRTO_RCVSYN,
                   &asynchronous, sizeof(asynchronous)),
        0);
    fixture.sockets.child =
        srt_accept(fixture.sockets.listener, nullptr, nullptr);
    REQUIRE_EQ(fixture.sockets.child, SRT_INVALID_SOCK);
}

TEST(ag1_child_profile_noncanonical_stream_id)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.bind();
    auto changed = caller.offer;
    const auto stream = caller.stream_record(changed);
    // The last logical word is "f", NUL, NUL, NUL. Change the final pad
    // byte, which is first on the wire in the reversed four-byte word.
    stream[stream.size() - 4] = std::byte {'x'};
    const auto decoded = decode_extension(stream);
    REQUIRE(decoded);
    const auto name = decode_extension_text(decoded.extension);
    REQUIRE(name);
    REQUIRE_EQ(name.view(), child_ag1_channel);
    caller.send(changed);
    caller.require_refusal();
    REQUIRE_EQ(fixture.chosen.load(), 2U);
    fixture.require_no_proof(true);
}

TEST(ag1_child_profile_stream_id_changed_to_other_ag1_channel)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.bind();
    auto changed = caller.offer;
    caller.set_stream(changed, child_other_ag1_channel);
    caller.send(changed);
    const auto response = caller.response();
    REQUIRE_EQ(fixture.chosen.load(), 4U);
    REQUIRE_EQ(response.stream_id.view(), child_other_ag1_channel);
    REQUIRE_EQ(response.group_membership.group_id, child_other_listener_group);
    pa::Record unused;
    REQUIRE_EQ(caller.proof.prepare_confirmation(
                   response.peer_authentication_payload.view(), unused),
        Error::invalid_extension);
    REQUIRE(caller.proof.failed());
    REQUIRE_EQ(caller.provider.signatures, 0U);
    fixture.require_no_proof(true);
}

TEST(ag1_child_profile_later_m1_cannot_replace)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.bind();
    fixture.continue_callback.store(false);
    caller.send(caller.offer);
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(700);
    while (
        !fixture.waiting.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    REQUIRE(fixture.waiting.load());
    auto changed = caller.offer;
    // The last record is PEERAUTH, with nonce at content offset 8.
    changed[changed.size() - pa::content_size(pa::Message::offer) + 8] ^=
        std::byte {1};
    caller.send(changed);
    fixture.continue_callback.store(true);
    const auto first = caller.response();
    caller.require_m2_binding(first);
    caller.send(changed, first.packet.socket_id);
    caller.send(caller.offer, first.packet.socket_id);
    const auto replay = caller.response();
    REQUIRE(std::ranges::equal(replay.peer_authentication_payload.view(),
        first.peer_authentication_payload.view()));
    caller.confirm(first);
    fixture.require_private_proof(true);
}

TEST(ag1_child_profile_ag1_record_group_type)
{
    Ag1ChildListener fixture;
    Ag1ChildCaller caller(fixture.sockets.address);
    caller.bind();
    auto changed = caller.offer;
    const auto ag1_content = fa2_prefix(Fa2Phase::offer, {}).size() - 80;
    changed[ag1_content + 4] = std::byte {1};
    caller.send(changed);
    caller.require_refusal();
    REQUIRE_EQ(fixture.chosen.load(), 2U);
    fixture.require_no_proof(true);
}
#endif // ROBOTWEAX_SRT_PRIVATE_AG1_P1

TEST(peer_auth_kmreq_long_horizon_replay_preserves_key_and_data)
{
    const peer_auth_test::ScopedMinimumRefreshRateOverride refresh_override {8};
    PublicPeerSockets sockets;
    for (const auto s : {sockets.listener, sockets.caller}) {
        const std::int32_t timeout_ms = 3000;
        const std::int32_t refresh = 8;
        const std::int32_t preannounce = 2;
        const std::int32_t latency = 0;
        REQUIRE_EQ(
            srt_setsockflag(s, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(s, SRTO_SNDTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(s, SRTO_RCVTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(s, SRTO_LATENCY, &latency, sizeof(latency)), 0);
        REQUIRE_EQ(
            srt_setsockflag(s, SRTO_KMREFRESHRATE, &refresh, sizeof(refresh)),
            0);
        REQUIRE_EQ(srt_setsockflag(s, SRTO_KMPREANNOUNCE, &preannounce,
                       sizeof(preannounce)),
            0);
    }
    sockets.listen();
    std::thread accept_thread([&] {
        sockets.child = srt_accept(sockets.listener, nullptr, nullptr);
    });
    REQUIRE_EQ(sockets.connect(), 0);
    accept_thread.join();
    REQUIRE(sockets.child != SRT_INVALID_SOCK);

    struct Captured {
        std::vector<std::byte> bytes;
        IpEndpoint peer {};
    };
    struct WireHook {
        std::shared_ptr<compat::DatagramChannel> channel;
        mutable std::mutex mutex;
        std::vector<Captured> kmreqs;
        std::vector<Captured> kmrsps;

        static UdpIoResult on_send(std::span<const std::byte> datagram,
            IpEndpoint destination, void* context) noexcept
        {
            auto* self = static_cast<WireHook*>(context);
            const auto control = inspect_control_packet(datagram);
            if (control.has_value()
                && control->control.type == ControlType::user_defined) {
                const auto sub = control->control.subtype;
                if (sub == authenticated_key_request_subtype
                    || sub == authenticated_key_response_subtype) {
                    std::lock_guard lock(self->mutex);
                    auto& list = sub == authenticated_key_request_subtype
                        ? self->kmreqs
                        : self->kmrsps;
                    std::vector<std::byte> copy(
                        datagram.begin(), datagram.end());
                    if (list.empty() || list.back().bytes != copy) {
                        list.push_back(Captured {
                            .bytes = std::move(copy), .peer = destination});
                    }
                }
            }
            return self->channel->socket.send_to(datagram, destination);
        }

        void detach()
        {
            if (channel != nullptr) {
                channel->set_send_hook_for_testing(nullptr, nullptr);
                channel.reset();
            }
        }
        ~WireHook()
        {
            detach();
        }
    };

    const auto channel_of = [](SRTSOCKET s) {
        const auto record = compat::SocketRegistry::instance().find(s);
        REQUIRE(record != nullptr);
        std::lock_guard lock(record->mutex);
        REQUIRE(record->channel != nullptr);
        return record->channel;
    };

    WireHook caller_hook {.channel = channel_of(sockets.caller)};
    WireHook listener_hook {.channel = channel_of(sockets.child)};
    caller_hook.channel->set_send_hook_for_testing(
        WireHook::on_send, &caller_hook);
    listener_hook.channel->set_send_hook_for_testing(
        WireHook::on_send, &listener_hook);

    std::uint32_t seq = 1;
    const auto send_recv_batch = [&](int count) {
        std::array<char, 1500> received {};
        for (int i = 0; i < count; ++i) {
            std::array<char, 64> payload {};
            const auto id = seq++;
            std::memcpy(payload.data(), &id, sizeof(id));
            for (std::size_t k = sizeof(id); k < payload.size(); ++k) {
                payload[k] = static_cast<char>((id + k) & 0xffU);
            }
            REQUIRE_EQ(srt_sendmsg(sockets.caller, payload.data(),
                           static_cast<int>(payload.size()), -1, 1),
                static_cast<int>(payload.size()));
            REQUIRE_EQ(srt_recvmsg(sockets.child, received.data(),
                           static_cast<int>(received.size())),
                static_cast<int>(payload.size()));
            REQUIRE_EQ(
                std::memcmp(received.data(), payload.data(), payload.size()),
                0);
        }
    };

    // Drive >= 40 live key rotations over loopback UDP.
    for (int round = 0; round < 42; ++round) {
        send_recv_batch(8);
    }

    Captured stale_req {};
    Captured stale_rsp {};
    std::size_t rotations_before = 0;
    {
        std::lock_guard l1(caller_hook.mutex);
        std::lock_guard l2(listener_hook.mutex);
        REQUIRE(caller_hook.kmreqs.size() >= 38U);
        REQUIRE(listener_hook.kmrsps.size() >= 38U);
        stale_req = caller_hook.kmreqs.front();
        stale_rsp = listener_hook.kmrsps.front();
        rotations_before = caller_hook.kmreqs.size();
    }

    // Re-inject rotation-1 0x7f03 and 0x7f04 over UDP multiple times.
    for (int i = 0; i < 3; ++i) {
        REQUIRE_EQ(
            caller_hook.channel->socket.send_to(stale_req.bytes, stale_req.peer)
                .error,
            Error::none);
        REQUIRE_EQ(listener_hook.channel->socket
                       .send_to(stale_rsp.bytes, stale_rsp.peer)
                       .error,
            Error::none);
    }

    // Verify uninterrupted byte-exact DATA and subsequent rotations.
    for (int round = 0; round < 6; ++round) {
        send_recv_batch(8);
    }
    {
        std::lock_guard l1(caller_hook.mutex);
        REQUIRE(caller_hook.kmreqs.size() >= rotations_before + 4U);
    }
    SRT_TRACEBSTATS stats {};
    REQUIRE_EQ(srt_bstats(sockets.child, &stats, 0), 0);
    REQUIRE_EQ(stats.pktRcvUndecryptTotal, 0);

    caller_hook.detach();
    listener_hook.detach();
}

namespace {

struct InMemoryWireCapture {
    struct Packet {
        std::vector<std::byte> bytes;
        IpEndpoint peer {};
    };
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<Packet> packets;

    static UdpIoResult on_send(std::span<const std::byte> datagram,
        IpEndpoint peer, void* ctx) noexcept
    {
        auto* self = static_cast<InMemoryWireCapture*>(ctx);
        {
            std::lock_guard lock(self->mutex);
            self->packets.push_back(Packet {
                .bytes =
                    std::vector<std::byte>(datagram.begin(), datagram.end()),
                .peer = peer,
            });
        }
        self->cv.notify_all();
        return {.bytes_transferred = datagram.size()};
    }

    bool wait_for_peer(IpEndpoint peer, std::size_t& cursor,
        std::vector<std::byte>& out, std::chrono::milliseconds timeout)
    {
        std::unique_lock lock(mutex);
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            while (cursor < packets.size()) {
                const auto& pkt = packets[cursor++];
                if (pkt.peer == peer) {
                    out = pkt.bytes;
                    return true;
                }
            }
            if (cv.wait_until(lock, deadline) == std::cv_status::timeout) {
                return false;
            }
        }
    }

    std::size_t bytes_sent_to(IpEndpoint peer)
    {
        std::lock_guard lock(mutex);
        std::size_t total = 0U;
        for (const auto& pkt : packets) {
            if (pkt.peer == peer) {
                total += pkt.bytes.size();
            }
        }
        return total;
    }

    std::size_t packet_count()
    {
        std::lock_guard lock(mutex);
        return packets.size();
    }

    std::size_t count_sent_to(IpEndpoint peer)
    {
        std::lock_guard lock(mutex);
        std::size_t count = 0U;
        for (const auto& pkt : packets) {
            if (pkt.peer == peer) {
                ++count;
            }
        }
        return count;
    }
};

struct InMemoryPeerAuthListener {
    struct RuntimeCleanup {
        RuntimeCleanup()
        {
            REQUIRE_EQ(srt_startup(), 0);
        }
        ~RuntimeCleanup()
        {
            (void)srt_cleanup();
        }
    } runtime_cleanup;

    SRTSOCKET listener = SRT_INVALID_SOCK;
    std::vector<SRTSOCKET> accepted_children;
    std::shared_ptr<compat::DatagramChannel> channel;
    InMemoryWireCapture wire;

    explicit InMemoryPeerAuthListener(int conntimeo_ms = 6000,
        std::int32_t max_per_ip = 2, bool require_peerauth_on_listener = true,
        srt_listen_callback_fn* callback = nullptr,
        void* callback_opaque = nullptr)
    {
        (void)public_key(1);
        listener = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK);

        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_CONNTIMEO, &conntimeo_ms,
                       sizeof(conntimeo_ms)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP,
                &max_per_ip, sizeof(max_per_ip)),
            0);

        if (require_peerauth_on_listener) {
            constexpr std::string_view pw = "packet adapter test passphrase";
            const int gcm = 2;
            const int key_len = 16;
            const int enabled = 1;
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_PASSPHRASE, pw.data(),
                           static_cast<int>(pw.size())),
                0);
            REQUIRE_EQ(
                srt_setsockflag(listener, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           listener, SRTO_PBKEYLEN, &key_len, sizeof(key_len)),
                0);
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &enabled, sizeof(enabled)),
                0);
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                           scalar(2).data(), 32),
                0);
            REQUIRE_EQ(
                srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                    public_key(1).data(), 64),
                0);
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                           &enabled, sizeof(enabled)),
                0);
        }

        if (callback != nullptr) {
            REQUIRE_EQ(
                srt_listen_callback(listener, callback, callback_opaque), 0);
        }

        sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<const sockaddr*>(&addr),
                       sizeof(addr)),
            0);

        const auto record = compat::SocketRegistry::instance().find(listener);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            channel = record->channel;
        }
        REQUIRE(channel != nullptr);
        channel->set_send_hook_for_testing(InMemoryWireCapture::on_send, &wire);

        REQUIRE_EQ(srt_listen(listener, 64), 0);
    }

    ~InMemoryPeerAuthListener()
    {
        for (const SRTSOCKET child : accepted_children) {
            (void)srt_close(child);
        }
        if (listener != SRT_INVALID_SOCK) {
            (void)srt_close(listener);
        }
        if (channel != nullptr) {
            channel->set_send_hook_for_testing(nullptr, nullptr);
        }
    }

    void inject(std::span<const std::byte> datagram, IpEndpoint peer)
    {
        channel->inject_setup_datagram_for_testing(datagram, peer);
    }

    SRTSOCKET wait_accept(std::chrono::milliseconds timeout)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            const SRTSOCKET child = srt_accept(listener, nullptr, nullptr);
            if (child != SRT_INVALID_SOCK) {
                accepted_children.push_back(child);
                return child;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        return SRT_INVALID_SOCK;
    }
};

} // namespace

TEST(peer_auth_in_memory_handshake_and_actor_progress_and_credit_contracts)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;
    (void)public_key(1);

    auto caller_opts = peer_handshake_options(true);
    auto listener_opts = peer_handshake_options(false);
    auto caller_cfg = peer_handshake_configuration(true, caller_opts);
    caller_cfg.local_socket_id = 3101U;
    PeerHandshake caller(caller_cfg, caller_opts);

    const Clock::time_point t0 = Clock::now();
    const Clock::time_point deadline = t0 + 5s;

    auto initial = caller.start(t0, deadline);
    REQUIRE_EQ(initial.size, 1U);
    REQUIRE(!initial.peer_progress);
    REQUIRE(!initial.peer_proof_verified);
    REQUIRE(!initial.duplicate_offer_accepted);

    compat::StatelessListenerHandshakeRouter router({
        .listener_socket_id = 9001U,
        .cookie_secret = {std::byte {0x5a}},
    });
    const IpEndpoint peer = IpEndpoint::loopback(31001);
    const auto decoded_initial =
        decode_handshake_datagram(initial.outgoing[0].view());
    REQUIRE(decoded_initial);
    const auto ind_route = router.route(decoded_initial.message, peer, 11);
    REQUIRE_EQ(ind_route.kind,
        compat::ListenerHandshakeRouteKind::send_induction_response);
    std::array<std::byte, 1500> cookie_wire {};
    const auto encoded_cookie = encode_handshake_datagram(
        ind_route.response, {}, caller_cfg.local_socket_id, cookie_wire);
    REQUIRE(encoded_cookie);

    const auto offer = caller.receive(
        std::span {cookie_wire}.first(encoded_cookie.bytes_written), t0);
    REQUIRE(!offer.failed);
    REQUIRE_EQ(offer.size, 1U);
    const std::size_t m1_wire_size = offer.outgoing[0].size;
    REQUIRE_EQ(m1_wire_size, 220U);

    const auto decoded_m1 = decode_handshake_datagram(offer.outgoing[0].view());
    REQUIRE(decoded_m1);
    const auto conc_route = router.route(decoded_m1.message, peer, 11);
    REQUIRE_EQ(
        conc_route.kind, compat::ListenerHandshakeRouteKind::admit_conclusion);

    compat::ListenerHandshakeAdmission admission {
        .initial =
            {
                .message = conc_route.reconstructed_induction,
                .control = decoded_initial.control,
                .peer = peer,
            },
        .conclusion =
            {
                .message = decoded_m1.message,
                .control = decoded_m1.control,
                .peer = peer,
            },
        .protocol = conc_route.protocol,
        .validated_cookie = conc_route.validated_cookie,
    };
    std::uint32_t approved_cookie = conc_route.validated_cookie;
    const auto cookie_gen = +[](const Handshake&, void* ctx) noexcept {
        return *static_cast<const std::uint32_t*>(ctx);
    };

    // 1. Direct PeerAuthenticationHandshake contract checks.
    {
        auto direct_opts = peer_handshake_options(false);
        auto direct_cfg = peer_handshake_configuration(false, direct_opts);
        direct_cfg.local_socket_id = 9002U;
        direct_cfg.cookie_generator = cookie_gen;
        direct_cfg.cookie_context = &approved_cookie;
        PeerHandshake listener_hs(direct_cfg, direct_opts);

        const auto started =
            listener_hs.start_admitted_listener(admission, t0, deadline);
        REQUIRE(!started.failed);
        REQUIRE_EQ(started.size, 1U);
        REQUIRE(!started.peer_progress);
        REQUIRE(!started.peer_proof_verified);
        REQUIRE(!started.duplicate_offer_accepted);

        // Retry in State::proofs does NOT count as peer_progress.
        const auto retry_proofs = listener_hs.retry(t0 + 250ms);
        REQUIRE(!retry_proofs.failed);
        REQUIRE_EQ(retry_proofs.size, 1U);
        REQUIRE(!retry_proofs.peer_progress);
        REQUIRE(!retry_proofs.peer_proof_verified);
        REQUIRE(!retry_proofs.duplicate_offer_accepted);

        // Byte-identical duplicate M1 credits unauthenticated offer without
        // advancing peer_progress.
        std::array<std::byte, 1500> readdressed_m1 {};
        const auto readdr = encode_peer_authentication_datagram(
            decoded_m1.message.peer_authentication_payload.view(),
            decoded_m1.control.timestamp, direct_cfg.local_socket_id,
            readdressed_m1);
        REQUIRE(readdr);
        const auto dup_m1 = listener_hs.receive(
            std::span {readdressed_m1}.first(readdr.bytes_written), t0 + 300ms);
        REQUIRE(!dup_m1.failed);
        REQUIRE_EQ(dup_m1.size, 1U);
        REQUIRE(!dup_m1.peer_progress);
        REQUIRE(!dup_m1.peer_proof_verified);
        REQUIRE(dup_m1.duplicate_offer_accepted);

        // Mutated M1 neither credits nor advances progress.
        auto mutated_m1 = readdressed_m1;
        mutated_m1[readdr.bytes_written - 1] ^= std::byte {0x01};
        const auto bad_m1 = listener_hs.receive(
            std::span {mutated_m1}.first(readdr.bytes_written), t0 + 350ms);
        REQUIRE(!bad_m1.peer_progress);
        REQUIRE(!bad_m1.peer_proof_verified);
        REQUIRE(!bad_m1.duplicate_offer_accepted);
    }

    // 2. Full ListenerConnectionSetupActor check including out-of-order KMRSP
    //    (result.size == 0 with peer_progress == true).
    REQUIRE_EQ(srt_startup(), 0);
    struct Guard {
        ~Guard()
        {
            (void)srt_cleanup();
        }
    } guard;

    const auto scheduler = compat::acquire_runtime_scheduler();
    REQUIRE(scheduler != nullptr);
    (void)compat::acquire_runtime_work_executor();

    const auto inbox = std::make_shared<compat::DatagramInbox>(16U);
    auto actor_opts = peer_handshake_options(false);
    compat::ListenerConnectionSetupSteps::Configuration step_cfg {};
    step_cfg.hsv5 = peer_handshake_configuration(false, actor_opts);
    step_cfg.hsv5.local_socket_id = 9003U;
    step_cfg.hsv5.timeout_milliseconds = 250U;
    step_cfg.hsv5.cookie_generator = cookie_gen;
    step_cfg.hsv5.cookie_context = &approved_cookie;
    step_cfg.peer_authentication = std::make_shared<PeerHandshake>(
        step_cfg.hsv5, actor_opts, default_crypto_provider(), t0);

    auto actor = std::make_shared<compat::ListenerConnectionSetupActor>(
        scheduler, 9003U, inbox, admission, step_cfg, 1U);
    REQUIRE_EQ(actor->start(deadline),
        compat::ListenerConnectionSetupDispatchStatus::completed);

    // Initial M2 result: peer_progress == false, peer_proof_verified == false.
    auto r0 = actor->wait();
    REQUIRE_EQ(r0.kind, compat::ListenerConnectionSetupActorResultKind::setup);
    REQUIRE_EQ(
        r0.setup.outcome, compat::ListenerConnectionSetupOutcome::running);
    REQUIRE_EQ(r0.peer_datagram_count, 1U);
    REQUIRE(!r0.peer_progress);
    REQUIRE(!r0.peer_proof_verified);
    REQUIRE_EQ(r0.unauthenticated_credit_bytes, 0U);
    REQUIRE(actor->complete_result());

    // Wait for one 250 ms retry tick: peer_progress == false, credit == 0.
    auto r_retry = actor->wait();
    REQUIRE_EQ(
        r_retry.setup.outcome, compat::ListenerConnectionSetupOutcome::running);
    REQUIRE_EQ(r_retry.peer_datagram_count, 1U);
    REQUIRE(!r_retry.peer_progress);
    REQUIRE(!r_retry.peer_proof_verified);
    REQUIRE_EQ(r_retry.unauthenticated_credit_bytes, 0U);
    REQUIRE(actor->complete_result());

    // Push duplicate M1 (addressed to listener discovery ID 0): actor readdresses
    // it and reports unauthenticated_credit_bytes == 220, peer_progress == false.
    REQUIRE(inbox->push(offer.outgoing[0].view(), peer));
    auto r_dup = actor->wait();
    REQUIRE_EQ(
        r_dup.setup.outcome, compat::ListenerConnectionSetupOutcome::running);
    REQUIRE_EQ(r_dup.peer_datagram_count, 1U);
    REQUIRE(!r_dup.peer_progress);
    REQUIRE(!r_dup.peer_proof_verified);
    REQUIRE_EQ(r_dup.unauthenticated_credit_bytes, m1_wire_size);
    REQUIRE(actor->complete_result());

    // Caller receives M2 -> produces M3 (outgoing[0]) and KMREQ (outgoing[1]).
    const auto caller_step =
        caller.receive(r0.peer_datagrams[0].view(), Clock::now());
    REQUIRE(!caller_step.failed);
    REQUIRE_EQ(caller_step.size, 2U);

    // Push valid M3 -> peer_progress == true, peer_proof_verified == true,
    // emits listener's KMREQ.
    REQUIRE(inbox->push(caller_step.outgoing[0].view(), peer));
    auto r_m3 = actor->wait();
    REQUIRE_EQ(
        r_m3.setup.outcome, compat::ListenerConnectionSetupOutcome::running);
    REQUIRE_EQ(r_m3.peer_datagram_count, 1U);
    REQUIRE(r_m3.peer_progress);
    REQUIRE(r_m3.peer_proof_verified);
    REQUIRE_EQ(r_m3.unauthenticated_credit_bytes, 0U);
    REQUIRE(actor->complete_result());

    // Duplicate M3 in State::keys -> peer_progress == false, verified == true.
    REQUIRE(inbox->push(caller_step.outgoing[0].view(), peer));
    auto r_dup_m3 = actor->wait();
    REQUIRE_EQ(r_dup_m3.setup.outcome,
        compat::ListenerConnectionSetupOutcome::running);
    REQUIRE(!r_dup_m3.peer_progress);
    REQUIRE(r_dup_m3.peer_proof_verified);
    REQUIRE(actor->complete_result());

    // Caller receives listener's KMREQ -> emits caller's KMRSP.
    const auto caller_kmrsp =
        caller.receive(r_m3.peer_datagrams[0].view(), Clock::now());
    REQUIRE(!caller_kmrsp.failed);
    REQUIRE_EQ(caller_kmrsp.size, 1U);

    // Deliver caller's KMRSP BEFORE caller's KMREQ: result.size == 0 on
    // PeerAuthenticationHandshake, yet actor publishes peer_progress == true!
    REQUIRE(inbox->push(caller_kmrsp.outgoing[0].view(), peer));
    auto r_kmrsp = actor->wait();
    REQUIRE_EQ(
        r_kmrsp.setup.outcome, compat::ListenerConnectionSetupOutcome::running);
    REQUIRE_EQ(r_kmrsp.peer_datagram_count, 0U);
    REQUIRE(r_kmrsp.peer_progress);
    REQUIRE(r_kmrsp.peer_proof_verified);
    REQUIRE(actor->complete_result());

    // Deliver caller's KMREQ -> completes setup with peer_progress == true!
    REQUIRE(inbox->push(caller_step.outgoing[1].view(), peer));
    auto r_done = actor->wait();
    REQUIRE_EQ(r_done.setup.outcome,
        compat::ListenerConnectionSetupOutcome::connected);
    REQUIRE(r_done.peer_progress);
    REQUIRE(r_done.peer_proof_verified);
    actor->stop();
}

TEST(peer_auth_in_memory_listener_stale_eviction_not_defeated_by_m2_retries)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    // conntimeo = 6000 ms => proof_wait = 3000 ms; per-IP cap = 2.
    InMemoryPeerAuthListener harness(6000, 2);

    const auto open_caller_to_m2 =
        [&](std::uint16_t port, PeerHandshake& caller,
            std::vector<std::byte>& m1_out, std::vector<std::byte>& m2_out,
            std::chrono::milliseconds m2_timeout = 3000ms) -> bool {
        const IpEndpoint peer = IpEndpoint::loopback(port);
        std::size_t cursor = harness.wire.packet_count();
        const auto now = Clock::now();
        const auto init = caller.start(now, now + 8s);
        REQUIRE_EQ(init.size, 1U);
        harness.inject(init.outgoing[0].view(), peer);

        std::vector<std::byte> cookie_pkt;
        if (!harness.wire.wait_for_peer(peer, cursor, cookie_pkt, 3000ms)) {
            return false;
        }
        const auto m1 = caller.receive(cookie_pkt, Clock::now());
        REQUIRE(!m1.failed);
        REQUIRE_EQ(m1.size, 1U);
        m1_out.assign(
            m1.outgoing[0].view().begin(), m1.outgoing[0].view().end());
        harness.inject(m1.outgoing[0].view(), peer);

        return harness.wire.wait_for_peer(peer, cursor, m2_out, m2_timeout);
    };

    auto opts1 = peer_handshake_options(true);
    auto cfg1 = peer_handshake_configuration(true, opts1);
    cfg1.local_socket_id = 4101U;
    PeerHandshake silent1(cfg1, opts1);
    std::vector<std::byte> m1_1, m2_1;
    REQUIRE(open_caller_to_m2(21001, silent1, m1_1, m2_1));
    const auto silent1_admitted_at = Clock::now();

    // Admit silent2 200 ms after silent1 so silent1 is strictly older.
    std::this_thread::sleep_until(silent1_admitted_at + 200ms);

    auto opts2 = peer_handshake_options(true);
    auto cfg2 = peer_handshake_configuration(true, opts2);
    cfg2.local_socket_id = 4102U;
    PeerHandshake silent2(cfg2, opts2);
    std::vector<std::byte> m1_2, m2_2;
    REQUIRE(open_caller_to_m2(21002, silent2, m1_2, m2_2));

    // Immediately (< 1 s), a 3rd claim from 127.0.0.1 hits per-IP cap == 2
    // and is dropped without an M2 response.
    {
        auto opts3 = peer_handshake_options(true);
        auto cfg3 = peer_handshake_configuration(true, opts3);
        cfg3.local_socket_id = 4103U;
        PeerHandshake blocked(cfg3, opts3);
        std::vector<std::byte> m1_3, m2_3;
        REQUIRE(!open_caller_to_m2(21003, blocked, m1_3, m2_3, 250ms));
    }

    // At +600 ms (AFTER silent2 was admitted), inject duplicate M1 + invalid M3
    // + early DATA to silent1 while multiple 250 ms M2 retry ticks also fire.
    // If any of these refreshed silent1's last_progress, silent1 would appear
    // newer than silent2 and stale eviction would evict silent2 instead!
    std::this_thread::sleep_until(silent1_admitted_at + 600ms);
    const auto decoded_m2_1 = decode_handshake_datagram(m2_1);
    REQUIRE(decoded_m2_1);
    const std::uint32_t child1_id = decoded_m2_1.message.packet.socket_id;
    harness.inject(m1_1, IpEndpoint::loopback(21001));

    // Craft an unverified M3 (invalid signature, before confirmation check)
    // addressed to child1_id so silent1 remains active without progress.
    const auto step1 = silent1.receive(m2_1, Clock::now());
    REQUIRE(!step1.failed);
    REQUIRE_EQ(step1.size, 2U);
    {
        std::vector<std::byte> bad_m3(
            step1.outgoing[0].view().begin(), step1.outgoing[0].view().end());
        bad_m3[bad_m3.size() - 40] ^= std::byte {0xff};
        harness.inject(bad_m3, IpEndpoint::loopback(21001));
    }
    // Craft an early DATA packet addressed to child1_id.
    {
        std::array<std::byte, 32> raw_data {};
        const std::array<std::byte, 4> body {
            std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
        MutablePacketView data_pkt {};
        data_pkt.kind = PacketKind::data;
        data_pkt.data.sequence = SequenceNumber {1};
        data_pkt.data.destination_socket_id = child1_id;
        data_pkt.payload = body;
        const auto enc = encode_packet(data_pkt, raw_data);
        REQUIRE(enc);
        harness.inject(std::span {raw_data}.first(enc.bytes_written),
            IpEndpoint::loopback(21001));
    }

    // Sleep until BOTH silent1 (~1250 ms old) and silent2 (~1050 ms old) are
    // over 1 s old, while still well below the 3000 ms proof wait.
    std::this_thread::sleep_until(silent1_admitted_at + 1250ms);
    REQUIRE(Clock::now() - silent1_admitted_at < 2500ms);

    // Honest caller from the SAME /32 source must evict the OLDER entry
    // (silent1) while preserving silent2!
    auto honest_opts = peer_handshake_options(true);
    auto honest_cfg = peer_handshake_configuration(true, honest_opts);
    honest_cfg.local_socket_id = 4104U;
    PeerHandshake honest(honest_cfg, honest_opts);
    const IpEndpoint honest_peer = IpEndpoint::loopback(21004);
    std::vector<std::byte> honest_m1, honest_m2;
    REQUIRE(open_caller_to_m2(21004, honest, honest_m1, honest_m2));

    std::size_t cursor = harness.wire.packet_count();
    const auto honest_m3_km = honest.receive(honest_m2, Clock::now());
    REQUIRE(!honest_m3_km.failed);
    REQUIRE_EQ(honest_m3_km.size, 2U);
    harness.inject(honest_m3_km.outgoing[0].view(), honest_peer);
    harness.inject(honest_m3_km.outgoing[1].view(), honest_peer);

    while (!honest.ready(Clock::now())) {
        std::vector<std::byte> pkt;
        REQUIRE(harness.wire.wait_for_peer(honest_peer, cursor, pkt, 3000ms));
        const auto step = honest.receive(pkt, Clock::now());
        REQUIRE(!step.failed);
        for (std::size_t i = 0; i < step.size; ++i) {
            harness.inject(step.outgoing[i].view(), honest_peer);
        }
    }
    const SRTSOCKET honest_accepted = harness.wait_accept(3000ms);
    REQUIRE(honest_accepted != SRT_INVALID_SOCK);
    REQUIRE(Clock::now() - silent1_admitted_at < 2800ms);

    // 1. Verify silent1 WAS evicted: delivering silent1's valid M3 + KMREQ on
    //    its original child route elicits no reply and no accept.
    {
        const IpEndpoint peer1 = IpEndpoint::loopback(21001);
        std::size_t cursor1 = harness.wire.packet_count();
        harness.inject(step1.outgoing[0].view(), peer1);
        harness.inject(step1.outgoing[1].view(), peer1);
        std::vector<std::byte> unexpected_pkt;
        REQUIRE(
            !harness.wire.wait_for_peer(peer1, cursor1, unexpected_pkt, 200ms));
        REQUIRE_EQ(
            srt_accept(harness.listener, nullptr, nullptr), SRT_INVALID_SOCK);
    }

    // 2. Complete silent2's EXISTING handshake (from m2_2, without sending a
    //    new M1!) to prove stale eviction removed silent1 rather than silent2!
    const IpEndpoint peer2 = IpEndpoint::loopback(21002);
    std::size_t cursor2 = harness.wire.packet_count();
    const auto step2 = silent2.receive(m2_2, Clock::now());
    REQUIRE(!step2.failed);
    REQUIRE_EQ(step2.size, 2U);
    harness.inject(step2.outgoing[0].view(), peer2);
    harness.inject(step2.outgoing[1].view(), peer2);
    while (!silent2.ready(Clock::now())) {
        std::vector<std::byte> pkt;
        REQUIRE(harness.wire.wait_for_peer(peer2, cursor2, pkt, 3000ms));
        const auto next = silent2.receive(pkt, Clock::now());
        REQUIRE(!next.failed);
        for (std::size_t i = 0; i < next.size; ++i) {
            harness.inject(next.outgoing[i].view(), peer2);
        }
    }
    const SRTSOCKET silent2_accepted = harness.wait_accept(3000ms);
    REQUIRE(silent2_accepted != SRT_INVALID_SOCK);
    REQUIRE(silent2_accepted != honest_accepted);
}

TEST(
    peer_auth_in_memory_listener_verified_m3_exempt_from_pre_proof_stale_eviction)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    // conntimeo = 6000 ms => proof_wait = 3000 ms, km_wait = 3000 ms;
    // per-IP cap = 1 so a second caller from 127.0.0.1 can enter only if
    // caller 1 is evicted or retired.
    InMemoryPeerAuthListener harness(6000, 1);

    const IpEndpoint peer1 = IpEndpoint::loopback(24001);
    auto opts1 = peer_handshake_options(true);
    auto cfg1 = peer_handshake_configuration(true, opts1);
    cfg1.local_socket_id = 7101U;
    PeerHandshake caller1(cfg1, opts1);

    std::size_t cursor1 = 0U;
    const auto init1 = caller1.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init1.outgoing[0].view(), peer1);
    std::vector<std::byte> cookie1;
    REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, cookie1, 3000ms));

    const auto offer1 = caller1.receive(cookie1, Clock::now());
    REQUIRE_EQ(offer1.size, 1U);
    harness.inject(offer1.outgoing[0].view(), peer1);

    std::vector<std::byte> m2_1;
    REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, m2_1, 3000ms));

    // Caller 1 sends valid M3 ONLY (withholding KMREQ/KMRSP for > 1 s).
    const auto step1 = caller1.receive(m2_1, Clock::now());
    REQUIRE(!step1.failed);
    REQUIRE_EQ(step1.size, 2U);
    harness.inject(step1.outgoing[0].view(), peer1);

    // Wait for listener's initial KMREQ (confirming M3 verified and
    // peer_proof_verified == true on SetupContext).
    std::vector<std::byte> listener_kmreq;
    REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, listener_kmreq, 3000ms));
    const auto m3_verified_at = Clock::now();

    // Sleep past the 1 s pre-proof stale-eviction age while staying well inside
    // the 3 s post-proof KM wait cap.
    std::this_thread::sleep_until(m3_verified_at + 1150ms);
    REQUIRE(Clock::now() - m3_verified_at < 2500ms);

    // Caller 2 from the same /32 source attempts M1 while the single per-IP
    // slot is held by authenticated Caller 1. Caller 1 MUST NOT be evicted!
    const IpEndpoint peer2 = IpEndpoint::loopback(24002);
    auto opts2 = peer_handshake_options(true);
    auto cfg2 = peer_handshake_configuration(true, opts2);
    cfg2.local_socket_id = 7102U;
    PeerHandshake caller2(cfg2, opts2);

    std::size_t cursor2 = harness.wire.packet_count();
    const auto init2 = caller2.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init2.outgoing[0].view(), peer2);
    std::vector<std::byte> cookie2;
    REQUIRE(harness.wire.wait_for_peer(peer2, cursor2, cookie2, 3000ms));
    const auto offer2 = caller2.receive(cookie2, Clock::now());
    REQUIRE_EQ(offer2.size, 1U);
    harness.inject(offer2.outgoing[0].view(), peer2);

    std::vector<std::byte> m2_2;
    REQUIRE(!harness.wire.wait_for_peer(peer2, cursor2, m2_2, 250ms));

    // Prove Caller 1's post-M3 setup remained alive by completing its KM
    // exchange and accepting its socket.
    const auto caller1_kmrsp = caller1.receive(listener_kmreq, Clock::now());
    REQUIRE(!caller1_kmrsp.failed);
    for (std::size_t i = 0; i < caller1_kmrsp.size; ++i) {
        harness.inject(caller1_kmrsp.outgoing[i].view(), peer1);
    }
    harness.inject(step1.outgoing[1].view(), peer1);
    while (!caller1.ready(Clock::now())) {
        std::vector<std::byte> pkt;
        REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, pkt, 3000ms));
        const auto next = caller1.receive(pkt, Clock::now());
        REQUIRE(!next.failed);
        for (std::size_t i = 0; i < next.size; ++i) {
            harness.inject(next.outgoing[i].view(), peer1);
        }
    }
    REQUIRE(harness.wait_accept(3000ms) != SRT_INVALID_SOCK);
}

TEST(
    peer_auth_in_memory_listener_queued_verified_m3_not_evicted_by_concurrent_admission)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    InMemoryPeerAuthListener harness(6000, 1);
    const auto listener_record =
        compat::SocketRegistry::instance().find(harness.listener);
    REQUIRE(listener_record != nullptr);
    std::shared_ptr<compat::ListenerRuntime> runtime;
    {
        std::lock_guard lock(listener_record->mutex);
        runtime = listener_record->listener_runtime;
    }
    REQUIRE(runtime != nullptr);

    // 1. Caller 1 connects up to M2 and holds the single per-IP slot.
    const IpEndpoint peer1 = IpEndpoint::loopback(24011);
    auto opts1 = peer_handshake_options(true);
    auto cfg1 = peer_handshake_configuration(true, opts1);
    cfg1.local_socket_id = 7201U;
    PeerHandshake caller1(cfg1, opts1);

    std::size_t cursor1 = 0U;
    const auto init1 = caller1.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init1.outgoing[0].view(), peer1);
    std::vector<std::byte> cookie1;
    REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, cookie1, 3000ms));
    const auto offer1 = caller1.receive(cookie1, Clock::now());
    REQUIRE_EQ(offer1.size, 1U);
    harness.inject(offer1.outgoing[0].view(), peer1);
    std::vector<std::byte> m2_1;
    REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, m2_1, 3000ms));
    const auto caller1_admitted_at = Clock::now();

    const auto step1 = caller1.receive(m2_1, Clock::now());
    REQUIRE(!step1.failed);
    REQUIRE_EQ(step1.size, 2U);

    // 2. Pre-fetch stateless cookies for same-source Callers 2 and 3 so their
    //    M1 admissions can be queued without waiting for induction replies.
    const IpEndpoint peer2 = IpEndpoint::loopback(24012);
    auto opts2 = peer_handshake_options(true);
    auto cfg2 = peer_handshake_configuration(true, opts2);
    cfg2.local_socket_id = 7202U;
    PeerHandshake caller2(cfg2, opts2);
    std::size_t cursor2 = harness.wire.packet_count();
    const auto init2 = caller2.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init2.outgoing[0].view(), peer2);
    std::vector<std::byte> cookie2;
    REQUIRE(harness.wire.wait_for_peer(peer2, cursor2, cookie2, 3000ms));
    const auto offer2 = caller2.receive(cookie2, Clock::now());
    REQUIRE_EQ(offer2.size, 1U);

    const IpEndpoint peer3 = IpEndpoint::loopback(24013);
    auto opts3 = peer_handshake_options(true);
    auto cfg3 = peer_handshake_configuration(true, opts3);
    cfg3.local_socket_id = 7203U;
    PeerHandshake caller3(cfg3, opts3);
    std::size_t cursor3 = harness.wire.packet_count();
    const auto init3 = caller3.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init3.outgoing[0].view(), peer3);
    std::vector<std::byte> cookie3;
    REQUIRE(harness.wire.wait_for_peer(peer3, cursor3, cookie3, 3000ms));
    const auto offer3 = caller3.receive(cookie3, Clock::now());
    REQUIRE_EQ(offer3.size, 1U);
    const auto dec_init3 = decode_handshake_datagram(init3.outgoing[0].view());
    const auto dec_offer3 =
        decode_handshake_datagram(offer3.outgoing[0].view());
    REQUIRE(dec_init3);
    REQUIRE(dec_offer3);
    const compat::ListenerHandshakeAdmission third_admission {
        .initial =
            {
                .message = dec_init3.message,
                .control = dec_init3.control,
                .peer = peer3,
            },
        .conclusion =
            {
                .message = dec_offer3.message,
                .control = dec_offer3.control,
                .peer = peer3,
            },
        .protocol = compat::ListenerHandshakeProtocol::hsv5,
        .validated_cookie = dec_offer3.message.packet.syn_cookie,
    };

    // 3. Wait until Caller 1 is > 1 s old so it would be stale-evictable if
    //    its verified M3 were not yet visible.
    std::this_thread::sleep_until(caller1_admitted_at + 1080ms);

    const auto setup_actor = compat::ListenerRuntimeTestAccess::actor(*runtime);
    const auto hs_actor =
        compat::ListenerRuntimeTestAccess::handshake_actor(*runtime);
    REQUIRE(setup_actor != nullptr);
    REQUIRE(hs_actor != nullptr);
    REQUIRE(!setup_actor->peer_proof_verified());

    // 4. Pause ListenerRuntime result draining with an empty setup result queue
    //    so setup_actor verifies M3 and queues its result BEFORE
    //    process_setup_result can run or emit KMREQ!
    const auto pause_deadline = Clock::now() + 3000ms;
    for (;;) {
        REQUIRE(Clock::now() < pause_deadline);
        if (!compat::ListenerRuntimeTestAccess::
                pause_results_with_active_setups(*runtime)) {
            std::this_thread::sleep_for(1ms);
            continue;
        }
        if (setup_actor->snapshot().queued_results == 0U) {
            break;
        }
        compat::ListenerRuntimeTestAccess::kick_results(*runtime);
        std::this_thread::sleep_for(2ms);
    }

    struct ResumeGuard {
        compat::ListenerRuntime* rt = nullptr;
        ~ResumeGuard()
        {
            if (rt != nullptr) {
                compat::ListenerRuntimeTestAccess::kick_results(*rt);
            }
        }
    } resume_guard {runtime.get()};

    cursor1 = harness.wire.packet_count();
    const std::size_t bytes_before_m3 = harness.wire.bytes_sent_to(peer1);

    // 5. Inject Caller 1's valid M3 while ListenerRuntime is paused: setup_actor
    //    verifies M3 and queues its result, while KMREQ is NOT yet sent!
    harness.inject(step1.outgoing[0].view(), peer1);
    const auto m3_queue_deadline = Clock::now() + 3000ms;
    while (setup_actor->snapshot().queued_results == 0U) {
        REQUIRE(Clock::now() < m3_queue_deadline);
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(setup_actor->peer_proof_verified());
    REQUIRE_EQ(harness.wire.bytes_sent_to(peer1), bytes_before_m3);

    // 6. Queue Caller 2's same-source M1 admission in handshake_actor at the
    //    same time Caller 1's verified-M3 result is still queued!
    cursor2 = harness.wire.packet_count();
    harness.inject(offer2.outgoing[0].view(), peer2);
    const auto hs_queue_deadline = Clock::now() + 3000ms;
    while (!hs_actor->snapshot().admission_pending
        || hs_actor->snapshot().queued_results == 0U) {
        REQUIRE(Clock::now() < hs_queue_deadline);
        std::this_thread::sleep_for(1ms);
    }

    // 7. Also exercise start_admitted_socket directly BEFORE setup_actor's
    //    result is popped: atomic proof synchronization must protect Caller 1!
    compat::clear_last_error();
    REQUIRE_EQ(compat::ListenerRuntimeTestAccess::admit(
                   *runtime, listener_record, third_admission, Clock::now()),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(compat::last_error().code, SRT_ENOBUF);

    // 8. Resume drain_results() with BOTH Caller 2's M1 admission and Caller 1's
    //    verified-M3 result queued: Caller 1 must emit KMREQ, Caller 2 must be
    //    dropped without M2, and Caller 1 must complete KM + srt_accept!
    resume_guard.rt = nullptr;
    compat::ListenerRuntimeTestAccess::kick_results(*runtime);

    std::vector<std::byte> listener_kmreq;
    REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, listener_kmreq, 3000ms));

    std::vector<std::byte> m2_2;
    REQUIRE(!harness.wire.wait_for_peer(peer2, cursor2, m2_2, 250ms));

    const auto caller1_kmrsp = caller1.receive(listener_kmreq, Clock::now());
    REQUIRE(!caller1_kmrsp.failed);
    for (std::size_t i = 0; i < caller1_kmrsp.size; ++i) {
        harness.inject(caller1_kmrsp.outgoing[i].view(), peer1);
    }
    harness.inject(step1.outgoing[1].view(), peer1);
    while (!caller1.ready(Clock::now())) {
        std::vector<std::byte> pkt;
        REQUIRE(harness.wire.wait_for_peer(peer1, cursor1, pkt, 3000ms));
        const auto next = caller1.receive(pkt, Clock::now());
        REQUIRE(!next.failed);
        for (std::size_t i = 0; i < next.size; ++i) {
            harness.inject(next.outgoing[i].view(), peer1);
        }
    }
    REQUIRE(harness.wait_accept(3000ms) != SRT_INVALID_SOCK);
}

TEST(peer_auth_in_memory_listener_unauthenticated_amplification_cap)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    // 1. Proof-wait expiration / terminal pre-proof rejection gating:
    //    conntimeo = 2000 ms => proof_wait = 1000 ms, per-IP cap = 1.
    {
        InMemoryPeerAuthListener expiry_harness(2000, 1);
        const auto expiry_record =
            compat::SocketRegistry::instance().find(expiry_harness.listener);
        REQUIRE(expiry_record != nullptr);
        std::shared_ptr<compat::ListenerRuntime> expiry_runtime;
        {
            std::lock_guard lock(expiry_record->mutex);
            expiry_runtime = expiry_record->listener_runtime;
        }
        REQUIRE(expiry_runtime != nullptr);

        const auto wait_active_setups_drained = [&] {
            const auto drain_deadline = Clock::now() + 5000ms;
            while (compat::ListenerRuntimeTestAccess::active_setup_count(
                       *expiry_runtime)
                != 0U) {
                REQUIRE(Clock::now() < drain_deadline);
                std::this_thread::sleep_for(5ms);
            }
        };

        // 1a. Single 220-byte silent M1 without Stream ID (budget = 660 bytes):
        //     Initial M2 (316 bytes) goes out at admission; M2 retries reserve
        //     64 bytes for terminal rejection (316 + 316 + 64 = 696 > 660), so
        //     M2 retries are suppressed and the 64-byte SRT_REJ_UNSECURE fits
        //     at proof-wait expiration (316 + 64 = 380 <= 660).
        const IpEndpoint peer_min = IpEndpoint::loopback(22010);
        auto opts_min = peer_handshake_options(true);
        auto cfg_min = peer_handshake_configuration(true, opts_min);
        cfg_min.local_socket_id = 5110U;
        PeerHandshake caller_min(cfg_min, opts_min);

        std::size_t cursor_min = 0U;
        const auto init_min = caller_min.start(Clock::now(), Clock::now() + 8s);
        expiry_harness.inject(init_min.outgoing[0].view(), peer_min);
        std::vector<std::byte> cookie_min;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_min, cursor_min, cookie_min, 3000ms));
        const std::size_t ind_min_sent =
            expiry_harness.wire.bytes_sent_to(peer_min);

        const auto offer_min = caller_min.receive(cookie_min, Clock::now());
        REQUIRE_EQ(offer_min.size, 1U);
        REQUIRE_EQ(offer_min.outgoing[0].size, 220U);
        expiry_harness.inject(offer_min.outgoing[0].view(), peer_min);

        std::vector<std::byte> m2_min;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_min, cursor_min, m2_min, 3000ms));
        REQUIRE_EQ(m2_min.size(), 316U);

        std::vector<std::byte> rej_min;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_min, cursor_min, rej_min, 5000ms));
        REQUIRE_EQ(rej_min.size(), 64U);
        const auto dec_rej_min = decode_handshake_datagram(rej_min);
        REQUIRE(dec_rej_min);
        REQUIRE_EQ(static_cast<int>(dec_rej_min.message.packet.request),
            1000 + SRT_REJ_UNSECURE);
        REQUIRE(caller_min.receive(rej_min, Clock::now()).failed);
        wait_active_setups_drained();

        const std::size_t total_min_post_cookie =
            expiry_harness.wire.bytes_sent_to(peer_min) - ind_min_sent;
        REQUIRE_EQ(total_min_post_cookie, 316U + 64U);
        REQUIRE(total_min_post_cookie <= 3U * 220U);
        REQUIRE_EQ(expiry_harness.wire.count_sent_to(peer_min), 3U);

        // 1b. Single 240-byte silent M1 (with Stream ID, budget = 720 bytes):
        //     Initial M2 (316) + 1 M2 retry (316 + 316 + 64 = 696 <= 720) +
        //     1 SRT_REJ_UNSECURE (64) = 696 <= 720.
        const IpEndpoint peer_sid = IpEndpoint::loopback(22011);
        auto opts_sid = peer_handshake_options(true);
        auto cfg_sid = peer_handshake_configuration(true, opts_sid);
        cfg_sid.local_socket_id = 5111U;
        REQUIRE(cfg_sid.stream_id.assign("amp-sid-1234567"));
        PeerHandshake caller_sid(cfg_sid, opts_sid);

        std::size_t cursor_sid = expiry_harness.wire.packet_count();
        const auto init_sid = caller_sid.start(Clock::now(), Clock::now() + 8s);
        expiry_harness.inject(init_sid.outgoing[0].view(), peer_sid);
        std::vector<std::byte> cookie_sid;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_sid, cursor_sid, cookie_sid, 3000ms));
        const std::size_t ind_sid_sent =
            expiry_harness.wire.bytes_sent_to(peer_sid);

        const auto offer_sid = caller_sid.receive(cookie_sid, Clock::now());
        REQUIRE_EQ(offer_sid.size, 1U);
        REQUIRE_EQ(offer_sid.outgoing[0].size, 240U);
        expiry_harness.inject(offer_sid.outgoing[0].view(), peer_sid);

        std::vector<std::byte> m2_sid;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_sid, cursor_sid, m2_sid, 3000ms));
        REQUIRE_EQ(m2_sid.size(), 316U);

        std::vector<std::byte> m2_sid_retry;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_sid, cursor_sid, m2_sid_retry, 5000ms));
        REQUIRE_EQ(m2_sid_retry.size(), 316U);

        std::vector<std::byte> rej_sid;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_sid, cursor_sid, rej_sid, 5000ms));
        REQUIRE_EQ(rej_sid.size(), 64U);
        const auto dec_rej_sid = decode_handshake_datagram(rej_sid);
        REQUIRE(dec_rej_sid);
        REQUIRE_EQ(static_cast<int>(dec_rej_sid.message.packet.request),
            1000 + SRT_REJ_UNSECURE);
        wait_active_setups_drained();

        const std::size_t total_sid_post_cookie =
            expiry_harness.wire.bytes_sent_to(peer_sid) - ind_sid_sent;
        REQUIRE_EQ(total_sid_post_cookie, 2U * 316U + 64U);
        REQUIRE(total_sid_post_cookie <= 3U * 240U);

        // 1c. When fewer than 64 bytes remain in the 3x budget before terminal
        //     rejection, allow_action_send suppresses the 64-byte rejection and
        //     retires the setup cleanly without exceeding the 3x bound.
        const IpEndpoint peer_exh = IpEndpoint::loopback(22012);
        auto opts_exh = peer_handshake_options(true);
        auto cfg_exh = peer_handshake_configuration(true, opts_exh);
        cfg_exh.local_socket_id = 5112U;
        PeerHandshake caller_exh(cfg_exh, opts_exh);

        std::size_t cursor_exh = expiry_harness.wire.packet_count();
        const auto init_exh = caller_exh.start(Clock::now(), Clock::now() + 8s);
        expiry_harness.inject(init_exh.outgoing[0].view(), peer_exh);
        std::vector<std::byte> cookie_exh;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_exh, cursor_exh, cookie_exh, 3000ms));
        const std::size_t ind_exh_sent =
            expiry_harness.wire.bytes_sent_to(peer_exh);

        const auto offer_exh = caller_exh.receive(cookie_exh, Clock::now());
        REQUIRE_EQ(offer_exh.size, 1U);
        REQUIRE_EQ(offer_exh.outgoing[0].size, 220U);
        expiry_harness.inject(offer_exh.outgoing[0].view(), peer_exh);

        std::vector<std::byte> m2_exh;
        REQUIRE(expiry_harness.wire.wait_for_peer(
            peer_exh, cursor_exh, m2_exh, 3000ms));
        REQUIRE_EQ(m2_exh.size(), 316U);

        // Leave only 28 bytes (< 64) in the 660-byte budget and wait until the
        // pending setup expires and is removed.
        compat::ListenerRuntimeTestAccess::set_front_unauthenticated_bytes_sent(
            *expiry_runtime, 632U);
        wait_active_setups_drained();

        const std::size_t total_exh_post_cookie =
            expiry_harness.wire.bytes_sent_to(peer_exh) - ind_exh_sent;
        REQUIRE_EQ(total_exh_post_cookie, 316U);
        REQUIRE_EQ(expiry_harness.wire.count_sent_to(peer_exh), 2U);
    }

    // 2. Live setup recovery, 3-duplicate-M1 credit bound, and large M1 sizing:
    //    conntimeo = 6000 ms => proof_wait = 3000 ms.
    InMemoryPeerAuthListener harness(6000, 8);

    // Case A: Minimal 220-byte M1 -> pre-proof budget = 3 * 220 = 660 bytes
    // (64 bytes reserved before M2 retries).
    const IpEndpoint peer_a = IpEndpoint::loopback(22001);
    auto opts_a = peer_handshake_options(true);
    auto cfg_a = peer_handshake_configuration(true, opts_a);
    cfg_a.local_socket_id = 5101U;
    PeerHandshake caller_a(cfg_a, opts_a);

    std::size_t cursor_a = 0U;
    const auto init_a = caller_a.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init_a.outgoing[0].view(), peer_a);
    std::vector<std::byte> cookie_a;
    REQUIRE(harness.wire.wait_for_peer(peer_a, cursor_a, cookie_a, 3000ms));
    const std::size_t induction_bytes_sent = harness.wire.bytes_sent_to(peer_a);

    const auto offer_a = caller_a.receive(cookie_a, Clock::now());
    REQUIRE_EQ(offer_a.size, 1U);
    const std::size_t m1_size = offer_a.outgoing[0].size;
    REQUIRE_EQ(m1_size, 220U);
    harness.inject(offer_a.outgoing[0].view(), peer_a);

    std::vector<std::byte> m2_a;
    REQUIRE(harness.wire.wait_for_peer(peer_a, cursor_a, m2_a, 3000ms));
    const std::size_t m2_size = m2_a.size();
    REQUIRE_EQ(m2_size, 316U);

    // Wait 1100 ms (initial M2 + four 250 ms retry ticks = 5 attempted M2s =
    // 1580 bytes without cap). Because M2 retries reserve 64 bytes for terminal
    // rejection (316 + 316 + 64 = 696 > 660), only the initial M2 is sent!
    std::this_thread::sleep_for(1100ms);
    const std::size_t post_cookie_sent =
        harness.wire.bytes_sent_to(peer_a) - induction_bytes_sent;
    REQUIRE_EQ(post_cookie_sent, 1U * m2_size);
    REQUIRE(post_cookie_sent + 64U <= 3U * m1_size);

    // Injecting an unverified M3 (invalid signature) grants zero extra
    // amplification credit without ending the attempt.
    const auto step_a = caller_a.receive(m2_a, Clock::now());
    REQUIRE_EQ(step_a.size, 2U);
    {
        std::vector<std::byte> bad_m3(
            step_a.outgoing[0].view().begin(), step_a.outgoing[0].view().end());
        bad_m3[bad_m3.size() - 40] ^= std::byte {0x55};
        harness.inject(bad_m3, peer_a);
    }
    std::this_thread::sleep_for(300ms);
    REQUIRE_EQ(harness.wire.bytes_sent_to(peer_a) - induction_bytes_sent,
        1U * m2_size);

    // Injecting a byte-identical duplicate M1 (220 bytes) credits +220 bytes
    // (budget = 3 * 440 = 1320) and emits an M2 reply (+316 -> 632 <= 1256).
    cursor_a = harness.wire.packet_count();
    harness.inject(offer_a.outgoing[0].view(), peer_a);
    std::vector<std::byte> m2_dup_reply;
    REQUIRE(harness.wire.wait_for_peer(peer_a, cursor_a, m2_dup_reply, 3000ms));
    REQUIRE_EQ(m2_dup_reply.size(), m2_size);
    const std::size_t after_dup_sent =
        harness.wire.bytes_sent_to(peer_a) - induction_bytes_sent;
    REQUIRE(after_dup_sent >= 2U * m2_size);
    REQUIRE(after_dup_sent + 64U <= 3U * (2U * m1_size));

    // Even after M2 retries were suppressed, the pending setup slot remained
    // alive: sending valid M3 + KMREQ + KMRSP unlocks authenticated flights
    // and completes srt_accept!
    cursor_a = harness.wire.packet_count();
    harness.inject(step_a.outgoing[0].view(), peer_a);
    harness.inject(step_a.outgoing[1].view(), peer_a);
    while (!caller_a.ready(Clock::now())) {
        std::vector<std::byte> pkt;
        REQUIRE(harness.wire.wait_for_peer(peer_a, cursor_a, pkt, 3000ms));
        const auto next = caller_a.receive(pkt, Clock::now());
        REQUIRE(!next.failed);
        for (std::size_t i = 0; i < next.size; ++i) {
            harness.inject(next.outgoing[i].view(), peer_a);
        }
    }
    REQUIRE(harness.wait_accept(3000ms) != SRT_INVALID_SOCK);

    // Case B: Duplicate-M1 replenishment is capped at 3 duplicate offers
    // (1 initial + 3 duplicates = 4 * 220 = 880 bytes => <= 2640 bytes sent).
    {
        const IpEndpoint peer_cap = IpEndpoint::loopback(22003);
        auto opts_cap = peer_handshake_options(true);
        auto cfg_cap = peer_handshake_configuration(true, opts_cap);
        cfg_cap.local_socket_id = 5103U;
        PeerHandshake caller_cap(cfg_cap, opts_cap);

        std::size_t cursor_cap = harness.wire.packet_count();
        const auto init_cap = caller_cap.start(Clock::now(), Clock::now() + 8s);
        harness.inject(init_cap.outgoing[0].view(), peer_cap);
        std::vector<std::byte> cookie_cap;
        REQUIRE(harness.wire.wait_for_peer(
            peer_cap, cursor_cap, cookie_cap, 3000ms));
        const std::size_t ind_cap_sent = harness.wire.bytes_sent_to(peer_cap);

        const auto offer_cap = caller_cap.receive(cookie_cap, Clock::now());
        REQUIRE_EQ(offer_cap.size, 1U);
        REQUIRE_EQ(offer_cap.outgoing[0].size, 220U);
        harness.inject(offer_cap.outgoing[0].view(), peer_cap);

        std::vector<std::byte> m2_cap;
        REQUIRE(
            harness.wire.wait_for_peer(peer_cap, cursor_cap, m2_cap, 3000ms));

        // Flood 8 duplicate M1s across retry ticks: total post-cookie bytes
        // must never exceed 3 * (4 * 220) = 2640 bytes (at most 8 * 316 = 2528).
        for (int i = 0; i < 8; ++i) {
            harness.inject(offer_cap.outgoing[0].view(), peer_cap);
            std::this_thread::sleep_for(120ms);
        }
        const std::size_t capped_sent =
            harness.wire.bytes_sent_to(peer_cap) - ind_cap_sent;
        REQUIRE_EQ(capped_sent, 8U * 316U);
        REQUIRE(capped_sent <= 3U * 4U * 220U);
    }

    // Case C: Caller with large Stream ID + FEC packet filter (M1 > 700 bytes)
    // credits full M1 wire size so initial M2 + retry fit cleanly.
    const IpEndpoint peer_b = IpEndpoint::loopback(22002);
    auto opts_b = peer_handshake_options(true);
    REQUIRE_EQ(opts_b.set_packet_filter(
                   "fec,cols:10,rows:5,layout:staircase,arq:onreq"),
        Error::none);
    auto cfg_b = peer_handshake_configuration(true, opts_b);
    cfg_b.local_socket_id = 5102U;
    std::string large_sid(480, 's');
    REQUIRE(cfg_b.stream_id.assign(large_sid));
    cfg_b.packet_filter_configuration = opts_b.packet_filter_configuration();
    PeerHandshake caller_b(cfg_b, opts_b);

    std::size_t cursor_b = harness.wire.packet_count();
    const auto init_b = caller_b.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init_b.outgoing[0].view(), peer_b);
    std::vector<std::byte> cookie_b;
    REQUIRE(harness.wire.wait_for_peer(peer_b, cursor_b, cookie_b, 3000ms));
    const auto offer_b = caller_b.receive(cookie_b, Clock::now());
    REQUIRE_EQ(offer_b.size, 1U);
    REQUIRE(offer_b.outgoing[0].size > 700U);
    harness.inject(offer_b.outgoing[0].view(), peer_b);

    std::vector<std::byte> m2_b;
    REQUIRE(harness.wire.wait_for_peer(peer_b, cursor_b, m2_b, 3000ms));
    const auto step_b = caller_b.receive(m2_b, Clock::now());
    REQUIRE(!step_b.failed);
    REQUIRE_EQ(step_b.size, 2U);
    harness.inject(step_b.outgoing[0].view(), peer_b);
    harness.inject(step_b.outgoing[1].view(), peer_b);
    while (!caller_b.ready(Clock::now())) {
        std::vector<std::byte> pkt;
        REQUIRE(harness.wire.wait_for_peer(peer_b, cursor_b, pkt, 3000ms));
        const auto next = caller_b.receive(pkt, Clock::now());
        REQUIRE(!next.failed);
        for (std::size_t i = 0; i < next.size; ++i) {
            harness.inject(next.outgoing[i].view(), peer_b);
        }
    }
    REQUIRE(harness.wait_accept(3000ms) != SRT_INVALID_SOCK);
}

TEST(peer_auth_in_memory_listener_mixed_policy_rejected_and_non_peerauth)
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    const auto mixed_callback = +[](void*, SRTSOCKET ns, int, const sockaddr*,
                                     const char* streamid) -> int {
        const std::string_view sid = streamid ? streamid : "";
        if (sid == "reject-me") {
            (void)srt_setrejectreason(ns, SRT_REJC_PREDEFINED + 403);
            return -1;
        }
        std::array<std::byte, 32> claimed_id {};
        int id_len = static_cast<int>(claimed_id.size());
        if (srt_getsockflag(
                ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED, claimed_id.data(), &id_len)
                == 0
            && id_len == 32) {
            constexpr std::string_view pw = "packet adapter test passphrase";
            const int gcm = 2;
            const int key_len = 16;
            const int enabled = 1;
            if (srt_setsockflag(
                    ns, SRTO_PASSPHRASE, pw.data(), static_cast<int>(pw.size()))
                    != 0
                || srt_setsockflag(ns, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)) != 0
                || srt_setsockflag(ns, SRTO_PBKEYLEN, &key_len, sizeof(key_len))
                    != 0
                || srt_setsockflag(ns, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled,
                       sizeof(enabled))
                    != 0
                || srt_setsockflag(
                       ns, SRTO_ROBOTWEAX_PEERAUTH_KEY, scalar(2).data(), 32)
                    != 0
                || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       public_key(1).data(), 64)
                    != 0
                || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &enabled,
                       sizeof(enabled))
                    != 0) {
                return -1;
            }
        }
        return 0;
    };

    // Mixed listener: listener itself has PEERAUTH=OFF; callback enables
    // PEERAUTH per child when offered, rejects "reject-me", and allows plain
    // HSv5 for non-PEERAUTH callers.
    InMemoryPeerAuthListener harness(6000, 8, false, mixed_callback, nullptr);

    // 1. Open a pending PEERAUTH setup (held at M2) so active_setups_ is
    //    non-empty with peer_auth_concurrent == true.
    const IpEndpoint pending_peer = IpEndpoint::loopback(23001);
    auto opts_pending = peer_handshake_options(true);
    auto cfg_pending = peer_handshake_configuration(true, opts_pending);
    cfg_pending.local_socket_id = 6101U;
    PeerHandshake pending_caller(cfg_pending, opts_pending);
    std::size_t cursor_pending = 0U;
    const auto init_p = pending_caller.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init_p.outgoing[0].view(), pending_peer);
    std::vector<std::byte> cookie_p;
    REQUIRE(harness.wire.wait_for_peer(
        pending_peer, cursor_pending, cookie_p, 3000ms));
    const auto offer_p = pending_caller.receive(cookie_p, Clock::now());
    harness.inject(offer_p.outgoing[0].view(), pending_peer);
    std::vector<std::byte> m2_p;
    REQUIRE(
        harness.wire.wait_for_peer(pending_peer, cursor_pending, m2_p, 3000ms));

    // 2. While pending_caller holds a PEERAUTH slot, send a policy_rejected
    //    attempt (stream_id = "reject-me", parallel == false). It must emit
    //    1000 + SRT_REJC_PREDEFINED + 403 (NOT fail with SRT_ESCLOSED) and keep
    //    listening!
    {
        const IpEndpoint rej_peer = IpEndpoint::loopback(23002);
        auto opts_rej = peer_handshake_options(true);
        auto cfg_rej = peer_handshake_configuration(true, opts_rej);
        cfg_rej.local_socket_id = 6102U;
        REQUIRE(cfg_rej.stream_id.assign("reject-me"));
        PeerHandshake rej_caller(cfg_rej, opts_rej);

        std::size_t cursor = harness.wire.packet_count();
        const auto init_r = rej_caller.start(Clock::now(), Clock::now() + 8s);
        harness.inject(init_r.outgoing[0].view(), rej_peer);
        std::vector<std::byte> cookie_r;
        REQUIRE(harness.wire.wait_for_peer(rej_peer, cursor, cookie_r, 3000ms));
        const auto offer_r = rej_caller.receive(cookie_r, Clock::now());
        harness.inject(offer_r.outgoing[0].view(), rej_peer);

        std::vector<std::byte> rej_reply;
        REQUIRE(
            harness.wire.wait_for_peer(rej_peer, cursor, rej_reply, 3000ms));
        const auto decoded_rej = decode_handshake_datagram(rej_reply);
        REQUIRE(decoded_rej);
        REQUIRE_EQ(static_cast<int>(decoded_rej.message.packet.request),
            1000 + SRT_REJC_PREDEFINED + 403);
        REQUIRE_EQ(srt_getsockstate(harness.listener), SRTS_LISTENING);
    }

    // 3. While pending_caller STILL holds its PEERAUTH slot, connect a plain
    //    non-PEERAUTH HSv5 caller (parallel == false). It must succeed and
    //    publish via srt_accept, then resume parallel intake!
    {
        const IpEndpoint plain_peer = IpEndpoint::loopback(23003);
        SocketOptions plain_opts {};
        HandshakeMachine::Configuration plain_cfg {};
        plain_cfg.role = ConnectionRole::caller;
        plain_cfg.local_socket_id = 6103U;
        plain_cfg.initial_sequence = SequenceNumber {100};
        plain_cfg.extension_parameters = plain_opts.handshake_parameters();
        plain_cfg.minimum_peer_srt_version = 0x010000;
        REQUIRE(plain_cfg.stream_id.assign("plain"));
        HandshakeMachine plain_caller(plain_cfg);

        std::size_t cursor = harness.wire.packet_count();
        const auto start_actions = plain_caller.start();
        REQUIRE(start_actions.size >= 1U);
        REQUIRE_EQ(start_actions.values[0].kind, HandshakeActionKind::send);
        std::array<std::byte, 1500> buf {};
        const auto enc_ind =
            encode_handshake_datagram(start_actions.values[0], {}, 0U, buf);
        REQUIRE(enc_ind);
        harness.inject(
            std::span {buf}.first(enc_ind.bytes_written), plain_peer);

        std::vector<std::byte> ind_rsp;
        REQUIRE(
            harness.wire.wait_for_peer(plain_peer, cursor, ind_rsp, 3000ms));
        const auto dec_ind = decode_handshake_datagram(ind_rsp);
        REQUIRE(dec_ind);
        const auto conc_actions = plain_caller.receive(dec_ind.message);
        std::size_t sent = 0U;
        for (std::size_t i = 0; i < conc_actions.size; ++i) {
            if (conc_actions.values[i].kind == HandshakeActionKind::send) {
                const auto enc_conc = encode_handshake_datagram(
                    conc_actions.values[i], {}, 0U, buf);
                REQUIRE(enc_conc);
                harness.inject(
                    std::span {buf}.first(enc_conc.bytes_written), plain_peer);
                ++sent;
            }
        }
        REQUIRE_EQ(sent, 1U);

        std::vector<std::byte> conc_rsp;
        REQUIRE(
            harness.wire.wait_for_peer(plain_peer, cursor, conc_rsp, 3000ms));
        const auto dec_conc = decode_handshake_datagram(conc_rsp);
        REQUIRE(dec_conc);
        (void)plain_caller.receive(dec_conc.message);
        REQUIRE_EQ(plain_caller.state(), HandshakeState::connected);
        REQUIRE(harness.wait_accept(3000ms) != SRT_INVALID_SOCK);
    }

    // 4. Verify parallel intake resumed cleanly by admitting a second PEERAUTH
    //    caller AND completing both PEERAUTH callers!
    const IpEndpoint second_peer = IpEndpoint::loopback(23004);
    auto opts_second = peer_handshake_options(true);
    auto cfg_second = peer_handshake_configuration(true, opts_second);
    cfg_second.local_socket_id = 6104U;
    PeerHandshake second_caller(cfg_second, opts_second);
    std::size_t cursor_second = harness.wire.packet_count();
    const auto init_s = second_caller.start(Clock::now(), Clock::now() + 8s);
    harness.inject(init_s.outgoing[0].view(), second_peer);
    std::vector<std::byte> cookie_s;
    REQUIRE(harness.wire.wait_for_peer(
        second_peer, cursor_second, cookie_s, 3000ms));
    const auto offer_s = second_caller.receive(cookie_s, Clock::now());
    harness.inject(offer_s.outgoing[0].view(), second_peer);
    std::vector<std::byte> m2_s;
    REQUIRE(
        harness.wire.wait_for_peer(second_peer, cursor_second, m2_s, 3000ms));

    const auto finish_peerauth = [&](PeerHandshake& c, IpEndpoint peer,
                                     const std::vector<std::byte>& m2) {
        std::size_t cur = harness.wire.packet_count();
        const auto m3_km = c.receive(m2, Clock::now());
        REQUIRE(!m3_km.failed);
        REQUIRE_EQ(m3_km.size, 2U);
        harness.inject(m3_km.outgoing[0].view(), peer);
        harness.inject(m3_km.outgoing[1].view(), peer);
        while (!c.ready(Clock::now())) {
            std::vector<std::byte> pkt;
            REQUIRE(harness.wire.wait_for_peer(peer, cur, pkt, 3000ms));
            const auto next = c.receive(pkt, Clock::now());
            REQUIRE(!next.failed);
            for (std::size_t i = 0; i < next.size; ++i) {
                harness.inject(next.outgoing[i].view(), peer);
            }
        }
        REQUIRE(harness.wait_accept(3000ms) != SRT_INVALID_SOCK);
    };

    finish_peerauth(second_caller, second_peer, m2_s);
    finish_peerauth(pending_caller, pending_peer, m2_p);
}

namespace robotweax::srt::compat {
struct PeerAuthenticationRuntimeTestAccess {
    template <typename Operation>
    static auto with_crypto(SocketRecord& record, Operation operation)
    {
        std::shared_ptr<ConnectionRuntime> runtime;
        {
            std::lock_guard lock(record.mutex);
            runtime = record.runtime;
        }
        REQUIRE(runtime != nullptr);
        std::lock_guard lock(runtime->mutex_);
        REQUIRE(runtime->crypto_ != nullptr);
        return operation(*runtime->crypto_);
    }
};
} // namespace robotweax::srt::compat

namespace {
struct M1PeerGuard {
    SRTSOCKET listener = SRT_INVALID_SOCK;
    SRTSOCKET caller = SRT_INVALID_SOCK;
    SRTSOCKET child = SRT_INVALID_SOCK;
    sockaddr_in address {};

    M1PeerGuard()
    {
        (void)public_key(1);
        REQUIRE_EQ(srt_startup(), 0);
        listener = srt_create_socket();
        caller = srt_create_socket();
        REQUIRE(listener != SRT_INVALID_SOCK && caller != SRT_INVALID_SOCK);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    ~M1PeerGuard()
    {
        if (child != SRT_INVALID_SOCK)
            (void)srt_close(child);
        if (caller != SRT_INVALID_SOCK)
            (void)srt_close(caller);
        if (listener != SRT_INVALID_SOCK)
            (void)srt_close(listener);
        (void)srt_cleanup();
    }

    static void configure_base(SRTSOCKET socket, unsigned local_id,
        std::span<const std::byte> trusted, bool passwordless,
        bool set_session_auth, bool compat_no_acp1 = false,
        int timeout_ms = 1200)
    {
        const int gcm = 2;
        const int required = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        const int mode = passwordless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                      : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
        const int session_auth = set_session_auth ? 1 : 0;
        const int compat = compat_no_acp1 ? 1 : 0;
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        if (!passwordless) {
            constexpr std::string_view pass = "m1 strategy test passphrase";
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, pass.data(),
                           static_cast<int>(pass.size())),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH,
                       &session_auth, sizeof(session_auth)),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                       scalar(local_id).data(), 32),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                       trusted.data(), static_cast<int>(trusted.size())),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                       &required, sizeof(required)),
            0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode,
                       sizeof(mode)),
            0);
        if (compat_no_acp1) {
            REQUIRE_EQ(
                srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                    &compat, sizeof(compat)),
                0);
        }
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_CONNTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_RCVTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       socket, SRTO_SNDTIMEO, &timeout_ms, sizeof(timeout_ms)),
            0);
    }

    void listen()
    {
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener, 8), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
    }

    int connect()
    {
        return srt_connect(caller, reinterpret_cast<const sockaddr*>(&address),
            sizeof(address));
    }

    static bool acp1_active(SRTSOCKET socket)
    {
        bool active = false;
        int size = sizeof(active);
        REQUIRE_EQ(
            srt_getsockflag(socket, SRTO_ROBOTWEAX_ACP1_ACTIVE, &active, &size),
            0);
        REQUIRE_EQ(size, static_cast<int>(sizeof(active)));
        return active;
    }

    static void verify_bidirectional_data(SRTSOCKET a, SRTSOCKET b)
    {
        std::array<char, 1500> buf {};
        REQUIRE_EQ(srt_sendmsg(a, "m1-caller", 9, -1, 0), 9);
        REQUIRE_EQ(srt_recvmsg(b, buf.data(), static_cast<int>(buf.size())), 9);
        REQUIRE_EQ(
            std::string_view(buf.data(), 9), std::string_view("m1-caller"));
        REQUIRE_EQ(srt_sendmsg(b, "m1-listener", 11, -1, 0), 11);
        REQUIRE_EQ(
            srt_recvmsg(a, buf.data(), static_cast<int>(buf.size())), 11);
        REQUIRE_EQ(
            std::string_view(buf.data(), 11), std::string_view("m1-listener"));
    }
};
} // namespace

TEST(peer_auth_m1_policy_updates_fec_payload_size_readback)
{
    M1PeerGuard g;
    constexpr int gcm = 2;
    constexpr int mss = 1500;
    constexpr int requested = 1420;
    constexpr int authenticated_size = mss - ipv4_srt_packet_overhead
        - srt_gcm_authentication_tag_size - fec_filter_header_size
        - authenticated_fec_overhead;
    constexpr int required = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
    constexpr int off = ROBOTWEAX_SRT_EXTENSION_OFF;
    constexpr std::string_view filter = "fec,cols:4,rows:1,arq:never";

    REQUIRE_EQ(
        srt_setsockflag(g.caller, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
    REQUIRE_EQ(srt_setsockflag(g.caller, SRTO_MSS, &mss, sizeof(mss)), 0);
    REQUIRE_EQ(srt_setsockflag(g.caller, SRTO_PACKETFILTER, filter.data(),
                   static_cast<int>(filter.size())),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   g.caller, SRTO_PAYLOADSIZE, &requested, sizeof(requested)),
        0);
    const auto payload_size = [&] {
        int size = 0;
        int length = sizeof(size);
        REQUIRE_EQ(
            srt_getsockflag(g.caller, SRTO_PAYLOADSIZE, &size, &length), 0);
        return size;
    };
    REQUIRE_EQ(payload_size(), requested);

    REQUIRE_EQ(srt_setsockflag(g.caller, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                   &required, sizeof(required)),
        0);
    REQUIRE_EQ(payload_size(), authenticated_size);
    REQUIRE_EQ(srt_setsockflag(
                   g.caller, SRTO_PAYLOADSIZE, &requested, sizeof(requested)),
        SRT_ERROR);

    REQUIRE_EQ(srt_setsockflag(
                   g.caller, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &off, sizeof(off)),
        0);
    REQUIRE_EQ(payload_size(), requested);
}

TEST(peer_auth_m1_flags_compat_matrix_and_authenticated_controls)
{
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);

    // 1. 0x01 <-> 0x01 (default HYBRID_PSK + ACP1_CONTROLS).
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, false, true);
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true);
        g.listen();
        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        REQUIRE(M1PeerGuard::acp1_active(g.caller));
        REQUIRE(M1PeerGuard::acp1_active(g.child));
        M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
    }

    // 2. 0x03 <-> 0x03 (PASSWORDLESS + ACP1_CONTROLS, SESSIONAUTH left false).
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false);
        g.listen();
        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        REQUIRE(M1PeerGuard::acp1_active(g.caller));
        REQUIRE(M1PeerGuard::acp1_active(g.child));
        M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
    }

    // 3. 0x00 <-> 0x00 (COMPAT_NO_ACP1 on caller + callback-selected child).
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, false, true);
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true, true);
        struct Ctx {
            std::atomic<bool> saw_zero {false};
        } ctx;
        const auto cb = [](void* opaque, SRTSOCKET ns, int, const sockaddr*,
                            const char*) -> int {
            auto* c = static_cast<Ctx*>(opaque);
            std::uint32_t flags = 0xffU;
            int size = sizeof(flags);
            if (srt_getsockflag(
                    ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &flags, &size)
                    != 0
                || flags != 0U)
                return -1;
            c->saw_zero.store(true);
            const int compat = 1;
            return srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                &compat, sizeof(compat));
        };
        REQUIRE_EQ(srt_listen_callback(g.listener, cb, &ctx), 0);
        g.listen();
        REQUIRE_EQ(g.connect(), 0);
        REQUIRE(ctx.saw_zero.load());
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        REQUIRE(!M1PeerGuard::acp1_active(g.caller));
        REQUIRE(!M1PeerGuard::acp1_active(g.child));
        M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
    }

    // 4. Every mismatched flag pair fails closed (0x01 vs 0x00, 0x00 vs 0x01,
    //    0x03 vs 0x00, 0x00 vs 0x03, 0x01 vs 0x03, 0x03 vs 0x01).
    struct MismatchCase {
        bool caller_pwless;
        bool caller_compat;
        bool listener_pwless;
        bool listener_compat;
    };
    for (const auto& tc : {
             MismatchCase {false, false, false, true},
             MismatchCase {false, true, false, false},
             MismatchCase {true, false, false, true},
             MismatchCase {false, true, true, false},
             MismatchCase {false, false, true, false},
             MismatchCase {true, false, false, false},
         }) {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, tc.listener_pwless,
            !tc.listener_pwless, false, 600);
        M1PeerGuard::configure_base(g.caller, 1, pub2, tc.caller_pwless,
            !tc.caller_pwless, tc.caller_compat, 600);
        if (tc.listener_compat) {
            const auto cb = [](void*, SRTSOCKET ns, int, const sockaddr*,
                                const char*) -> int {
                const int compat = 1;
                return srt_setsockflag(ns,
                    SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &compat,
                    sizeof(compat));
            };
            REQUIRE_EQ(srt_listen_callback(g.listener, cb, nullptr), 0);
        }
        g.listen();
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    }

    // 5. On-path Flags stripping (0x01 -> 0x00 in M1) against a compat child
    //    cannot downgrade an upgraded caller: caller rejects M2 and fails closed.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, pub1, false, true, false, 800);
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true, false, 800);
        const auto cb = [](void*, SRTSOCKET ns, int, const sockaddr*,
                            const char*) -> int {
            std::uint32_t flags = 0xffU;
            int size = sizeof(flags);
            if (srt_getsockflag(
                    ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &flags, &size)
                != 0)
                return -1;
            if (flags == 0U) {
                const int compat = 1;
                return srt_setsockflag(ns,
                    SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &compat,
                    sizeof(compat));
            }
            return 0;
        };
        REQUIRE_EQ(srt_listen_callback(g.listener, cb, nullptr), 0);
        g.listen();
        const auto listener_ep =
            IpEndpoint::loopback(ntohs(g.address.sin_port));
        UdpSocket relay;
        REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
        const auto relay_ep = relay.local_endpoint();
        REQUIRE(relay_ep);
        g.address.sin_port = htons(relay_ep.endpoint.port);
        std::atomic<bool> stripped {false};
        std::jthread mitm([&](std::stop_token stop) {
            IpEndpoint caller_ep {};
            bool have_caller = false;
            std::array<std::byte, 1500> wire {};
            while (!stop.stop_requested()) {
                if (!relay.wait_readable(10).ready)
                    continue;
                const auto rx = relay.receive_from(wire);
                if (!rx)
                    return;
                const bool from_listener = rx.peer == listener_ep;
                if (!from_listener) {
                    caller_ep = rx.peer;
                    have_caller = true;
                }
                if (!have_caller)
                    continue;
                auto bytes = std::span {wire}.first(rx.bytes_transferred);
                if (!from_listener) {
                    const auto hs = decode_handshake_datagram(bytes);
                    if (hs && hs.message.has_peer_authentication
                        && hs.message.packet.request
                            == HandshakeRequest::conclusion) {
                        // Locate 0x7f16 extension header in datagram and clear
                        // byte 3 (Flags) of record content from 0x01 to 0x00.
                        for (std::size_t off =
                                 packet_header_size + handshake_size;
                            off + 8 <= bytes.size();) {
                            const std::uint16_t ext_type =
                                static_cast<std::uint16_t>(
                                    (std::to_integer<unsigned>(bytes[off])
                                        << 8U)
                                    | std::to_integer<unsigned>(
                                        bytes[off + 1]));
                            const std::uint16_t ext_words =
                                static_cast<std::uint16_t>(
                                    (std::to_integer<unsigned>(bytes[off + 2])
                                        << 8U)
                                    | std::to_integer<unsigned>(
                                        bytes[off + 3]));
                            if (ext_type == pa::record_type
                                && off + 8 <= bytes.size()) {
                                bytes[off + 7] = std::byte {0};
                                stripped.store(true);
                                break;
                            }
                            off +=
                                4U + static_cast<std::size_t>(ext_words) * 4U;
                        }
                    }
                }
                (void)relay.send_to(
                    bytes, from_listener ? caller_ep : listener_ep);
            }
        });
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
        REQUIRE(stripped.load());
    }
}

TEST(peer_auth_m1_offered_flags_and_compat_no_controls_contracts)
{
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);

    // 1. OFFERED_FLAGS is read-only and unavailable outside listen callback.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, false, true);
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true);
        std::uint32_t flags = 0;
        int size = sizeof(flags);
        REQUIRE_EQ(srt_getsockflag(g.listener,
                       SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &flags, &size),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
        REQUIRE_EQ(
            srt_setsockflag(g.listener, SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS,
                &flags, sizeof(flags)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

        // Invalid MODE values rejected with SRT_EINVPARAM.
        for (const int bad_mode : {-1, 2, 99}) {
            REQUIRE_EQ(srt_setsockflag(g.caller, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                           &bad_mode, sizeof(bad_mode)),
                SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        }

        // COMPAT_NO_ACP1 rejected at srt_listen() with SRT_ESECFAIL.
        const int compat_on = 1, compat_off = 0;
        REQUIRE_EQ(
            srt_setsockflag(g.listener, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                &compat_on, sizeof(compat_on)),
            0);
        REQUIRE_EQ(
            srt_bind(g.listener, reinterpret_cast<const sockaddr*>(&g.address),
                sizeof(g.address)),
            0);
        REQUIRE_EQ(srt_listen(g.listener, 8), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
        REQUIRE_EQ(
            srt_setsockflag(g.listener, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                &compat_off, sizeof(compat_off)),
            0);

        struct Observed {
            std::atomic<std::uint32_t> flags {0xffU};
            std::atomic<int> child_compat {-1};
            std::atomic<int> write_err {0};
        } obs;
        const auto cb = [](void* opaque, SRTSOCKET ns, int, const sockaddr*,
                            const char*) -> int {
            auto* o = static_cast<Observed*>(opaque);
            std::uint32_t f = 0xffU;
            int sz = sizeof(f);
            if (srt_getsockflag(
                    ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &f, &sz)
                == 0)
                o->flags.store(f);
            bool c = true;
            sz = sizeof(c);
            if (srt_getsockflag(
                    ns, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &c, &sz)
                    == 0
                && sz == static_cast<int>(sizeof(c)))
                o->child_compat.store(c ? 1 : 0);
            if (srt_setsockflag(
                    ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &f, sizeof(f))
                == SRT_ERROR)
                o->write_err.store(srt_getlasterror(nullptr));
            return 0;
        };
        REQUIRE_EQ(srt_listen_callback(g.listener, cb, &obs), 0);
        REQUIRE_EQ(srt_listen(g.listener, 8), 0);
        int addr_size = sizeof(g.address);
        REQUIRE_EQ(srt_getsockname(g.listener,
                       reinterpret_cast<sockaddr*>(&g.address), &addr_size),
            0);
        REQUIRE_EQ(g.connect(), 0);
        REQUIRE_EQ(obs.flags.load(), 1U);
        REQUIRE_EQ(obs.child_compat.load(), 0);
        REQUIRE_EQ(obs.write_err.load(), SRT_EINVOP);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        // Unavailable on connected socket as well.
        size = sizeof(flags);
        REQUIRE_EQ(srt_getsockflag(g.child,
                       SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &flags, &size),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    }

    // 2. Flags = 0x02 (PASSWORDLESS + COMPAT_NO_ACP1) banned at setup on both
    //    caller and listener provisional child.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false, true);
        g.listen();
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    }
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, pub1, true, false, false, 600);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false, false, 600);
        const auto cb = [](void*, SRTSOCKET ns, int, const sockaddr*,
                            const char*) -> int {
            const int compat = 1;
            return srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                &compat, sizeof(compat));
        };
        REQUIRE_EQ(srt_listen_callback(g.listener, cb, nullptr), 0);
        g.listen();
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    }
}

TEST(peer_auth_m1_one_pin_listener_child_vs_caller_multi_pin_rollover)
{
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);
    const auto pub3 = public_key(3);
    std::array<std::byte, 128> two_pins_1_3 {};
    std::copy(pub1.begin(), pub1.end(), two_pins_1_3.begin());
    std::copy(pub3.begin(), pub3.end(), two_pins_1_3.begin() + 64);
    std::array<std::byte, 128> two_pins_3_2 {};
    std::copy(pub3.begin(), pub3.end(), two_pins_3_2.begin());
    std::copy(pub2.begin(), pub2.end(), two_pins_3_2.begin() + 64);

    // 1. Listener provisional child with 2 pins in PASSWORDLESS fails closed.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, two_pins_1_3, true, false, false, 600);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false, false, 600);
        g.listen();
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    }

    // 2. Listener provisional child with 2 pins in COMPAT_NO_ACP1 fails closed.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, two_pins_1_3, false, true, false, 600);
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true, true, 600);
        const auto cb = [](void*, SRTSOCKET ns, int, const sockaddr*,
                            const char*) -> int {
            const int compat = 1;
            return srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                &compat, sizeof(compat));
        };
        REQUIRE_EQ(srt_listen_callback(g.listener, cb, nullptr), 0);
        g.listen();
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    }

    // 3. Valid key #3 attempting PASSWORDLESS against a child pinned to key #1
    //    fails closed.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, pub1, true, false, false, 600);
        M1PeerGuard::configure_base(g.caller, 3, pub2, true, false, false, 600);
        g.listen();
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    }

    // 4. Denied mode for valid pinned peer: key #1 is authorized only for
    //    HYBRID_PSK, offers 0x03 or 0x00. Test both (a) leaving child at
    //    HYBRID_PSK (library rejects with SRT_ESECFAIL / SRT_REJ_UNSECURE) and
    //    (b) callback actively denying with custom rejection code (SRT_ECONNREJ).
    for (const bool offer_pwless : {true, false}) {
        for (const bool explicit_callback_deny : {false, true}) {
            M1PeerGuard g;
            M1PeerGuard::configure_base(
                g.listener, 2, pub1, false, true, false, 600);
            M1PeerGuard::configure_base(g.caller, 1, pub2, offer_pwless,
                !offer_pwless, !offer_pwless, 600);
            struct DenyCtx {
                bool explicit_deny;
            } dctx {.explicit_deny = explicit_callback_deny};
            const auto cb = [](void* opaque, SRTSOCKET ns, int, const sockaddr*,
                                const char*) -> int {
                const auto* ctx = static_cast<const DenyCtx*>(opaque);
                std::uint32_t flags = 0xffU;
                int size = sizeof(flags);
                if (srt_getsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS,
                        &flags, &size)
                        != 0
                    || flags != ROBOTWEAX_SRT_PEERAUTH_FLAG_ACP1_CONTROLS) {
                    if (ctx->explicit_deny) {
                        (void)srt_setrejectreason(
                            ns, SRT_REJC_PREDEFINED + 403);
                        return -1;
                    }
                    // Keep HYBRID_PSK & passphrase intact; library rejects
                    // offered flag mismatch with SRT_REJ_UNSECURE.
                    return 0;
                }
                return 0;
            };
            REQUIRE_EQ(srt_listen_callback(g.listener, cb, &dctx), 0);
            g.listen();
            REQUIRE_EQ(g.connect(), SRT_ERROR);
            if (explicit_callback_deny) {
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ECONNREJ);
                REQUIRE_EQ(
                    srt_getrejectreason(g.caller), SRT_REJC_PREDEFINED + 403);
            } else {
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
                REQUIRE_EQ(srt_getrejectreason(g.caller), SRT_REJ_UNSECURE);
            }
        }
    }

    // 5. Caller with 2 pinned relay keys (old key #3 + active relay key #2)
    //    succeeds in HYBRID_PSK, PASSWORDLESS, and COMPAT_NO_ACP1 (hitless
    //    relay listener-key rollover).
    for (const int variant : {0, 1, 2}) {
        const bool pwless = variant == 1;
        const bool compat = variant == 2;
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, pub1, pwless, !pwless, false);
        M1PeerGuard::configure_base(
            g.caller, 1, two_pins_3_2, pwless, !pwless, compat);
        if (compat) {
            const auto cb = [](void*, SRTSOCKET ns, int, const sockaddr*,
                                const char*) -> int {
                const int on = 1;
                return srt_setsockflag(ns,
                    SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &on, sizeof(on));
            };
            REQUIRE_EQ(srt_listen_callback(g.listener, cb, nullptr), 0);
        }
        g.listen();
        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        std::array<std::byte, 64> peer {};
        int sz = static_cast<int>(peer.size());
        REQUIRE_EQ(srt_getsockflag(g.caller, SRTO_ROBOTWEAX_PEERAUTH_PEER,
                       peer.data(), &sz),
            0);
        REQUIRE_EQ(peer, pub2);
        M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
    }
}

TEST(peer_auth_m1_mixed_listener_passwordless_setting_orders_and_receive_only)
{
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);
    const auto pub3 = public_key(3);
    std::array<std::byte, 128> listener_pins {};
    std::copy(pub1.begin(), pub1.end(), listener_pins.begin());
    std::copy(pub3.begin(), pub3.end(), listener_pins.begin() + 64);

    // 1. Single mixed HYBRID_PSK listener (SESSIONAUTH=1 + passphrase + 2 pins)
    //    serves HYBRID_PSK (key #1) AND PASSWORDLESS (key #3) under BOTH
    //    callback option-setting orders (and with SESSIONAUTH kept 1 or set 0).
    for (const int order : {0, 1, 2}) {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, listener_pins, false, true);
        struct Policy {
            int order;
            std::array<std::byte, 64> pin1;
            std::array<std::byte, 64> pin3;
            pa::Digest id3;
        } policy {.order = order, .pin1 = pub1, .pin3 = pub3, .id3 = {}};
        REQUIRE_EQ(
            default_crypto_provider().sha256(pub3, policy.id3), Error::none);
        const auto cb = [](void* opaque, SRTSOCKET ns, int, const sockaddr*,
                            const char*) -> int {
            auto* p = static_cast<Policy*>(opaque);
            pa::Digest offered {};
            int sz = static_cast<int>(offered.size());
            std::uint32_t flags = 0;
            int fsz = sizeof(flags);
            if (srt_getsockflag(
                    ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED, offered.data(), &sz)
                    != 0
                || srt_getsockflag(
                       ns, SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS, &flags, &fsz)
                    != 0)
                return -1;
            if (offered == p->id3
                && flags
                    == (ROBOTWEAX_SRT_PEERAUTH_FLAG_ACP1_CONTROLS
                        | ROBOTWEAX_SRT_PEERAUTH_FLAG_PASSWORDLESS)) {
                const int pwless = ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
                const int sa_off = 0;
                if (srt_setsockflag(
                        ns, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED, p->pin3.data(), 64)
                    != 0)
                    return -1;
                if (p->order == 0) {
                    // Order A: MODE first, then clear passphrase (keep SESSIONAUTH=1).
                    if (srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                            &pwless, sizeof(pwless))
                            != 0
                        || srt_setsockflag(ns, SRTO_PASSPHRASE, "", 0) != 0)
                        return -1;
                } else if (p->order == 1) {
                    // Order B: clear passphrase first, then MODE (keep SESSIONAUTH=1).
                    if (srt_setsockflag(ns, SRTO_PASSPHRASE, "", 0) != 0
                        || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                               &pwless, sizeof(pwless))
                            != 0)
                        return -1;
                } else {
                    // Order C: turn SESSIONAUTH=0, clear passphrase, then MODE.
                    if (srt_setsockflag(ns, SRTO_ROBOTWEAX_SESSIONAUTH, &sa_off,
                            sizeof(sa_off))
                            != 0
                        || srt_setsockflag(ns, SRTO_PASSPHRASE, "", 0) != 0
                        || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                               &pwless, sizeof(pwless))
                            != 0)
                        return -1;
                }
                return 0;
            }
            if (flags == ROBOTWEAX_SRT_PEERAUTH_FLAG_ACP1_CONTROLS) {
                return srt_setsockflag(
                    ns, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED, p->pin1.data(), 64);
            }
            return -1;
        };
        REQUIRE_EQ(srt_listen_callback(g.listener, cb, &policy), 0);
        g.listen();

        // First: HYBRID_PSK caller (key #1).
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true);
        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
        REQUIRE_EQ(srt_close(g.child), 0);
        g.child = SRT_INVALID_SOCK;
        REQUIRE_EQ(srt_close(g.caller), 0);
        g.caller = srt_create_socket();
        REQUIRE(g.caller != SRT_INVALID_SOCK);

        // Second: PASSWORDLESS caller (key #3) on the exact same listener!
        M1PeerGuard::configure_base(g.caller, 3, pub2, true, false);
        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        REQUIRE(M1PeerGuard::acp1_active(g.caller));
        REQUIRE(M1PeerGuard::acp1_active(g.child));
        M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
    }

    // 2. Non-empty passphrase with PASSWORDLESS fails setup (SRT_ESECFAIL).
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true);
        const int pwless = ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS;
        REQUIRE_EQ(srt_setsockflag(g.caller, SRTO_ROBOTWEAX_PEERAUTH_MODE,
                       &pwless, sizeof(pwless)),
            0);
        g.listen();
        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
    }

    // 3. PASSWORDLESS enforces SRTO_KMREFRESHRATE >= 3 even with empty passphrase.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false);
        const int bad_refresh = 2;
        REQUIRE_EQ(srt_setsockflag(g.caller, SRTO_KMREFRESHRATE, &bad_refresh,
                       sizeof(bad_refresh)),
            SRT_ERROR);
    }

    // 4. Receive-only PASSWORDLESS (SRTO_SENDER = 0, SESSIONAUTH = 0) completes
    //    both directional KM exchanges before publication (#575 exemption).
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false);
        const int recv_only = 0;
        REQUIRE_EQ(srt_setsockflag(
                       g.caller, SRTO_SENDER, &recv_only, sizeof(recv_only)),
            0);
        g.listen();
        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        REQUIRE(M1PeerGuard::acp1_active(g.caller));
        REQUIRE(M1PeerGuard::acp1_active(g.child));
        // Both directions secured before publication despite SRTO_SENDER=0.
        {
            const auto rec = compat::SocketRegistry::instance().find(g.caller);
            REQUIRE(rec != nullptr);
            std::lock_guard lock(rec->mutex);
            REQUIRE(rec->crypto != nullptr);
            REQUIRE(rec->crypto->ready_to_send_data());
            REQUIRE_EQ(rec->crypto->receiver_state(), CryptoState::secured);
        }
        std::array<char, 1500> buf {};
        REQUIRE_EQ(srt_sendmsg(g.child, "rx-only-pwless", 14, -1, 0), 14);
        REQUIRE_EQ(
            srt_recvmsg(g.caller, buf.data(), static_cast<int>(buf.size())),
            14);
        REQUIRE_EQ(std::string_view(buf.data(), 14),
            std::string_view("rx-only-pwless"));
    }
}

TEST(peer_auth_m1_passwordless_sessionauth_off_km_and_fec_gates)
{
    const peer_auth_test::ScopedMinimumRefreshRateOverride refresh_override {
        16};
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);
    M1PeerGuard g;
    M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
    M1PeerGuard::configure_base(g.caller, 1, pub2, true, false);
    constexpr std::string_view filter = "fec,cols:4,rows:1,arq:never";
    for (const auto sock : {g.listener, g.caller}) {
        const int refresh = 16, preannounce = 4, latency = 80;
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_KMPREANNOUNCE, &preannounce,
                       sizeof(preannounce)),
            0);
        REQUIRE_EQ(srt_setsockflag(
                       sock, SRTO_KMREFRESHRATE, &refresh, sizeof(refresh)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(sock, SRTO_LATENCY, &latency, sizeof(latency)), 0);
        REQUIRE_EQ(srt_setsockflag(sock, SRTO_PACKETFILTER, filter.data(),
                       static_cast<int>(filter.size())),
            0);
    }
    g.listen();
    const auto listener_ep = IpEndpoint::loopback(ntohs(g.address.sin_port));
    UdpSocket relay;
    REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
    const auto relay_ep = relay.local_endpoint();
    REQUIRE(relay_ep);
    g.address.sin_port = htons(relay_ep.endpoint.port);

    std::atomic<unsigned> wrapped_km {0}, bare_km_seen {0}, dropped_data {0},
        forged_fec_sent {0}, genuine_fec_seen {0};
    std::atomic<bool> injected_bare_km {false}, io_failed {false};
    std::jthread forwarding([&](std::stop_token stop) {
        IpEndpoint caller_ep {};
        bool have_caller = false;
        unsigned caller_data_seen = 0;
        std::array<std::byte, 1500> wire {};
        while (!stop.stop_requested()) {
            if (!relay.wait_readable(10).ready)
                continue;
            const auto rx = relay.receive_from(wire);
            if (!rx) {
                io_failed = true;
                return;
            }
            const bool from_listener = rx.peer == listener_ep;
            if (!from_listener) {
                caller_ep = rx.peer;
                have_caller = true;
            }
            if (!have_caller)
                continue;
            const auto bytes = std::span {wire}.first(rx.bytes_transferred);
            const auto dest = from_listener ? caller_ep : listener_ep;
            bool wrapped = false;
            const auto ctrl = inspect_control_packet(bytes, &wrapped);
            if (ctrl.has_value()
                && ctrl->control.type == ControlType::user_defined) {
                const auto sub = ctrl->control.subtype;
                if (sub == key_material_request_subtype
                    || sub == key_material_response_subtype) {
                    ++bare_km_seen;
                } else if (sub == authenticated_key_request_subtype
                    || sub == authenticated_key_response_subtype) {
                    if (!wrapped)
                        ++bare_km_seen;
                    else
                        ++wrapped_km;
                }
            }
            const auto pkt = decode_packet(bytes);
            if (pkt && pkt.packet.kind == PacketKind::data && !from_listener) {
                if (pkt.packet.data.message_number != 0) {
                    ++caller_data_seen;
                    // Inject forged bare subtype-3 KMREQ and subtype-4 KMRSP
                    // directly to listener and caller to verify unconditional
                    // drop even when SRTO_ROBOTWEAX_SESSIONAUTH == false.
                    if (!injected_bare_km.exchange(true)) {
                        for (const std::uint16_t bare_sub :
                            {key_material_request_subtype,
                                key_material_response_subtype}) {
                            std::array<std::byte, 32> fake_body {};
                            fake_body[0] = std::byte {0x12};
                            std::array<std::byte, 64> forged {};
                            MutablePacketView v {};
                            v.kind = PacketKind::control;
                            v.control.type = ControlType::user_defined;
                            v.control.subtype = bare_sub;
                            v.control.destination_socket_id =
                                pkt.packet.data.destination_socket_id;
                            v.payload = fake_body;
                            const auto enc = encode_packet(v, forged);
                            if (enc) {
                                (void)relay.send_to(
                                    std::span {forged}.first(enc.bytes_written),
                                    listener_ep);
                            }
                        }
                    }
                    if (caller_data_seen == 2U) {
                        ++dropped_data;
                        continue;
                    }
                } else {
                    ++genuine_fec_seen;
                    if (forged_fec_sent.load() == 0U) {
                        // Flip MAC byte in FEC parity and inject forged copy
                        // first; it must be dropped without poisoning recovery.
                        wire[rx.bytes_transferred - 1] ^= std::byte {1};
                        (void)relay.send_to(bytes, dest);
                        wire[rx.bytes_transferred - 1] ^= std::byte {1};
                        ++forged_fec_sent;
                    }
                }
            }
            if (!relay.send_to(bytes, dest)) {
                io_failed = true;
                return;
            }
        }
    });

    REQUIRE_EQ(g.connect(), 0);
    g.child = srt_accept(g.listener, nullptr, nullptr);
    REQUIRE(g.child != SRT_INVALID_SOCK);

    // Send 20 packets across multiple FEC rows and at least one key rotation.
    for (int i = 0; i < 20; ++i) {
        std::array<char, 48> payload {};
        payload.fill(static_cast<char>('A' + (i % 26)));
        REQUIRE_EQ(srt_sendmsg(g.caller, payload.data(),
                       static_cast<int>(payload.size()), -1, 0),
            static_cast<int>(payload.size()));
    }
    for (int i = 0; i < 20; ++i) {
        std::array<char, 48> expected {};
        expected.fill(static_cast<char>('A' + (i % 26)));
        std::array<char, 1500> got {};
        REQUIRE_EQ(
            srt_recvmsg(g.child, got.data(), static_cast<int>(got.size())),
            static_cast<int>(expected.size()));
        REQUIRE_EQ(
            std::memcmp(got.data(), expected.data(), expected.size()), 0);
    }
    REQUIRE(!io_failed.load());
    REQUIRE_EQ(bare_km_seen.load(), 0U);
    REQUIRE(wrapped_km.load() >= 4U);
    REQUIRE(injected_bare_km.load());
    REQUIRE_EQ(dropped_data.load(), 1U);
    REQUIRE_EQ(forged_fec_sent.load(), 1U);
    REQUIRE(genuine_fec_seen.load() >= 1U);
}

TEST(peer_auth_m1_km_retry_outer_replay_handoff_and_corrupted_unwrap)
{
    const peer_auth_test::ScopedMinimumRefreshRateOverride refresh_override {8};
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);

    // Part A: Setup lost-KMRSP retry (fresh outer 0x7f05 around same inner
    // 0x7f03), post-handoff outer 0x7f05 replay drop, AND post-handoff runtime
    // rotation lost-KMRSP retry — all with zero extra KEK unwraps.
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false);
        for (const auto sock : {g.listener, g.caller}) {
            const int refresh = 8, preannounce = 2;
            REQUIRE_EQ(srt_setsockflag(sock, SRTO_KMPREANNOUNCE, &preannounce,
                           sizeof(preannounce)),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           sock, SRTO_KMREFRESHRATE, &refresh, sizeof(refresh)),
                0);
        }
        g.listen();
        const auto listener_ep =
            IpEndpoint::loopback(ntohs(g.address.sin_port));
        UdpSocket relay;
        REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
        const auto relay_ep = relay.local_endpoint();
        REQUIRE(relay_ep);
        g.address.sin_port = htons(relay_ep.endpoint.port);

        std::mutex capture_mutex;
        std::vector<std::byte> captured_setup_kmreq;
        std::atomic<unsigned> setup_kmreq_seen {0};
        std::atomic<unsigned> runtime_kmrsp_dropped {0};
        std::atomic<bool> in_runtime {false};
        std::atomic<bool> dropped_setup_kmrsp {false};
        std::atomic<bool> io_failed {false};

        std::jthread forwarding([&](std::stop_token stop) {
            IpEndpoint caller_ep {};
            bool have_caller = false;
            std::array<std::byte, 1500> wire {};
            while (!stop.stop_requested()) {
                if (!relay.wait_readable(10).ready)
                    continue;
                const auto rx = relay.receive_from(wire);
                if (!rx) {
                    io_failed = true;
                    return;
                }
                const bool from_listener = rx.peer == listener_ep;
                if (!from_listener) {
                    caller_ep = rx.peer;
                    have_caller = true;
                }
                if (!have_caller)
                    continue;
                const auto bytes = std::span {wire}.first(rx.bytes_transferred);
                const auto dest = from_listener ? caller_ep : listener_ep;
                bool wrapped = false;
                const auto ctrl = inspect_control_packet(bytes, &wrapped);
                if (ctrl.has_value() && wrapped
                    && ctrl->control.type == ControlType::user_defined) {
                    if (!from_listener
                        && ctrl->control.subtype
                            == authenticated_key_request_subtype
                        && !in_runtime.load()) {
                        ++setup_kmreq_seen;
                        std::lock_guard lock(capture_mutex);
                        if (captured_setup_kmreq.empty())
                            captured_setup_kmreq.assign(
                                bytes.begin(), bytes.end());
                    }
                    if (from_listener
                        && ctrl->control.subtype
                            == authenticated_key_response_subtype) {
                        if (!in_runtime.load()
                            && !dropped_setup_kmrsp.exchange(true)) {
                            // Force caller setup KMREQ retry with fresh 0x7f05!
                            continue;
                        }
                        if (in_runtime.load()
                            && runtime_kmrsp_dropped.load() == 0U) {
                            ++runtime_kmrsp_dropped;
                            // Force caller runtime rotation retry with fresh
                            // outer 0x7f05 around same inner 0x7f03!
                            continue;
                        }
                    }
                }
                if (!relay.send_to(bytes, dest)) {
                    io_failed = true;
                    return;
                }
            }
        });

        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        REQUIRE(dropped_setup_kmrsp.load());
        // Caller retried setup KMREQ in a fresh 0x7f05 after lost KMRSP.
        REQUIRE(setup_kmreq_seen.load() >= 2U);

        // Verify listener performed exactly 1 setup unwrap (retry used cache!).
        const auto child_rec = compat::SocketRegistry::instance().find(g.child);
        REQUIRE(child_rec != nullptr);
        REQUIRE_EQ(
            compat::PeerAuthenticationRuntimeTestAccess::with_crypto(*child_rec,
                [](const CryptoSession& crypto) {
                    return crypto.peer_auth_rx_kek_unwraps();
                }),
            1U);

        // Re-inject exact captured setup 0x7f05(0x7f03) after handoff: must be
        // silently dropped by outer 0x7f05 replay window (0 budget impact).
        {
            std::vector<std::byte> old_envelope;
            {
                std::lock_guard lock(capture_mutex);
                old_envelope = captured_setup_kmreq;
            }
            REQUIRE(!old_envelope.empty());
            REQUIRE(relay.send_to(old_envelope, listener_ep));
        }

        // Now drive runtime rotations while dropping the first runtime KMRSP!
        in_runtime.store(true);
        std::array<char, 1500> rx_buf {};
        for (int i = 0; i < 16; ++i) {
            std::array<char, 32> msg {};
            msg.fill(static_cast<char>('0' + (i % 10)));
            REQUIRE_EQ(srt_sendmsg(g.caller, msg.data(),
                           static_cast<int>(msg.size()), -1, 0),
                static_cast<int>(msg.size()));
            REQUIRE_EQ(srt_recvmsg(g.child, rx_buf.data(),
                           static_cast<int>(rx_buf.size())),
                static_cast<int>(msg.size()));
            REQUIRE_EQ(std::memcmp(rx_buf.data(), msg.data(), msg.size()), 0);
        }
        REQUIRE(!io_failed.load());
        REQUIRE_EQ(runtime_kmrsp_dropped.load(), 1U);
        // Listener unwraps must match caller wraps (retries consumed 0 unwraps).
        const auto caller_rec =
            compat::SocketRegistry::instance().find(g.caller);
        REQUIRE(caller_rec != nullptr);
        const auto caller_wraps =
            compat::PeerAuthenticationRuntimeTestAccess::with_crypto(
                *caller_rec, [](const CryptoSession& crypto) {
                    return crypto.peer_auth_tx_kek_wraps();
                });
        const auto listener_unwraps =
            compat::PeerAuthenticationRuntimeTestAccess::with_crypto(
                *child_rec, [](const CryptoSession& crypto) {
                    return crypto.peer_auth_rx_kek_unwraps();
                });
        REQUIRE(caller_wraps >= 2U);
        REQUIRE_EQ(listener_unwraps, caller_wraps);
    }

    // Part B: Authenticated 0x7f05(0x7f03) carrying corrupted RFC 3394 wrapped
    // payload fails unwrap_key() and terminates the connection immediately
    // (NIST SP 800-38F Appendix A.3).
    {
        M1PeerGuard g;
        M1PeerGuard::configure_base(g.listener, 2, pub1, true, false);
        M1PeerGuard::configure_base(g.caller, 1, pub2, true, false);
        g.listen();
        REQUIRE_EQ(g.connect(), 0);
        g.child = srt_accept(g.listener, nullptr, nullptr);
        REQUIRE(g.child != SRT_INVALID_SOCK);
        M1PeerGuard::verify_bidirectional_data(g.caller, g.child);

        // Craft a structurally valid KMREQ with flipped wrapped-key bytes,
        // authenticated under the live session's genuine key(4) and key(7).
        const auto caller_rec =
            compat::SocketRegistry::instance().find(g.caller);
        const auto child_rec = compat::SocketRegistry::instance().find(g.child);
        REQUIRE(caller_rec != nullptr && child_rec != nullptr);
        std::array<std::byte, 512> outer_wire {};
        std::size_t outer_size = 0;
        IpEndpoint peer_ep {};
        std::shared_ptr<compat::DatagramChannel> channel;
        std::uint32_t peer_socket_id = 0;
        {
            std::lock_guard lock(caller_rec->mutex);
            peer_socket_id = caller_rec->peer_protocol_socket_id;
            peer_ep = caller_rec->peer_endpoint;
            channel = caller_rec->channel;
        }
        compat::PeerAuthenticationRuntimeTestAccess::with_crypto(
            *caller_rec, [&](CryptoSession& crypto) {
                auto* auth = crypto.session_authentication();
                REQUIRE(auth != nullptr);
                std::array<std::byte, srt_salt_size> salt_bytes {};
                salt_bytes[0] = std::byte {0x11};
                std::array<std::byte, 24> bad_wrapped {};
                bad_wrapped.fill(std::byte {0x5a});
                KeyMaterialView km {};
                km.keys = EncryptionKey::odd;
                km.cipher = KeyMaterialCipher::aes_gcm;
                km.authentication = KeyMaterialAuthentication::aes_gcm;
                km.key_length = 16;
                km.salt = salt_bytes;
                km.wrapped_keys = bad_wrapped;
                std::array<std::byte, maximum_key_material_size> raw_km {};
                const auto enc_km = encode_key_material(km, raw_km);
                REQUIRE(enc_km);
                std::array<std::byte,
                    maximum_key_material_size + authenticated_key_overhead>
                    inner_payload {};
                std::size_t inner_payload_size = 0;
                REQUIRE_EQ(auth->seal(false,
                               std::span {raw_km}.first(enc_km.bytes_written),
                               inner_payload, inner_payload_size),
                    Error::none);
                MutablePacketView inner_pkt {};
                inner_pkt.kind = PacketKind::control;
                inner_pkt.control.type = ControlType::user_defined;
                inner_pkt.control.subtype = authenticated_key_request_subtype;
                inner_pkt.control.destination_socket_id = peer_socket_id;
                inner_pkt.payload =
                    std::span {inner_payload}.first(inner_payload_size);
                std::array<std::byte, 256> inner_wire {};
                const auto enc_inner = encode_packet(inner_pkt, inner_wire);
                REQUIRE(enc_inner);
                REQUIRE_EQ(auth->seal_control(std::span {inner_wire}.first(
                                                  enc_inner.bytes_written),
                               outer_wire, outer_size),
                    Error::none);
            });
        REQUIRE(channel != nullptr);
        REQUIRE(channel->socket.send_to(
            std::span {outer_wire}.first(outer_size), peer_ep));

        // Listener child must break immediately upon authenticated unwrap failure.
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds {2};
        SRT_SOCKSTATUS st = srt_getsockstate(g.child);
        while (
            st != SRTS_BROKEN && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
            st = srt_getsockstate(g.child);
        }
        REQUIRE_EQ(st, SRTS_BROKEN);
    }
}

namespace {
bool mutate_peer_auth_record_byte(std::span<std::byte> datagram,
    std::size_t record_offset, std::byte replacement) noexcept
{
    for (std::size_t off = packet_header_size + handshake_size;
        off + 8U <= datagram.size();) {
        const std::uint16_t ext_type = static_cast<std::uint16_t>(
            (std::to_integer<unsigned>(datagram[off]) << 8U)
            | std::to_integer<unsigned>(datagram[off + 1U]));
        const std::uint16_t ext_words = static_cast<std::uint16_t>(
            (std::to_integer<unsigned>(datagram[off + 2U]) << 8U)
            | std::to_integer<unsigned>(datagram[off + 3U]));
        const std::size_t ext_bytes = static_cast<std::size_t>(ext_words) * 4U;
        if (ext_type == pa::record_type) {
            if (record_offset >= ext_bytes
                || off + 4U + record_offset >= datagram.size())
                return false;
            datagram[off + 4U + record_offset] = replacement;
            return true;
        }
        off += 4U + ext_bytes;
    }
    return false;
}
} // namespace

TEST(peer_auth_m1_flags_mutation_m2_and_m3_fail_closed)
{
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);

    struct MutationCase {
        bool passwordless;
        bool mutate_m3;
        std::uint8_t replacement_flags;
    };
    for (const auto& tc : {
             MutationCase {false, false, 0x00U},
             MutationCase {false, false, 0x03U},
             MutationCase {true, false, 0x01U},
             MutationCase {false, true, 0x00U},
             MutationCase {false, true, 0x03U},
             MutationCase {true, true, 0x01U},
         }) {
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, pub1, tc.passwordless, !tc.passwordless, false, 700);
        M1PeerGuard::configure_base(
            g.caller, 1, pub2, tc.passwordless, !tc.passwordless, false, 700);
        g.listen();

        const auto listener_ep =
            IpEndpoint::loopback(ntohs(g.address.sin_port));
        UdpSocket relay;
        REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
        const auto relay_ep = relay.local_endpoint();
        REQUIRE(relay_ep);
        g.address.sin_port = htons(relay_ep.endpoint.port);

        std::atomic<bool> mutated {false};
        std::jthread mitm([&](std::stop_token stop) {
            IpEndpoint caller_ep {};
            bool have_caller = false;
            std::array<std::byte, 1500> wire {};
            while (!stop.stop_requested()) {
                if (!relay.wait_readable(10).ready)
                    continue;
                const auto rx = relay.receive_from(wire);
                if (!rx)
                    return;
                const bool from_listener = rx.peer == listener_ep;
                if (!from_listener) {
                    caller_ep = rx.peer;
                    have_caller = true;
                }
                if (!have_caller)
                    continue;
                auto bytes = std::span {wire}.first(rx.bytes_transferred);
                const auto hs = decode_handshake_datagram(bytes);
                if (hs && hs.message.has_peer_authentication) {
                    const bool target_m2 = !tc.mutate_m3 && from_listener
                        && hs.message.packet.request
                            == HandshakeRequest::conclusion;
                    const bool target_m3 = tc.mutate_m3 && !from_listener
                        && hs.message.packet.request
                            == HandshakeRequest::agreement;
                    if ((target_m2 || target_m3)
                        && mutate_peer_auth_record_byte(bytes, 3U,
                            static_cast<std::byte>(tc.replacement_flags))) {
                        mutated.store(true);
                    }
                }
                (void)relay.send_to(
                    bytes, from_listener ? caller_ep : listener_ep);
            }
        });

        REQUIRE_EQ(g.connect(), SRT_ERROR);
        REQUIRE(mutated.load());
        if (!tc.mutate_m3)
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(g.listener, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        REQUIRE_EQ(srt_accept(g.listener, nullptr, nullptr), SRT_INVALID_SOCK);
    }

    // Exchange-level determinism check for mutated M2 and M3 Flags bytes.
    for (const std::uint8_t flags : {pa::flag_acp1_controls,
             static_cast<std::uint8_t>(
                 pa::flag_acp1_controls | pa::flag_passwordless)}) {
        const auto secret = (flags & pa::flag_passwordless) != 0U
            ? std::span<const std::byte> {}
            : passphrase();
        {
            Pair p;
            REQUIRE_EQ(p.caller.configure(scalar(1), public_key(2), {}, flags),
                Error::none);
            REQUIRE_EQ(
                p.listener.configure(scalar(2), public_key(1), {}, flags),
                Error::none);
            p.offer();
            p.response();
            auto bad_m2 = p.m2;
            bad_m2[55] = std::byte {0x00};
            pa::Record r;
            REQUIRE_EQ(p.caller.prepare_confirmation(bad_m2, r),
                Error::authentication_failure);
            REQUIRE(p.caller.failed());
            REQUIRE(p.caller.session_key().empty());
            REQUIRE(p.caller.control_key(true).empty());
            REQUIRE(p.caller.control_key(false).empty());
        }
        {
            Pair p;
            REQUIRE_EQ(p.caller.configure(scalar(1), public_key(2), {}, flags),
                Error::none);
            REQUIRE_EQ(
                p.listener.configure(scalar(2), public_key(1), {}, flags),
                Error::none);
            p.offer();
            p.response();
            pa::Record r;
            REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, r), Error::none);
            p.m3 = packet(r);
            REQUIRE_EQ(p.caller.seal_confirmation(p.m3, secret), Error::none);
            auto bad_m3 = p.m3;
            bad_m3[55] = std::byte {0x00};
            REQUIRE_EQ(p.listener.accept_confirmation(bad_m3, secret),
                Error::authentication_failure);
            REQUIRE(!p.listener.ready_for_key_exchange());
            REQUIRE(p.listener.session_key().empty());
            REQUIRE(p.listener.control_key(true).empty());
            REQUIRE(p.listener.control_key(false).empty());
        }
    }
}

TEST(peer_auth_m1_high_s_and_forged_signature_skip_pbkdf2)
{
    const auto flags = pa::flag_acp1_controls;

    // 1. M2 high-S signature with attacker-recomputed confirm_L tag: rejected
    //    before ECDSA verification and before any PBKDF2 passphrase derivation.
    {
        Pair p;
        p.lp.fixed_ephemeral = 4;
        REQUIRE_EQ(p.caller.configure(scalar(1), public_key(2), {}, flags),
            Error::none);
        REQUIRE_EQ(p.listener.configure(scalar(2), public_key(1), {}, flags),
            Error::none);
        p.offer();
        p.response();
        pa::Record offer {}, response {};
        REQUIRE_EQ(pa::decode_record(std::span {p.m1}.subspan(52), offer),
            Error::none);
        REQUIRE_EQ(pa::decode_record(std::span {p.m2}.subspan(52), response),
            Error::none);
        negate_s(response.signature);
        REQUIRE(!pa::canonical_signature(response.signature));
        std::unique_ptr<P256Key> attacker;
        REQUIRE_EQ(p.lp.real.import_p256_key(scalar(4), attacker), Error::none);
        pa::Digest shared {}, hash {};
        REQUIRE_EQ(attacker->agree(offer.public_key, shared), Error::none);
        REQUIRE_EQ(
            pa::listener_transcript(p.lp.real, p.m1, p.m2, hash), Error::none);
        pa::KeySchedule attack(p.lp.real);
        REQUIRE_EQ(attack.start(shared, hash), Error::none);
        REQUIRE_EQ(attack.listener_confirmation(
                       response.signature, response.confirmation),
            Error::none);
        std::size_t n = 0;
        REQUIRE_EQ(pa::encode_record(response, std::span {p.m2}.subspan(52), n),
            Error::none);
        pa::Record confirmation {};
        REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, confirmation),
            Error::authentication_failure);
        REQUIRE_EQ(p.cp.verifications, 0U);
        REQUIRE_EQ(p.cp.derivations, 0U);
        REQUIRE(p.caller.failed());
    }

    // 2. M2 forged canonical signature with attacker-recomputed confirm_L tag:
    //    ECDSA verification fails and PBKDF2 invocation count remains 0.
    {
        Pair p;
        p.lp.fixed_ephemeral = 4;
        REQUIRE_EQ(p.caller.configure(scalar(1), public_key(2), {}, flags),
            Error::none);
        REQUIRE_EQ(p.listener.configure(scalar(2), public_key(1), {}, flags),
            Error::none);
        p.offer();
        p.response();
        pa::Record offer {}, response {};
        REQUIRE_EQ(pa::decode_record(std::span {p.m1}.subspan(52), offer),
            Error::none);
        REQUIRE_EQ(pa::decode_record(std::span {p.m2}.subspan(52), response),
            Error::none);
        response.signature[0] ^= std::byte {0x01};
        REQUIRE(pa::canonical_signature(response.signature));
        std::unique_ptr<P256Key> attacker;
        REQUIRE_EQ(p.lp.real.import_p256_key(scalar(4), attacker), Error::none);
        pa::Digest shared {}, hash {};
        REQUIRE_EQ(attacker->agree(offer.public_key, shared), Error::none);
        REQUIRE_EQ(
            pa::listener_transcript(p.lp.real, p.m1, p.m2, hash), Error::none);
        pa::KeySchedule attack(p.lp.real);
        REQUIRE_EQ(attack.start(shared, hash), Error::none);
        REQUIRE_EQ(attack.listener_confirmation(
                       response.signature, response.confirmation),
            Error::none);
        std::size_t n = 0;
        REQUIRE_EQ(pa::encode_record(response, std::span {p.m2}.subspan(52), n),
            Error::none);
        pa::Record confirmation {};
        REQUIRE_EQ(p.caller.prepare_confirmation(p.m2, confirmation),
            Error::authentication_failure);
        REQUIRE_EQ(p.cp.verifications, 1U);
        REQUIRE_EQ(p.cp.derivations, 0U);
        REQUIRE(p.caller.failed());
    }

    // 3. M3 high-S signature and M3 forged canonical signature: listener
    //    rejects both before Stage 2 with PBKDF2 invocation count == 0, while
    //    genuine M3 still succeeds afterwards with PBKDF2 count == 1.
    {
        Pair p;
        REQUIRE_EQ(p.caller.configure(scalar(1), public_key(2), {}, flags),
            Error::none);
        REQUIRE_EQ(p.listener.configure(scalar(2), public_key(1), {}, flags),
            Error::none);
        p.offer();
        p.response();
        p.confirmation();
        REQUIRE_EQ(p.cp.derivations, 1U);
        REQUIRE_EQ(p.lp.derivations, 0U);

        // High-S M3: rejected before ECDSA verify and before PBKDF2.
        auto high_s_m3 = p.m3;
        negate_s(std::span<std::byte, 64>(high_s_m3.data() + 60, 64));
        const auto verifications_before = p.lp.verifications;
        REQUIRE_EQ(p.listener.accept_confirmation(high_s_m3, passphrase()),
            Error::authentication_failure);
        REQUIRE_EQ(p.lp.verifications, verifications_before);
        REQUIRE_EQ(p.lp.derivations, 0U);
        REQUIRE(!p.listener.ready_for_key_exchange());

        // Forged canonical M3: ECDSA verify fails, PBKDF2 still 0.
        auto forged_m3 = p.m3;
        forged_m3[60] ^= std::byte {0x01};
        REQUIRE(pa::canonical_signature(
            std::span<const std::byte, 64>(forged_m3.data() + 60, 64)));
        REQUIRE_EQ(p.listener.accept_confirmation(forged_m3, passphrase()),
            Error::authentication_failure);
        REQUIRE_EQ(p.lp.verifications, verifications_before + 1U);
        REQUIRE_EQ(p.lp.derivations, 0U);
        REQUIRE(!p.listener.ready_for_key_exchange());

        // Genuine M3 completes cleanly and runs PBKDF2 exactly once.
        REQUIRE_EQ(
            p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
        REQUIRE_EQ(p.lp.derivations, 1U);
        REQUIRE(p.listener.ready_for_key_exchange());
    }
}

TEST(peer_auth_m1_reserved_suite_two_refused_decode_and_live)
{
    // 1. Decode rejects reserved suite ID 2 (P-256 + ML-KEM) across all
    //    messages and all allowlisted M1 Flags values.
    for (const auto msg : {pa::Message::offer, pa::Message::response,
             pa::Message::confirmation}) {
        for (const std::uint8_t flags :
            {std::uint8_t {0x00}, pa::flag_acp1_controls,
                static_cast<std::uint8_t>(
                    pa::flag_acp1_controls | pa::flag_passwordless)}) {
            pa::Record r {};
            r.message = msg;
            r.flags = flags;
            r.key_length = 16;
            r.nonce.fill(std::byte {0x11});
            r.public_key.fill(std::byte {0x22});
            r.key_identifier.fill(std::byte {0x33});
            r.signature.fill(std::byte {0x44});
            r.confirmation.fill(std::byte {0x55});
            std::array<std::byte, pa::maximum_payload_size> wire {};
            std::size_t n = 0;
            REQUIRE_EQ(pa::encode_record(r, wire, n), Error::none);
            REQUIRE_EQ(wire[2], std::byte {1});
            wire[2] = std::byte {2};
            pa::Record decoded {};
            REQUIRE_EQ(pa::decode_record(std::span {wire}.first(n), decoded),
                Error::invalid_extension);
        }
    }

    // 2. Live handshake refuses suite ID 2 in M1 (caller -> listener) and M2
    //    (listener -> caller) without publishing on either side.
    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);
    for (const bool mutate_m2 : {false, true}) {
        M1PeerGuard g;
        M1PeerGuard::configure_base(
            g.listener, 2, pub1, false, true, false, 700);
        M1PeerGuard::configure_base(g.caller, 1, pub2, false, true, false, 700);
        g.listen();

        const auto listener_ep =
            IpEndpoint::loopback(ntohs(g.address.sin_port));
        UdpSocket relay;
        REQUIRE_EQ(relay.bind(IpEndpoint::loopback(0)), Error::none);
        const auto relay_ep = relay.local_endpoint();
        REQUIRE(relay_ep);
        g.address.sin_port = htons(relay_ep.endpoint.port);

        std::atomic<bool> mutated {false};
        std::jthread mitm([&](std::stop_token stop) {
            IpEndpoint caller_ep {};
            bool have_caller = false;
            std::array<std::byte, 1500> wire {};
            while (!stop.stop_requested()) {
                if (!relay.wait_readable(10).ready)
                    continue;
                const auto rx = relay.receive_from(wire);
                if (!rx)
                    return;
                const bool from_listener = rx.peer == listener_ep;
                if (!from_listener) {
                    caller_ep = rx.peer;
                    have_caller = true;
                }
                if (!have_caller)
                    continue;
                auto bytes = std::span {wire}.first(rx.bytes_transferred);
                const auto hs = decode_handshake_datagram(bytes);
                if (hs && hs.message.has_peer_authentication
                    && hs.message.packet.request == HandshakeRequest::conclusion
                    && from_listener == mutate_m2
                    && mutate_peer_auth_record_byte(bytes, 2U, std::byte {2})) {
                    mutated.store(true);
                }
                (void)relay.send_to(
                    bytes, from_listener ? caller_ep : listener_ep);
            }
        });

        REQUIRE_EQ(g.connect(), SRT_ERROR);
        const int err = srt_getlasterror(nullptr);
        REQUIRE(err == SRT_ESECFAIL || err == SRT_ENOSERVER);
        REQUIRE(mutated.load());
        const bool nonblocking = false;
        REQUIRE_EQ(srt_setsockflag(g.listener, SRTO_RCVSYN, &nonblocking,
                       sizeof(nonblocking)),
            0);
        REQUIRE_EQ(srt_accept(g.listener, nullptr, nullptr), SRT_INVALID_SOCK);
    }
}

TEST(peer_auth_m1_refresh_rate_floor_enforced_at_setup)
{
    REQUIRE_EQ(peer_auth_test::minimum_refresh_rate_override.load(),
        std::uint32_t {0});
    constexpr int floor = static_cast<int>(minimum_peer_auth_key_refresh_rate);
    constexpr int below = floor - 1;
    static_assert(floor == 65'536 && below == 65'535);

    const auto pub1 = public_key(1);
    const auto pub2 = public_key(2);

    const auto configure_peer = [](SRTSOCKET sock, unsigned id,
                                    std::span<const std::byte> trusted,
                                    int variant, int refresh,
                                    bool refresh_first) {
        const bool pwless = variant == 1;
        const bool compat = variant == 2;
        if (refresh_first) {
            REQUIRE_EQ(srt_setsockflag(
                           sock, SRTO_KMREFRESHRATE, &refresh, sizeof(refresh)),
                0);
        }
        M1PeerGuard::configure_base(sock, id, trusted, pwless, !pwless, compat);
        if (!refresh_first) {
            REQUIRE_EQ(srt_setsockflag(
                           sock, SRTO_KMREFRESHRATE, &refresh, sizeof(refresh)),
                0);
        }
    };

    // 1. Caller setup (srt_connect): 65,535 fails SRT_ESECFAIL and 65,536
    //    succeeds in HYBRID_PSK, PASSWORDLESS, and COMPAT_NO_ACP1 under both
    //    option-setting orders.
    for (const int variant : {0, 1, 2}) {
        const bool pwless = variant == 1;
        const bool compat = variant == 2;
        for (const bool refresh_first : {true, false}) {
            // 65,535 refused at srt_connect with SRT_ESECFAIL.
            {
                M1PeerGuard g;
                M1PeerGuard::configure_base(
                    g.listener, 2, pub1, pwless, !pwless, false);
                configure_peer(
                    g.caller, 1, pub2, variant, below, refresh_first);
                g.listen();
                REQUIRE_EQ(g.connect(), SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
            }
            // 65,536 accepted and completes handshake + bidirectional DATA.
            {
                M1PeerGuard g;
                M1PeerGuard::configure_base(
                    g.listener, 2, pub1, pwless, !pwless, false);
                if (compat) {
                    const auto cb = [](void*, SRTSOCKET ns, int,
                                        const sockaddr*, const char*) -> int {
                        const int on = 1;
                        return srt_setsockflag(ns,
                            SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1, &on,
                            sizeof(on));
                    };
                    REQUIRE_EQ(srt_listen_callback(g.listener, cb, nullptr), 0);
                }
                configure_peer(
                    g.caller, 1, pub2, variant, floor, refresh_first);
                g.listen();
                REQUIRE_EQ(g.connect(), 0);
                g.child = srt_accept(g.listener, nullptr, nullptr);
                REQUIRE(g.child != SRT_INVALID_SOCK);
                M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
            }
        }
    }

    // 2. Listener setup (srt_listen): 65,535 fails SRT_ESECFAIL in all modes
    //    and setting orders; 65,536 succeeds in HYBRID_PSK and PASSWORDLESS
    //    (while whole-listener COMPAT_NO_ACP1 stays refused with SRT_ESECFAIL).
    for (const int variant : {0, 1, 2}) {
        const bool pwless = variant == 1;
        const bool compat = variant == 2;
        for (const bool refresh_first : {true, false}) {
            {
                M1PeerGuard g;
                configure_peer(
                    g.listener, 2, pub1, variant, below, refresh_first);
                REQUIRE_EQ(srt_bind(g.listener,
                               reinterpret_cast<const sockaddr*>(&g.address),
                               sizeof(g.address)),
                    0);
                REQUIRE_EQ(srt_listen(g.listener, 8), SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
            }
            {
                M1PeerGuard g;
                configure_peer(
                    g.listener, 2, pub1, variant, floor, refresh_first);
                REQUIRE_EQ(srt_bind(g.listener,
                               reinterpret_cast<const sockaddr*>(&g.address),
                               sizeof(g.address)),
                    0);
                if (compat) {
                    REQUIRE_EQ(srt_listen(g.listener, 8), SRT_ERROR);
                    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
                } else {
                    REQUIRE_EQ(srt_listen(g.listener, 8), 0);
                    int size = sizeof(g.address);
                    REQUIRE_EQ(
                        srt_getsockname(g.listener,
                            reinterpret_cast<sockaddr*>(&g.address), &size),
                        0);
                    M1PeerGuard::configure_base(
                        g.caller, 1, pub2, pwless, !pwless, false);
                    REQUIRE_EQ(g.connect(), 0);
                    g.child = srt_accept(g.listener, nullptr, nullptr);
                    REQUIRE(g.child != SRT_INVALID_SOCK);
                    M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
                }
            }
        }
    }

    // 3. Listener provisional child (end of srt_listen_callback): 65,535 fails
    //    with SRT_ESECFAIL / SRT_REJ_UNSECURE and 65,536 succeeds in
    //    HYBRID_PSK, PASSWORDLESS, and COMPAT_NO_ACP1 across both callback
    //    option-setting orders and listener-inherited refresh rate.
    struct ChildFloorConfig {
        int variant;
        int refresh;
        int order; // 0 = refresh before PEERAUTH, 1 = PEERAUTH before refresh,
        // 2 = inherited from OFF listener
        std::array<std::byte, 64> trusted_caller;
        std::atomic<unsigned> calls {0};
    };
    const auto child_cb = [](void* opaque, SRTSOCKET ns, int, const sockaddr*,
                              const char*) -> int {
        auto* cfg = static_cast<ChildFloorConfig*>(opaque);
        cfg->calls.fetch_add(1U, std::memory_order_relaxed);
        const bool pwless = cfg->variant == 1;
        const bool compat = cfg->variant == 2;
        const int gcm = 2;
        const int required = ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        const int mode = pwless ? ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS
                                : ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK;
        const int session_auth = pwless ? 0 : 1;
        const int compat_on = 1;
        if (cfg->order == 0
            && srt_setsockflag(
                   ns, SRTO_KMREFRESHRATE, &cfg->refresh, sizeof(cfg->refresh))
                != 0)
            return -1;
        if (srt_setsockflag(ns, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)) != 0)
            return -1;
        if (!pwless) {
            constexpr std::string_view pass = "m1 strategy test passphrase";
            if (srt_setsockflag(ns, SRTO_PASSPHRASE, pass.data(),
                    static_cast<int>(pass.size()))
                != 0)
                return -1;
        }
        if (srt_setsockflag(ns, SRTO_ROBOTWEAX_SESSIONAUTH, &session_auth,
                sizeof(session_auth))
                != 0
            || srt_setsockflag(
                   ns, SRTO_ROBOTWEAX_PEERAUTH_KEY, scalar(2).data(), 32)
                != 0
            || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   cfg->trusted_caller.data(), 64)
                != 0
            || srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &required,
                   sizeof(required))
                != 0
            || srt_setsockflag(
                   ns, SRTO_ROBOTWEAX_PEERAUTH_MODE, &mode, sizeof(mode))
                != 0)
            return -1;
        if (compat
            && srt_setsockflag(ns, SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1,
                   &compat_on, sizeof(compat_on))
                != 0)
            return -1;
        if (cfg->order == 1
            && srt_setsockflag(
                   ns, SRTO_KMREFRESHRATE, &cfg->refresh, sizeof(cfg->refresh))
                != 0)
            return -1;
        return 0;
    };

    for (const int variant : {0, 1, 2}) {
        const bool pwless = variant == 1;
        const bool compat = variant == 2;
        for (const int order : {0, 1, 2}) {
            for (const int refresh : {below, floor}) {
                M1PeerGuard g;
                const int timeout_ms = 1200;
                REQUIRE_EQ(srt_setsockflag(g.listener, SRTO_CONNTIMEO,
                               &timeout_ms, sizeof(timeout_ms)),
                    0);
                REQUIRE_EQ(srt_setsockflag(g.listener, SRTO_RCVTIMEO,
                               &timeout_ms, sizeof(timeout_ms)),
                    0);
                REQUIRE_EQ(srt_setsockflag(g.listener, SRTO_SNDTIMEO,
                               &timeout_ms, sizeof(timeout_ms)),
                    0);
                if (order == 2) {
                    REQUIRE_EQ(srt_setsockflag(g.listener, SRTO_KMREFRESHRATE,
                                   &refresh, sizeof(refresh)),
                        0);
                }
                ChildFloorConfig cfg {variant, refresh, order, pub1};
                REQUIRE_EQ(srt_listen_callback(g.listener, child_cb, &cfg), 0);
                M1PeerGuard::configure_base(
                    g.caller, 1, pub2, pwless, !pwless, compat);
                g.listen();
                if (refresh == below) {
                    REQUIRE_EQ(g.connect(), SRT_ERROR);
                    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
                    REQUIRE_EQ(srt_getrejectreason(g.caller), SRT_REJ_UNSECURE);
                    REQUIRE_EQ(cfg.calls.load(), 1U);
                    const bool nonblocking = false;
                    REQUIRE_EQ(srt_setsockflag(g.listener, SRTO_RCVSYN,
                                   &nonblocking, sizeof(nonblocking)),
                        0);
                    REQUIRE_EQ(srt_accept(g.listener, nullptr, nullptr),
                        SRT_INVALID_SOCK);
                } else {
                    REQUIRE_EQ(g.connect(), 0);
                    REQUIRE_EQ(cfg.calls.load(), 1U);
                    g.child = srt_accept(g.listener, nullptr, nullptr);
                    REQUIRE(g.child != SRT_INVALID_SOCK);
                    M1PeerGuard::verify_bidirectional_data(g.caller, g.child);
                }
            }
        }
    }

    // 4. CryptoSession defense-in-depth: start_peer_authentication refuses
    //    65,535 and accepts 65,536 in HYBRID_PSK too.
    {
        Pair p;
        p.configure();
        p.offer(16U);
        p.response();
        p.confirmation();
        REQUIRE_EQ(
            p.listener.accept_confirmation(p.m3, passphrase()), Error::none);
        CryptoSession rejected(
            CryptoConfiguration {
                .passphrase = "runtime test passphrase",
                .mode = CryptoMode::aes_gcm,
                .enable_aes_gcm = true,
                .key_length = 16,
                .refresh_rate_packets = minimum_peer_auth_key_refresh_rate - 1U,
                .preannouncement_packets = default_key_preannouncement,
            },
            p.cp);
        REQUIRE_EQ(
            rejected.start_peer_authentication(p.caller), Error::invalid_state);

        CryptoSession accepted(
            CryptoConfiguration {
                .passphrase = "runtime test passphrase",
                .mode = CryptoMode::aes_gcm,
                .enable_aes_gcm = true,
                .key_length = 16,
                .refresh_rate_packets = minimum_peer_auth_key_refresh_rate,
                .preannouncement_packets = default_key_preannouncement,
            },
            p.cp);
        REQUIRE_EQ(accepted.start_peer_authentication(p.caller), Error::none);
    }
}
