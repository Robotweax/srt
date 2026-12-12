// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "peer_authentication.hpp"
#include "peer_authentication_test_hooks.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_datagram.hpp"

#include <algorithm>
#include <string_view>
#include <vector>

using namespace robotweax::srt;
namespace pa = robotweax::srt::peer_authentication;
namespace {
std::span<const std::byte> bytes(std::string_view s)
{
    return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
}
pa::Digest hex(std::string_view s)
{
    REQUIRE_EQ(s.size(), 64U);
    pa::Digest result {};
    const auto digit = [](char c) {
        return c <= '9' ? c - '0' : c - 'a' + 10;
    };
    for (unsigned i = 0; i < 32; ++i)
        result[i] = std::byte((digit(s[2 * i]) << 4) | digit(s[2 * i + 1]));
    return result;
}
bool zero(std::span<const std::byte> s)
{
    return std::all_of(s.begin(), s.end(), [](auto b) {
        return b == std::byte {};
    });
}
pa::Record record(pa::Message message)
{
    pa::Record r;
    r.message = message;
    r.key_length = 16;
    r.nonce.fill(std::byte {1});
    r.public_key.fill(std::byte {2});
    r.key_identifier.fill(std::byte {3});
    r.signature.fill(std::byte {4});
    r.confirmation.fill(std::byte {5});
    return r;
}
std::vector<std::byte> content(pa::Message message)
{
    std::vector<std::byte> result(pa::content_size(message));
    std::size_t written = 999;
    REQUIRE_EQ(
        pa::encode_record(record(message), result, written), Error::none);
    REQUIRE_EQ(written, result.size());
    return result;
}
std::vector<std::byte> wire(pa::Message message)
{
    auto body = content(message);
    std::vector<std::byte> result(52 + body.size());
    Handshake h;
    h.extension_field = handshake_extension_flag_config;
    h.request = message == pa::Message::confirmation
        ? HandshakeRequest::agreement
        : HandshakeRequest::conclusion;
    REQUIRE_EQ(encode_handshake(h, result), Error::none);
    result[48] = std::byte {0x7f};
    result[49] = std::byte {0x16};
    result[51] = std::byte(body.size() / 4);
    std::copy(body.begin(), body.end(), result.begin() + 52);
    return result;
}
const auto th_l =
    hex("727eace712d5a804b76126a181f58a701a6671b8eceb75baa9441a67e00c1950");
const auto th_c =
    hex("c21cf7993cfbdb5374a1bd956b1f8059316d5eb0204acb8104df7073dc31c242");
const auto hkey2 =
    hex("5c750d58dca2891735e2ed689e4124a51bad63359fd3523b9f8bcdfa11384985");
pa::Digest shared_secret()
{
    pa::Digest result {};
    for (unsigned i = 0; i < 32; ++i)
        result[i] = std::byte(i);
    return result;
}
Error derive(pa::KeySchedule& schedule, unsigned key_length = 16)
{
    pa::Digest c {}, l {};
    c.fill(std::byte {1});
    l.fill(std::byte {2});
    return schedule.derive_authenticated_keys(bytes("fixture passphrase"), c, l,
        th_c, static_cast<std::uint8_t>(key_length));
}
class ObservedProvider final : public CryptoProvider {
public:
    CryptoProvider& real = default_crypto_provider();
    unsigned calls = 0, fail_at = 0, pbkdf_calls = 0;
    bool erased_chain = false, expanded_after_erasure = false;
    Error random_bytes(std::span<std::byte> out) noexcept override
    {
        return real.random_bytes(out);
    }
    Error pbkdf2_hmac_sha1(std::span<const std::byte> p,
        std::span<const std::byte> s, std::uint32_t n,
        std::span<std::byte> out) noexcept override
    {
        ++pbkdf_calls;
        if (++calls == fail_at) {
            std::fill(out.begin(), out.end(), std::byte {0xa5});
            return Error::cryptographic_failure;
        }
        return real.pbkdf2_hmac_sha1(p, s, n, out);
    }
    Error hmac_sha256(std::span<const std::byte> k,
        std::span<const std::byte> in,
        std::span<std::byte, 32> out) noexcept override
    {
        if (in.size() == 50 && in[16] == std::byte {3})
            expanded_after_erasure = erased_chain;
        if (++calls == fail_at) {
            std::fill(out.begin(), out.end(), std::byte {0xa5});
            return Error::cryptographic_failure;
        }
        return real.hmac_sha256(k, in, out);
    }
    // Deliberately inherits the unsupported SHA-256 default.
    Error wrap_key(std::span<const std::byte>, std::span<const std::byte>,
        std::span<std::byte>, std::size_t& n) noexcept override
    {
        n = 0;
        return Error::unsupported;
    }
    Error unwrap_key(std::span<const std::byte>, std::span<const std::byte>,
        std::span<std::byte>, std::size_t& n) noexcept override
    {
        n = 0;
        return Error::unsupported;
    }
    Error make_aes_ctr_cipher(std::span<const std::byte>,
        std::unique_ptr<PayloadCipher>& out) noexcept override
    {
        out.reset();
        return Error::unsupported;
    }
    bool supports_aes_gcm() const noexcept override
    {
        return false;
    }
    Error make_aes_gcm_cipher(std::span<const std::byte>,
        std::unique_ptr<AuthenticatedPayloadCipher>& out) noexcept override
    {
        out.reset();
        return Error::unsupported;
    }
    void secure_erase(std::span<std::byte> out) noexcept override
    {
        if (std::equal(out.begin(), out.end(), hkey2.begin(), hkey2.end()))
            erased_chain = true;
        real.secure_erase(out);
    }
};
} // namespace

TEST(peer_auth_record_wire_layout_and_roundtrip)
{
    for (auto message : {pa::Message::offer, pa::Message::response,
             pa::Message::confirmation}) {
        const auto encoded = content(message);
        const std::array prefix {std::byte {1},
            std::byte(static_cast<unsigned>(message)), std::byte {1},
            std::byte {}, std::byte {2}, std::byte {16}, std::byte {},
            std::byte {}};
        REQUIRE(std::equal(prefix.begin(), prefix.end(), encoded.begin()));
        if (message != pa::Message::confirmation) {
            REQUIRE_EQ(encoded[8], std::byte {1});
            REQUIRE_EQ(encoded[40], std::byte {2});
            REQUIRE_EQ(encoded[104], std::byte {3});
        }
        if (message != pa::Message::offer) {
            REQUIRE_EQ(encoded[encoded.size() - 96], std::byte {4});
            REQUIRE_EQ(encoded.back(), std::byte {5});
        }
        pa::Record decoded;
        REQUIRE_EQ(pa::decode_record(encoded, decoded), Error::none);
        std::vector<std::byte> copy(encoded.size());
        std::size_t n = 0;
        REQUIRE_EQ(pa::encode_record(decoded, copy, n), Error::none);
        REQUIRE_EQ(copy, encoded);
        n = 999;
        REQUIRE_EQ(pa::encode_record(
                       decoded, std::span {copy}.first(copy.size() - 1), n),
            Error::buffer_too_small);
        REQUIRE_EQ(n, 0U);
    }
}
TEST(peer_auth_record_rejects_malformed_prefix_lengths_and_nonce)
{
    for (auto message : {pa::Message::offer, pa::Message::response,
             pa::Message::confirmation}) {
        auto original = content(message);
        pa::Record out;
        for (std::size_t size = 0; size < original.size(); ++size)
            REQUIRE_EQ(pa::decode_record(std::span {original}.first(size), out),
                Error::invalid_extension);
        for (unsigned i : {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U}) {
            auto bad = original;
            bad[i] = std::byte {0xff};
            REQUIRE_EQ(pa::decode_record(bad, out), Error::invalid_extension);
            REQUIRE(zero(out.nonce));
        }
        auto surplus = original;
        surplus.push_back(std::byte {});
        REQUIRE_EQ(pa::decode_record(surplus, out), Error::invalid_extension);
        original[5] = std::byte {};
        REQUIRE_EQ(pa::decode_record(original, out),
            message == pa::Message::offer ? Error::none
                                          : Error::invalid_extension);
        if (message != pa::Message::confirmation) {
            auto bad = content(message);
            std::fill_n(bad.begin() + 8, 32, std::byte {});
            REQUIRE_EQ(pa::decode_record(bad, out), Error::invalid_extension);
        }
    }
    auto bad = record(static_cast<pa::Message>(255));
    std::array<std::byte, 232> out {};
    std::size_t n = 1;
    REQUIRE_EQ(pa::encode_record(bad, out, n), Error::invalid_extension);
    REQUIRE_EQ(n, 0U);
}
TEST(peer_auth_transcript_independent_vectors_and_proof_zeroing)
{
    auto m1 = wire(pa::Message::offer), m2 = wire(pa::Message::response),
         m3 = wire(pa::Message::confirmation);
    auto& p = default_crypto_provider();
    pa::Digest out {};
    REQUIRE_EQ(pa::listener_transcript(p, m1, m2, out), Error::none);
    REQUIRE_EQ(out, th_l);
    REQUIRE_EQ(pa::caller_transcript(p, m1, m2, m3, out), Error::none);
    REQUIRE_EQ(out, th_c);
    // Every listener proof byte is zeroed in th_L, but bound by th_C.
    for (std::size_t i = m2.size() - 96; i < m2.size(); ++i) {
        m2[i] ^= std::byte {1};
        REQUIRE_EQ(pa::listener_transcript(p, m1, m2, out), Error::none);
        REQUIRE_EQ(out, th_l);
        REQUIRE_EQ(pa::caller_transcript(p, m1, m2, m3, out), Error::none);
        REQUIRE(out != th_c);
        m2[i] ^= std::byte {1};
    }
    for (std::size_t i = m3.size() - 96; i < m3.size(); ++i)
        m3[i] ^= std::byte {1};
    REQUIRE_EQ(pa::caller_transcript(p, m1, m2, m3, out), Error::none);
    REQUIRE_EQ(out, th_c);
    // Unknown records are not dropped or re-serialized.
    m1.insert(m1.end(),
        {std::byte {0x7e}, std::byte {0x01}, std::byte {}, std::byte {1},
            std::byte {9}, std::byte {}, std::byte {}, std::byte {}});
    REQUIRE_EQ(pa::listener_transcript(p, m1, m2, out), Error::none);
    auto unknown = out;
    m1.back() ^= std::byte {1};
    REQUIRE_EQ(pa::listener_transcript(p, m1, m2, out), Error::none);
    REQUIRE(out != unknown);
}
TEST(peer_auth_transcript_rejects_invalid_framing_and_mixed_profiles)
{
    auto& p = default_crypto_provider();
    auto good = wire(pa::Message::offer), m2 = wire(pa::Message::response);
    pa::Digest out {};
    auto rejects = [&](const auto& bad) {
        out.fill(std::byte {0xa5});
        REQUIRE(pa::listener_transcript(p, bad, m2, out) != Error::none);
        REQUIRE(zero(out));
    };
    for (unsigned offset : {7U, 48U, 49U, 50U, 51U}) {
        auto bad = good;
        bad[offset] ^= std::byte {0xff};
        rejects(bad);
    }
    auto bad = good;
    bad.insert(bad.end(), good.begin() + 48, good.end());
    rejects(bad);
    bad = good;
    bad.pop_back();
    rejects(bad);
    bad = good;
    bad[51] = std::byte {0xff};
    rejects(bad);
    bad = good;
    bad.resize(pa::maximum_payload_size + 1);
    rejects(bad);
    for (unsigned type : {3U, 4U, 0x7f10U}) {
        bad = good;
        bad.insert(bad.end(),
            {std::byte(type >> 8U), std::byte(type), std::byte {},
                std::byte {}});
        rejects(bad);
    }
    ObservedProvider custom;
    out.fill(std::byte {1});
    REQUIRE_EQ(
        pa::listener_transcript(custom, good, m2, out), Error::unsupported);
    REQUIRE(zero(out));
}
TEST(peer_auth_sha256_known_answers)
{
    auto& p = default_crypto_provider();
    pa::Digest out {};
    REQUIRE_EQ(p.sha256({}, out), Error::none);
    REQUIRE_EQ(out,
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85"
            "5"));
    REQUIRE_EQ(p.sha256(bytes("abc"), out), Error::none);
    REQUIRE_EQ(out,
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a"
            "d"));
}
TEST(peer_auth_key_schedule_independent_vectors_and_early_erasure)
{
    for (unsigned size : {16U, 24U, 32U}) {
        ObservedProvider p;
        pa::KeySchedule schedule(p);
        auto signature = record(pa::Message::response).signature;
        pa::Digest out {};
        REQUIRE(schedule.session_key().empty());
        REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
        REQUIRE_EQ(p.pbkdf_calls, 0U);
        REQUIRE_EQ(schedule.listener_confirmation(signature, out), Error::none);
        REQUIRE_EQ(out,
            hex("cd2ebab4f949b9572be47cfee678fa20f0a4351f225c183344bc32eafbe724"
                "37"));
        REQUIRE_EQ(p.pbkdf_calls, 0U);
        REQUIRE_EQ(derive(schedule, size), Error::none);
        REQUIRE(p.erased_chain);
        REQUIRE(p.expanded_after_erasure);
        REQUIRE_EQ(p.pbkdf_calls, 1U);
        REQUIRE_EQ(schedule.caller_confirmation(signature, out), Error::none);
        REQUIRE_EQ(out,
            hex("d9de66da2ca4906b8ac827ce6b9cecdb1ca64064fd2467df1750b095cad299"
                "b6"));
        const auto k4 = hex(
            "39af7f3e1872c17a91da2acdffaaa01544de7b13aecd49729838de51c04f560e");
        const auto k5 = hex(
            "838aaba434e3957224a24bced381f4d715c0f8718f3a48af5e74575f98bc942d");
        const auto k6 = hex(
            "167f823c395e8fd3c9c8921cc81300006fe7348813325a8c3762e6b2867581c5");
        REQUIRE(std::equal(k4.begin(), k4.end(), schedule.session_key().begin(),
            schedule.session_key().end()));
        REQUIRE(std::equal(k5.begin(), k5.begin() + size,
            schedule.wrapping_key(true).begin(),
            schedule.wrapping_key(true).end()));
        REQUIRE(std::equal(k6.begin(), k6.begin() + size,
            schedule.wrapping_key(false).begin(),
            schedule.wrapping_key(false).end()));
        REQUIRE_EQ(schedule.listener_confirmation(signature, out),
            Error::invalid_state);
        REQUIRE(zero(out));
        auto retained = schedule.session_key();
        schedule.reset();
        REQUIRE(zero(retained));
        REQUIRE(schedule.session_key().empty());
        REQUIRE_EQ(
            schedule.caller_confirmation(signature, out), Error::invalid_state);
        REQUIRE(zero(out));
    }
}
TEST(peer_auth_key_schedule_provider_failures_erase_and_fail_closed)
{
    for (unsigned failure = 1; failure <= 9; ++failure) {
        ObservedProvider p;
        p.fail_at = failure;
        pa::KeySchedule schedule(p);
        auto result = schedule.start(shared_secret(), th_l);
        if (result == Error::none)
            result = derive(schedule);
        REQUIRE_EQ(result, Error::cryptographic_failure);
        REQUIRE(schedule.session_key().empty());
        REQUIRE(schedule.wrapping_key(true).empty());
        if (failure >= 4)
            REQUIRE(p.erased_chain);
        p.fail_at = 0;
        REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
        REQUIRE_EQ(derive(schedule), Error::none);
    }
    ObservedProvider p;
    {
        pa::KeySchedule pending(p);
        REQUIRE_EQ(pending.start(shared_secret(), th_l), Error::none);
        REQUIRE(!p.erased_chain);
    }
    REQUIRE(p.erased_chain);
}
TEST(peer_auth_key_schedule_invalid_transitions_and_key_sizes)
{
    ObservedProvider p;
    pa::KeySchedule schedule(p);
    REQUIRE_EQ(derive(schedule), Error::invalid_state);
    REQUIRE_EQ(p.pbkdf_calls, 0U);
    REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
    REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::invalid_state);
    REQUIRE(p.erased_chain);
    for (unsigned size : {0U, 15U, 17U, 31U, 33U}) {
        REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
        REQUIRE_EQ(derive(schedule, size), Error::invalid_state);
        REQUIRE_EQ(p.pbkdf_calls, 0U);
    }
}

TEST(peer_auth_transcript_binds_every_nonproof_byte)
{
    auto& p = default_crypto_provider();
    const auto m1 = wire(pa::Message::offer), m2 = wire(pa::Message::response),
               m3 = wire(pa::Message::confirmation);
    for (unsigned flight = 0; flight < 3; ++flight) {
        auto first = m1, second = m2, third = m3;
        auto& changed = flight == 0 ? first : flight == 1 ? second : third;
        const auto limit = changed.size() - (flight == 2 ? 96U : 0U);
        for (std::size_t offset = 0; offset < limit; ++offset) {
            changed[offset] ^= std::byte {1};
            pa::Digest hash {};
            const auto error =
                pa::caller_transcript(p, first, second, third, hash);
            if (error == Error::none)
                REQUIRE(hash != th_c);
            else
                REQUIRE(zero(hash));
            changed[offset] ^= std::byte {1};
        }
    }
}
TEST(peer_auth_confirmation_failure_erases_ready_keys)
{
    ObservedProvider p;
    pa::KeySchedule schedule(p);
    REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
    REQUIRE_EQ(derive(schedule), Error::none);
    auto retained = schedule.session_key();
    p.fail_at = p.calls + 1;
    pa::Digest tag {};
    tag.fill(std::byte {1});
    REQUIRE_EQ(schedule.caller_confirmation(
                   record(pa::Message::confirmation).signature, tag),
        Error::cryptographic_failure);
    REQUIRE(zero(tag));
    REQUIRE(zero(retained));
    REQUIRE(schedule.session_key().empty());
}

TEST(peer_auth_record_flags_allowlist_and_rejection)
{
    for (auto message : {pa::Message::offer, pa::Message::response,
             pa::Message::confirmation}) {
        for (const std::uint8_t flags :
            {std::uint8_t {0x00}, pa::flag_acp1_controls,
                static_cast<std::uint8_t>(
                    pa::flag_acp1_controls | pa::flag_passwordless),
                static_cast<std::uint8_t>(
                    pa::flag_acp1_controls | pa::flag_group_bound),
                static_cast<std::uint8_t>(pa::flag_acp1_controls
                    | pa::flag_passwordless | pa::flag_group_bound)}) {
            REQUIRE(pa::valid_flags(flags));
            auto rec = record(message);
            rec.flags = flags;
            std::vector<std::byte> encoded(pa::content_size(message));
            std::size_t written = 0;
            REQUIRE_EQ(pa::encode_record(rec, encoded, written), Error::none);
            REQUIRE_EQ(written, encoded.size());
            REQUIRE_EQ(encoded[3], std::byte {flags});
            pa::Record decoded {};
            REQUIRE_EQ(pa::decode_record(encoded, decoded), Error::none);
            REQUIRE_EQ(decoded.flags, flags);
        }
        for (unsigned raw = 0; raw < 256U; ++raw) {
            const auto flags = static_cast<std::uint8_t>(raw);
            if (flags == 0x00 || flags == 0x01 || flags == 0x03 || flags == 0x05
                || flags == 0x07)
                continue;
            REQUIRE(!pa::valid_flags(flags));
            auto rec = record(message);
            rec.flags = flags;
            std::array<std::byte, 232> out {};
            std::size_t written = 1;
            REQUIRE_EQ(
                pa::encode_record(rec, out, written), Error::invalid_extension);
            REQUIRE_EQ(written, 0U);
            auto wire_content = content(message);
            wire_content[3] = std::byte {flags};
            pa::Record decoded {};
            decoded.nonce.fill(std::byte {0xaa});
            REQUIRE_EQ(pa::decode_record(wire_content, decoded),
                Error::invalid_extension);
            REQUIRE(zero(decoded.nonce));
        }
    }
}

TEST(peer_auth_m1_flags_transcript_and_key_schedule_vectors)
{
    const auto wire_with_flags = [](pa::Message message, std::uint8_t flags) {
        auto rec = record(message);
        rec.flags = flags;
        std::vector<std::byte> body(pa::content_size(message));
        std::size_t written = 0;
        REQUIRE_EQ(pa::encode_record(rec, body, written), Error::none);
        const bool group = (flags & pa::flag_group_bound) != 0
            && message != pa::Message::confirmation;
        constexpr auto group_size =
            extension_header_size + group_membership_content_size;
        std::vector<std::byte> result(handshake_size + extension_header_size
            + body.size() + (group ? group_size : 0U));
        Handshake h;
        h.extension_field = handshake_extension_flag_config;
        h.request = message == pa::Message::confirmation
            ? HandshakeRequest::agreement
            : HandshakeRequest::conclusion;
        REQUIRE_EQ(encode_handshake(h, result), Error::none);
        auto tail = std::span {result}.subspan(handshake_size);
        if (group) {
            const auto membership = encode_group_membership(
                {.group_id = message == pa::Message::response ? 0x40000022U
                                                              : 0x40000011U,
                    .type = GroupType::backup,
                    .flags = 0,
                    .weight = 0},
                tail);
            REQUIRE(membership);
            tail = tail.subspan(membership.bytes_written);
        }
        const auto extension = encode_extension(
            HandshakeExtensionType::peer_authentication, body, tail);
        REQUIRE(extension);
        REQUIRE_EQ(extension.bytes_written, tail.size());
        return result;
    };

    struct Vector {
        std::uint8_t flags;
        bool passwordless;
        pa::Digest th_l;
        pa::Digest th_c;
        pa::Digest confirm_l;
        pa::Digest confirm_c;
        pa::Digest key4;
        pa::Digest key5;
        pa::Digest key6;
        pa::Digest key7;
        pa::Digest key8;
    };
    const std::array<Vector, 4> vectors {
        Vector {
            .flags = pa::flag_acp1_controls,
            .passwordless = false,
            .th_l = hex("fda88c9f4fa733e1ef05e0b1cb8e2d15f0b85a2eaf18ad0cf356"
                        "f82d0714004b"),
            .th_c = hex("1bdd907cacf111648d47dea8b9f6fb8d0e4f0a8f2301c7c37933"
                        "3690999cdfb5"),
            .confirm_l = hex("1994172b49fee191efca541615ba6de0a7ddd3a4985cff55"
                             "2ecfc4f3211aed0b"),
            .confirm_c = hex("fedfd01947ba581e0564ebac4e6629e80d21fa877dadf596"
                             "43fefce8bd08db05"),
            .key4 = hex("2a33bab5dad31b813c1e82244cdad8a0ab1b99d90ab7d1425af4"
                        "ab09c64362af"),
            .key5 = hex("46286f382bc945ae019862d6a7fc4ca47490c8b86e065d31ab54"
                        "0871c0c84da4"),
            .key6 = hex("e6fa8267495f8f93c549bbae7c84b276b97c2f9b349119b218c9"
                        "6d399dfa33da"),
            .key7 = hex("0eefbab04668c7f356539ec5abe2747cdaaade7df6e0fbb8bb91"
                        "eac3d0bfa42f"),
            .key8 = hex("ea9f30d2a41e6a6825fe8f89965da1419cdabfe57f5eb49578aa"
                        "2c9e47a39b52"),
        },
        Vector {
            .flags = static_cast<std::uint8_t>(
                pa::flag_acp1_controls | pa::flag_passwordless),
            .passwordless = true,
            .th_l = hex("fe507499cf3dbf6fb3b73842fd34236b3c41ec022824a44e075c"
                        "556c34d4e2f9"),
            .th_c = hex("45573c933a07b0f544b08e261e5306488dc14686b6db641252b3"
                        "687d7ee9d9a9"),
            .confirm_l = hex("881a05ceab90e6917a6cce8ca548816ca4232170d38437ef"
                             "6087a4dd4cbae4bb"),
            .confirm_c = hex("c35826cb306980e8eb0c18cafd04c93edc7aa83799ca1f11"
                             "9e4dc21b24dc986b"),
            .key4 = hex("417df6b6f3efc5e20a1097a7855e66c2f431a48c065275298035"
                        "8deddc3933bb"),
            .key5 = hex("20b9fdcb8c7ea2d137677b4e8204788b2c2f7c40083cb54794a3"
                        "534660fbd0de"),
            .key6 = hex("d8bc42c673b88cf4283b84459916974099ed00343e3af1228e6a"
                        "30a0ba1823da"),
            .key7 = hex("3f62298befa6564746ce59913a0b44c8584286ff9d9c142f45de"
                        "68e630e0d930"),
            .key8 = hex("4deee706b24723e54ed8d459faad80f397ee20bfa57a0a394d97"
                        "f3d9d9b79f33"),
        },
        Vector {
            .flags = static_cast<std::uint8_t>(
                pa::flag_acp1_controls | pa::flag_group_bound),
            .passwordless = false,
            .th_l = hex("345c53f4c00d95ae49057986c3ae0ad75734155afe791d280aea71"
                        "7668aacfef"),
            .th_c = hex("90b17b2e7c6f61d66c314136c6d57fed5e5a7b0c8199356b3b3c11"
                        "911eafcf5e"),
            .confirm_l = hex("3596d393dcd52d7b59c1f5e2ca4c01c466c0ff4db533b1257"
                             "f96502d37f71f73"),
            .confirm_c = hex("b8e46a239b40224a286d5e55c181952e2b72f0dc7394a3202"
                             "e76824237ac1c59"),
            .key4 = hex("3e7154083ad8ccc1caafb6b3c2dd9dc19c93d5b5da00706f5e2473"
                        "fbdae9c5b7"),
            .key5 = hex("0e6546135e2e8eb399ec6d842cdf3459a3e9cfa63312778e66166a"
                        "142151ca27"),
            .key6 = hex("960bb0c2deb4915f7322ef9e3a96701918eaad1543bbd1c994623e"
                        "f9a7bcfc09"),
            .key7 = hex("e44cbd56d94c4f4cec4a9494ddf579c21ff3c4ef5ae463d0dfdb2c"
                        "a721a9c81f"),
            .key8 = hex("c4ecbe05e03efa8abebd961cf09505fa7e798a53923995b3a15304"
                        "5b9434b449"),
        },
        Vector {
            .flags = static_cast<std::uint8_t>(pa::flag_acp1_controls
                | pa::flag_group_bound | pa::flag_passwordless),
            .passwordless = true,
            .th_l = hex("34a94924838ba725483fc7817cd563f67e995698ce479add0ed7b3"
                        "bb9e605e4d"),
            .th_c = hex("8657230717680f553a98a26fdb586aaf0da9f08f8e93bdd37ffa4e"
                        "7b3c8687fb"),
            .confirm_l = hex("43765ba3ce4ded2f55b18374ef8487441f0581d619d7aae70"
                             "eaa66c791d870a8"),
            .confirm_c = hex("3d21c6b7b0e0626a1431a8b0870f3090ec2488bc60ddcd1bc"
                             "6c58a4feb913a89"),
            .key4 = hex("5a8491b48fa10ac595a185ebddce9e13a34ce5021af8454440224a"
                        "b7a14a35fd"),
            .key5 = hex("7698e26038db873a0edfbce15295ae2427a8d8ee19bba179ebfc68"
                        "71d8cfbd3f"),
            .key6 = hex("0bd74b7d6bf1de20aa1b4733f75351f505253df7fd53880ef24d8b"
                        "75f57f1e1f"),
            .key7 = hex("12846d4931d3847c6c164a2e415c1c3ba66dc84f912bcb25f45497"
                        "485351cdfa"),
            .key8 = hex("d9a86a58bfb5a9cde3cbe636b8282cc48d499dc23075c77d29ef0b"
                        "c1b7d1d5f0"),
        },
    };

    auto& real = default_crypto_provider();
    pa::Digest c {}, l {};
    c.fill(std::byte {1});
    l.fill(std::byte {2});
    const auto sig = record(pa::Message::response).signature;

    for (const auto& vec : vectors) {
        const auto m1 = wire_with_flags(pa::Message::offer, vec.flags);
        const auto m2 = wire_with_flags(pa::Message::response, vec.flags);
        const auto m3 = wire_with_flags(pa::Message::confirmation, vec.flags);
        pa::Digest got_l {}, got_c {};
        REQUIRE_EQ(pa::listener_transcript(real, m1, m2, got_l), Error::none);
        REQUIRE_EQ(got_l, vec.th_l);
        REQUIRE_EQ(pa::caller_transcript(real, m1, m2, m3, got_c), Error::none);
        REQUIRE_EQ(got_c, vec.th_c);

        // Mutating M2 listener proof leaves th_L intact but changes th_C.
        auto m2_mut = m2;
        m2_mut[m2_mut.size() - 1] ^= std::byte {1};
        pa::Digest mut_l {}, mut_c {};
        REQUIRE_EQ(
            pa::listener_transcript(real, m1, m2_mut, mut_l), Error::none);
        REQUIRE_EQ(mut_l, vec.th_l);
        REQUIRE_EQ(
            pa::caller_transcript(real, m1, m2_mut, m3, mut_c), Error::none);
        REQUIRE(mut_c != vec.th_c);

        if (vec.flags & pa::flag_group_bound) {
            // Changing either group ID must change both transcript hashes.
            for (const bool caller : {true, false}) {
                auto offer = m1;
                auto response = m2;
                auto& flight = caller ? offer : response;
                flight[handshake_size + extension_header_size + 3] ^=
                    std::byte {1};
                REQUIRE_EQ(
                    pa::listener_transcript(real, offer, response, mut_l),
                    Error::none);
                REQUIRE_EQ(
                    pa::caller_transcript(real, offer, response, m3, mut_c),
                    Error::none);
                REQUIRE(mut_l != vec.th_l);
                REQUIRE(mut_c != vec.th_c);
            }
        }

        for (const unsigned size : {16U, 24U, 32U}) {
            ObservedProvider p;
            pa::KeySchedule schedule(p);
            REQUIRE_EQ(schedule.start(shared_secret(), vec.th_l), Error::none);
            pa::Digest tag {};
            REQUIRE_EQ(schedule.listener_confirmation(sig, tag), Error::none);
            REQUIRE_EQ(tag, vec.confirm_l);
            const auto pass = vec.passwordless ? std::span<const std::byte> {}
                                               : bytes("fixture passphrase");
            REQUIRE_EQ(schedule.derive_authenticated_keys(pass, c, l, vec.th_c,
                           static_cast<std::uint8_t>(size), vec.flags),
                Error::none);
            REQUIRE_EQ(p.pbkdf_calls, vec.passwordless ? 0U : 1U);
            REQUIRE_EQ(schedule.flags(), vec.flags);
            REQUIRE_EQ(schedule.caller_confirmation(sig, tag), Error::none);
            REQUIRE_EQ(tag, vec.confirm_c);
            REQUIRE(std::equal(vec.key4.begin(), vec.key4.end(),
                schedule.session_key().begin(), schedule.session_key().end()));
            REQUIRE(std::equal(vec.key5.begin(), vec.key5.begin() + size,
                schedule.wrapping_key(true).begin(),
                schedule.wrapping_key(true).end()));
            REQUIRE(std::equal(vec.key6.begin(), vec.key6.begin() + size,
                schedule.wrapping_key(false).begin(),
                schedule.wrapping_key(false).end()));
            // key(7)/key(8) are always full 32 bytes regardless of AES key_len.
            REQUIRE_EQ(schedule.control_key(true).size(), 32U);
            REQUIRE_EQ(schedule.control_key(false).size(), 32U);
            REQUIRE(std::equal(vec.key7.begin(), vec.key7.end(),
                schedule.control_key(true).begin(),
                schedule.control_key(true).end()));
            REQUIRE(std::equal(vec.key8.begin(), vec.key8.end(),
                schedule.control_key(false).begin(),
                schedule.control_key(false).end()));
            schedule.reset();
            REQUIRE(schedule.control_key(true).empty());
            REQUIRE(schedule.control_key(false).empty());
        }
    }

    // Mode / passphrase mismatch and disallowed flags fail closed with 0 PBKDF2.
    {
        ObservedProvider p;
        pa::KeySchedule schedule(p);
        REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
        REQUIRE_EQ(schedule.derive_authenticated_keys(bytes("nonempty"), c, l,
                       th_c, 16,
                       static_cast<std::uint8_t>(
                           pa::flag_acp1_controls | pa::flag_passwordless)),
            Error::invalid_state);
        REQUIRE_EQ(p.pbkdf_calls, 0U);
        REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
        REQUIRE_EQ(schedule.derive_authenticated_keys(
                       {}, c, l, th_c, 16, pa::flag_acp1_controls),
            Error::invalid_state);
        REQUIRE_EQ(p.pbkdf_calls, 0U);
        REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
        REQUIRE_EQ(schedule.derive_authenticated_keys(
                       {}, c, l, th_c, 16, pa::flag_passwordless),
            Error::invalid_state);
        REQUIRE_EQ(p.pbkdf_calls, 0U);
    }

    // Legacy 0x00 leaves control keys empty.
    {
        ObservedProvider p;
        pa::KeySchedule schedule(p);
        REQUIRE_EQ(schedule.start(shared_secret(), th_l), Error::none);
        REQUIRE_EQ(derive(schedule, 16), Error::none);
        REQUIRE(schedule.control_key(true).empty());
        REQUIRE(schedule.control_key(false).empty());
    }

    // Provider failure during key(7)/key(8) expansion erases all keys.
    for (unsigned failure = 1; failure <= 11; ++failure) {
        ObservedProvider p;
        p.fail_at = failure;
        pa::KeySchedule schedule(p);
        auto err = schedule.start(shared_secret(), vectors[0].th_l);
        if (err == Error::none)
            err =
                schedule.derive_authenticated_keys(bytes("fixture passphrase"),
                    c, l, vectors[0].th_c, 16, pa::flag_acp1_controls);
        REQUIRE_EQ(err, Error::cryptographic_failure);
        REQUIRE(schedule.session_key().empty());
        REQUIRE(schedule.control_key(true).empty());
        REQUIRE(schedule.control_key(false).empty());
    }
}

namespace robotweax::srt {
struct CryptoSessionTestAccess {
    static void set_kek_counters(
        CryptoSession& session, std::uint64_t tx, std::uint64_t rx) noexcept
    {
        session.tx_kek_wraps_ = tx;
        session.rx_kek_unwraps_ = rx;
    }
    static Error configuration_error(const CryptoSession& session) noexcept
    {
        return session.configuration_error_;
    }
};
} // namespace robotweax::srt

namespace {
class CountingWrapProvider final : public CryptoProvider {
public:
    CryptoProvider& real = default_crypto_provider();
    std::uint64_t wrap_calls = 0;
    std::uint64_t unwrap_calls = 0;

    Error random_bytes(std::span<std::byte> output) noexcept override
    {
        return real.random_bytes(output);
    }
    Error pbkdf2_hmac_sha1(std::span<const std::byte> passphrase,
        std::span<const std::byte> salt, std::uint32_t iterations,
        std::span<std::byte> derived) noexcept override
    {
        return real.pbkdf2_hmac_sha1(passphrase, salt, iterations, derived);
    }
    Error hmac_sha256(std::span<const std::byte> key,
        std::span<const std::byte> input,
        std::span<std::byte, 32> output) noexcept override
    {
        return real.hmac_sha256(key, input, output);
    }
    Error sha256(std::span<const std::byte> input,
        std::span<std::byte, 32> output) noexcept override
    {
        return real.sha256(input, output);
    }
    Error generate_p256_key(std::unique_ptr<P256Key>& output) noexcept override
    {
        return real.generate_p256_key(output);
    }
    Error import_p256_key(std::span<const std::byte, 32> private_scalar,
        std::unique_ptr<P256Key>& output) noexcept override
    {
        return real.import_p256_key(private_scalar, output);
    }
    Error validate_p256_public_key(
        std::span<const std::byte, 64> public_key) noexcept override
    {
        return real.validate_p256_public_key(public_key);
    }
    Error verify_p256_sha256(std::span<const std::byte, 64> public_key,
        std::span<const std::byte> message,
        std::span<const std::byte, 64> signature) noexcept override
    {
        return real.verify_p256_sha256(public_key, message, signature);
    }
    Error wrap_key(std::span<const std::byte> key_encryption_key,
        std::span<const std::byte> plaintext, std::span<std::byte> wrapped,
        std::size_t& bytes_written) noexcept override
    {
        ++wrap_calls;
        return real.wrap_key(
            key_encryption_key, plaintext, wrapped, bytes_written);
    }
    Error unwrap_key(std::span<const std::byte> key_encryption_key,
        std::span<const std::byte> wrapped, std::span<std::byte> plaintext,
        std::size_t& bytes_written) noexcept override
    {
        ++unwrap_calls;
        return real.unwrap_key(
            key_encryption_key, wrapped, plaintext, bytes_written);
    }
    Error make_aes_ctr_cipher(std::span<const std::byte> key,
        std::unique_ptr<PayloadCipher>& cipher) noexcept override
    {
        return real.make_aes_ctr_cipher(key, cipher);
    }
    bool supports_aes_gcm() const noexcept override
    {
        return real.supports_aes_gcm();
    }
    Error make_aes_gcm_cipher(std::span<const std::byte> key,
        std::unique_ptr<AuthenticatedPayloadCipher>& cipher) noexcept override
    {
        return real.make_aes_gcm_cipher(key, cipher);
    }
    void secure_erase(std::span<std::byte> buffer) noexcept override
    {
        real.secure_erase(buffer);
    }
};

std::vector<std::byte> encode_peer_auth_flight(
    const peer_authentication::Record& record)
{
    HandshakeAction action {.kind = HandshakeActionKind::send};
    action.packet.extension_field = handshake_extension_flag_config;
    action.packet.encryption_field = record.key_length / 8;
    action.packet.request =
        record.message == peer_authentication::Message::confirmation
        ? HandshakeRequest::agreement
        : HandshakeRequest::conclusion;
    action.has_peer_authentication = true;
    REQUIRE_EQ(
        peer_authentication::encode_record(record,
            action.peer_authentication.bytes, action.peer_authentication.size),
        Error::none);
    std::array<std::byte, 1500> wire {};
    const auto encoded =
        encode_handshake_datagram(action, PacketTimestamp {7}, 123, wire);
    REQUIRE(encoded);
    const auto decoded = decode_handshake_datagram(
        std::span {wire}.first(encoded.bytes_written));
    REQUIRE(decoded);
    const auto payload = decoded.message.peer_authentication_payload.view();
    return {payload.begin(), payload.end()};
}
} // namespace

TEST(peer_auth_crypto_session_kek_cap_and_cached_retries)
{
    const peer_auth_test::ScopedMinimumRefreshRateOverride refresh_override {8};
    CountingWrapProvider caller_provider;
    CountingWrapProvider listener_provider;
    std::array<std::byte, 32> caller_scalar {}, listener_scalar {};
    caller_scalar.back() = std::byte {1};
    listener_scalar.back() = std::byte {2};
    std::unique_ptr<P256Key> caller_key, listener_key;
    const auto imported =
        caller_provider.import_p256_key(caller_scalar, caller_key);
    SKIP_UNLESS(imported != Error::unsupported,
        "P-256 provider not implemented on this backend yet");
    REQUIRE_EQ(imported, Error::none);
    REQUIRE_EQ(listener_provider.import_p256_key(listener_scalar, listener_key),
        Error::none);
    std::array<std::byte, 64> caller_pub {}, listener_pub {};
    REQUIRE_EQ(caller_key->public_key(caller_pub), Error::none);
    REQUIRE_EQ(listener_key->public_key(listener_pub), Error::none);

    const std::uint8_t flags = pa::flag_acp1_controls | pa::flag_passwordless;
    pa::Exchange caller_ex(caller_provider, true);
    pa::Exchange listener_ex(listener_provider, false);
    REQUIRE_EQ(caller_ex.configure(caller_scalar, listener_pub, {}, flags),
        Error::none);
    REQUIRE_EQ(listener_ex.configure(listener_scalar, caller_pub, {}, flags),
        Error::none);
    pa::Record m1_rec {}, m2_rec {}, m3_rec {};
    REQUIRE_EQ(caller_ex.prepare_offer(16, m1_rec), Error::none);
    const auto m1 = encode_peer_auth_flight(m1_rec);
    REQUIRE_EQ(caller_ex.bind_offer(m1), Error::none);
    REQUIRE_EQ(listener_ex.prepare_response(m1, 16, m2_rec), Error::none);
    auto m2 = encode_peer_auth_flight(m2_rec);
    REQUIRE_EQ(listener_ex.seal_response(m2), Error::none);
    REQUIRE_EQ(caller_ex.prepare_confirmation(m2, m3_rec), Error::none);
    auto m3 = encode_peer_auth_flight(m3_rec);
    REQUIRE_EQ(caller_ex.seal_confirmation(m3, {}), Error::none);
    REQUIRE_EQ(listener_ex.accept_confirmation(m3, {}), Error::none);

    const CryptoConfiguration cfg {
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 16,
        .refresh_rate_packets = 8,
        .preannouncement_packets = 2,
        .peer_authentication_passwordless = true,
    };
    CryptoSession caller(cfg, caller_provider);
    CryptoSession listener(cfg, listener_provider);
    REQUIRE_EQ(caller.start_peer_authentication(caller_ex), Error::none);
    REQUIRE_EQ(listener.start_peer_authentication(listener_ex), Error::none);

    // Setup wrap is generation 1 (1 wrap per sender, 0 unwraps yet).
    REQUIRE_EQ(caller.peer_auth_tx_kek_wraps(), 1U);
    REQUIRE_EQ(caller.peer_auth_rx_kek_unwraps(), 0U);
    REQUIRE_EQ(caller_provider.wrap_calls, 1U);
    REQUIRE_EQ(listener.peer_auth_tx_kek_wraps(), 1U);
    REQUIRE_EQ(listener.peer_auth_rx_kek_unwraps(), 0U);
    REQUIRE_EQ(listener_provider.wrap_calls, 1U);

    // Exchange setup KMREQ/KMRSP in both directions.
    std::vector<std::byte> setup_kmreq(caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    REQUIRE_EQ(listener.accept_key_material(setup_kmreq, false), Error::none);
    REQUIRE_EQ(caller.acknowledge_key_material(
                   listener.key_material_response(), false),
        Error::none);
    REQUIRE_EQ(
        caller.accept_key_material(listener.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(listener.acknowledge_key_material(
                   caller.key_material_response(), false),
        Error::none);
    REQUIRE_EQ(listener.peer_auth_rx_kek_unwraps(), 1U);
    REQUIRE_EQ(listener_provider.unwrap_calls, 1U);
    REQUIRE_EQ(caller.peer_auth_rx_kek_unwraps(), 1U);
    REQUIRE_EQ(caller_provider.unwrap_calls, 1U);

    // Cached retry of setup KMREQ consumes zero unwraps.
    REQUIRE_EQ(listener.accept_key_material(setup_kmreq, false), Error::none);
    REQUIRE_EQ(listener.peer_auth_rx_kek_unwraps(), 1U);
    REQUIRE_EQ(listener_provider.unwrap_calls, 1U);

    // Jump directional counters to 2^24 - 1 (generation 16,777,215).
    constexpr std::uint64_t limit = maximum_peer_auth_kek_wraps_per_direction;
    CryptoSessionTestAccess::set_kek_counters(caller, limit - 1U, 1U);
    CryptoSessionTestAccess::set_kek_counters(listener, 1U, limit - 1U);

    // Send 6 packets to cross preannouncement (8 - 2 = 6) -> generation 2^24.
    const std::array<std::byte, 8> plain {std::byte {1}, std::byte {2},
        std::byte {3}, std::byte {4}, std::byte {5}, std::byte {6},
        std::byte {7}, std::byte {8}};
    std::array<std::byte, 8> cipher {};
    std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
    std::array<std::byte, 8> opened {};
    SequenceNumber seq {1};
    const auto send_one = [&]() {
        REQUIRE_EQ(caller.prepare_rotation(), Error::none);
        DataHeader hdr {.sequence = seq,
            .message_number = seq.value(),
            .boundary = MessageBoundary::solo,
            .encryption_key = caller.active_sender_key(),
            .destination_socket_id = 42};
        EncryptionKey selected {};
        REQUIRE_EQ(caller.seal(hdr, plain, cipher, tag, selected), Error::none);
        hdr.encryption_key = selected;
        REQUIRE_EQ(listener.open(hdr, cipher, tag, opened), Error::none);
        REQUIRE_EQ(opened, plain);
        REQUIRE_EQ(caller.note_data_packet_sent(), Error::none);
        seq = seq.next();
    };
    for (int i = 0; i < 6; ++i)
        send_one();
    REQUIRE_EQ(caller.prepare_rotation(), Error::none);
    REQUIRE(!caller.pending_key_material().empty());
    // Wrap #2^24 succeeds at sender and receiver.
    REQUIRE_EQ(caller.peer_auth_tx_kek_wraps(), limit);
    REQUIRE_EQ(caller_provider.wrap_calls, 2U);
    std::vector<std::byte> final_kmreq(caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    REQUIRE_EQ(listener.accept_key_material(final_kmreq, false), Error::none);
    REQUIRE_EQ(listener.peer_auth_rx_kek_unwraps(), limit);
    REQUIRE_EQ(listener_provider.unwrap_calls, 2U);
    REQUIRE_EQ(caller.acknowledge_key_material(
                   listener.key_material_response(), false),
        Error::none);

    // Cached retry at final generation 2^24 succeeds with zero extra unwraps.
    REQUIRE_EQ(listener.accept_key_material(final_kmreq, false), Error::none);
    REQUIRE_EQ(listener.peer_auth_rx_kek_unwraps(), limit);
    REQUIRE_EQ(listener_provider.unwrap_calls, 2U);

    // Finish active key (2 more packets -> switches to gen 2^24) and send 6 on
    // gen 2^24 so the next rotation attempts wrap #(2^24 + 1).
    for (int i = 0; i < 8; ++i)
        send_one();
    const std::uint64_t wraps_before = caller_provider.wrap_calls;
    REQUIRE_EQ(caller.prepare_rotation(), Error::cryptographic_failure);
    // Attempt #(2^24 + 1) failed closed BEFORE invoking wrap_key().
    REQUIRE_EQ(caller_provider.wrap_calls, wraps_before);
    REQUIRE_EQ(caller.peer_auth_tx_kek_wraps(), limit);

    // Receiver at rx_kek_unwraps_ == 2^24 rejects fresh (2^24 + 1)-th KMREQ
    // BEFORE invoking unwrap_key().
    auto fresh_kmreq = final_kmreq;
    fresh_kmreq.back() ^= std::byte {1};
    const std::uint64_t unwraps_before = listener_provider.unwrap_calls;
    REQUIRE_EQ(listener.accept_key_material(fresh_kmreq, false),
        Error::cryptographic_failure);
    REQUIRE_EQ(listener_provider.unwrap_calls, unwraps_before);
    REQUIRE_EQ(listener.peer_auth_rx_kek_unwraps(), limit);
}

TEST(
    peer_auth_crypto_session_passwordless_enforces_refresh_and_passphrase_bounds)
{
    // Valid PASSWORDLESS configuration with empty passphrase at the 2^16 floor.
    {
        CryptoSession valid(CryptoConfiguration {
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = minimum_peer_auth_key_refresh_rate,
            .preannouncement_packets = default_key_preannouncement,
            .peer_authentication_passwordless = true,
        });
        REQUIRE(valid.enabled());
        REQUIRE_EQ(
            CryptoSessionTestAccess::configuration_error(valid), Error::none);
        REQUIRE_EQ(valid.start_initiator(), Error::invalid_state);
        REQUIRE_EQ(
            valid.start_session_authentication(true, 2), Error::invalid_state);
    }
    // Non-empty passphrase rejected in PASSWORDLESS mode.
    {
        CryptoSession bad(CryptoConfiguration {
            .passphrase = "must be rejected",
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = minimum_peer_auth_key_refresh_rate,
            .preannouncement_packets = default_key_preannouncement,
            .peer_authentication_passwordless = true,
        });
        REQUIRE_EQ(CryptoSessionTestAccess::configuration_error(bad),
            Error::invalid_state);
    }
    // refresh_rate < 65,536 (both 65,535 and 2) rejected in PASSWORDLESS mode.
    for (const std::uint32_t bad_refresh :
        {std::uint32_t {2}, minimum_peer_auth_key_refresh_rate - 1U}) {
        CryptoSession bad(CryptoConfiguration {
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = bad_refresh,
            .preannouncement_packets = 1,
            .peer_authentication_passwordless = true,
        });
        REQUIRE_EQ(CryptoSessionTestAccess::configuration_error(bad),
            Error::invalid_state);
    }
    // preannounce > (refresh - 1) / 2 rejected even though passphrase is empty.
    {
        CryptoSession bad(CryptoConfiguration {
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = minimum_peer_auth_key_refresh_rate,
            .preannouncement_packets = minimum_peer_auth_key_refresh_rate / 2U,
            .peer_authentication_passwordless = true,
        });
        REQUIRE_EQ(CryptoSessionTestAccess::configuration_error(bad),
            Error::invalid_state);
    }
    // AES-CTR rejected in PASSWORDLESS mode.
    {
        CryptoSession bad(CryptoConfiguration {
            .mode = CryptoMode::aes_ctr,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = minimum_peer_auth_key_refresh_rate,
            .preannouncement_packets = default_key_preannouncement,
            .peer_authentication_passwordless = true,
        });
        REQUIRE_EQ(CryptoSessionTestAccess::configuration_error(bad),
            Error::invalid_state);
    }
}
