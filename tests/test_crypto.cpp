#include "test.hpp"
#include "crypto_test_helpers.hpp"

#include "robotweax/srt/crypto.hpp"
#include "compat/random_identity.hpp"
#include "compat/transport_runtime.hpp"
#include "srt/srt.h"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "peer_authentication.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

using namespace robotweax::srt;

namespace {

template <std::size_t Size>
[[nodiscard]] std::array<std::byte, Size> bytes_from_hex(
    std::string_view text)
{
    REQUIRE_EQ(text.size(), Size * 2U);
    std::array<std::byte, Size> result{};
    const auto digit = [](char value) -> std::uint8_t {
        if (value >= '0' && value <= '9') {
            return static_cast<std::uint8_t>(value - '0');
        }
        if (value >= 'a' && value <= 'f') {
            return static_cast<std::uint8_t>(value - 'a' + 10);
        }
        return static_cast<std::uint8_t>(value - 'A' + 10);
    };
    for (std::size_t index = 0; index < Size; ++index) {
        result[index] = static_cast<std::byte>(
            (digit(text[index * 2U]) << 4U)
            | digit(text[index * 2U + 1U]));
    }
    return result;
}

[[nodiscard]] std::span<const std::byte> as_bytes(
    std::string_view text)
{
    return {
        reinterpret_cast<const std::byte*>(text.data()),
        text.size(),
    };
}

template <std::size_t KeySize>
void require_gcm_fixture(const std::array<std::byte, KeySize>& key,
    const std::array<std::byte, srt_gcm_initialization_vector_size>& iv,
    const std::array<std::byte, srt_gcm_additional_data_size>& aad,
    const std::array<std::byte, 32>& plaintext,
    const std::array<std::byte, 32>& expected_ciphertext,
    const std::array<std::byte, srt_gcm_authentication_tag_size>& expected_tag)
{
    CryptoProvider& provider = default_crypto_provider();
    std::unique_ptr<AuthenticatedPayloadCipher> cipher;
    REQUIRE_EQ(provider.make_aes_gcm_cipher(key, cipher), Error::none);
    REQUIRE(cipher != nullptr);

    std::array<std::byte, 32> ciphertext {};
    std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
    REQUIRE_EQ(cipher->seal(iv, aad, plaintext, ciphertext, tag), Error::none);
    REQUIRE_EQ(ciphertext, expected_ciphertext);
    REQUIRE_EQ(tag, expected_tag);

    std::array<std::byte, 32> decrypted {};
    REQUIRE_EQ(cipher->open(iv, aad, ciphertext, tag, decrypted), Error::none);
    REQUIRE_EQ(decrypted, plaintext);

    auto in_place = plaintext;
    tag.fill(std::byte {0});
    REQUIRE_EQ(cipher->seal(iv, aad, in_place, in_place, tag), Error::none);
    REQUIRE_EQ(in_place, expected_ciphertext);
    REQUIRE_EQ(tag, expected_tag);
    REQUIRE_EQ(cipher->open(iv, aad, in_place, tag, in_place), Error::none);
    REQUIRE_EQ(in_place, plaintext);

    auto invalid_tag = expected_tag;
    invalid_tag[0] ^= std::byte {1};
    decrypted.fill(std::byte {0xa5});
    REQUIRE_EQ(
        cipher->open(iv, aad, expected_ciphertext, invalid_tag, decrypted),
        Error::authentication_failure);
    REQUIRE(
        std::all_of(decrypted.begin(), decrypted.end(), [](std::byte value) {
            return value == std::byte {0};
        }));

    auto rejected_in_place = expected_ciphertext;
    REQUIRE_EQ(cipher->open(
                   iv, aad, rejected_in_place, invalid_tag, rejected_in_place),
        Error::authentication_failure);
    REQUIRE(std::all_of(rejected_in_place.begin(), rejected_in_place.end(),
        [](std::byte value) {
            return value == std::byte {0};
        }));

    decrypted.fill(std::byte {0xa5});
    REQUIRE_EQ(cipher->open(iv, aad, expected_ciphertext,
                   std::span {expected_tag}.first(expected_tag.size() - 1U),
                   decrypted),
        Error::authentication_failure);
    REQUIRE(
        std::all_of(decrypted.begin(), decrypted.end(), [](std::byte value) {
            return value == std::byte {0};
        }));

    auto invalid_aad = aad;
    invalid_aad[0] ^= std::byte {1};
    decrypted.fill(std::byte {0xa5});
    REQUIRE_EQ(cipher->open(iv, invalid_aad, expected_ciphertext, expected_tag,
                   decrypted),
        Error::authentication_failure);
    REQUIRE(
        std::all_of(decrypted.begin(), decrypted.end(), [](std::byte value) {
            return value == std::byte {0};
        }));

    REQUIRE_EQ(
        cipher->open(iv, aad, expected_ciphertext, expected_tag, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, plaintext);
}

class CtrOnlyCryptoProvider final : public CryptoProvider {
public:
    void watch_erasure(const std::byte* address) noexcept
    {
        watched_address_ = address;
        observed_erasure_ = false;
    }

    [[nodiscard]] bool observed_erasure() const noexcept
    {
        return observed_erasure_;
    }

    void fail_random_bytes() noexcept
    {
        fail_random_ = true;
    }

    void deterministic_random_bytes(std::uint8_t seed) noexcept
    {
        deterministic_random_ = true;
        random_byte_ = seed;
    }

    [[nodiscard]] std::size_t pbkdf2_calls() const noexcept
    {
        return pbkdf2_calls_;
    }

    [[nodiscard]] Error random_bytes(
        std::span<std::byte> destination) noexcept override
    {
        if (fail_random_) {
            return Error::cryptographic_failure;
        }
        if (deterministic_random_) {
            for (auto& value : destination) {
                value = static_cast<std::byte>(random_byte_++);
            }
            return Error::none;
        }
        return delegate_.random_bytes(destination);
    }

    [[nodiscard]] Error pbkdf2_hmac_sha1(std::span<const std::byte> passphrase,
        std::span<const std::byte> salt, std::uint32_t iterations,
        std::span<std::byte> derived_key) noexcept override
    {
        ++pbkdf2_calls_;
        return delegate_.pbkdf2_hmac_sha1(
            passphrase, salt, iterations, derived_key);
    }

    [[nodiscard]] Error wrap_key(std::span<const std::byte> key_encrypting_key,
        std::span<const std::byte> plaintext_keys,
        std::span<std::byte> destination,
        std::size_t& bytes_written) noexcept override
    {
        return delegate_.wrap_key(
            key_encrypting_key, plaintext_keys, destination, bytes_written);
    }

    [[nodiscard]] Error unwrap_key(
        std::span<const std::byte> key_encrypting_key,
        std::span<const std::byte> wrapped_keys,
        std::span<std::byte> destination,
        std::size_t& bytes_written) noexcept override
    {
        return delegate_.unwrap_key(
            key_encrypting_key, wrapped_keys, destination, bytes_written);
    }

    [[nodiscard]] Error make_aes_ctr_cipher(std::span<const std::byte> key,
        std::unique_ptr<PayloadCipher>& cipher) noexcept override
    {
        return delegate_.make_aes_ctr_cipher(key, cipher);
    }

    [[nodiscard]] bool supports_aes_gcm() const noexcept override
    {
        return false;
    }

    [[nodiscard]] Error make_aes_gcm_cipher(std::span<const std::byte>,
        std::unique_ptr<AuthenticatedPayloadCipher>& cipher) noexcept override
    {
        cipher.reset();
        return Error::unsupported;
    }

    void secure_erase(std::span<std::byte> bytes) noexcept override
    {
        if (bytes.data() == watched_address_) {
            observed_erasure_ = true;
        }
        delegate_.secure_erase(bytes);
    }

private:
    const std::byte* watched_address_ = nullptr;
    bool observed_erasure_ = false;
    bool fail_random_ = false;
    bool deterministic_random_ = false;
    std::uint8_t random_byte_ = 0;
    std::size_t pbkdf2_calls_ = 0;
    CryptoProvider& delegate_ = default_crypto_provider();
};

} // namespace

TEST(crypto_key_material_codec_matches_the_srt_wire_layout)
{
    std::array<std::byte, srt_salt_size> salt{};
    for (std::size_t index = 0; index < salt.size(); ++index) {
        salt[index] = static_cast<std::byte>(index);
    }
    std::array<std::byte, 24> wrapped{};
    for (std::size_t index = 0; index < wrapped.size(); ++index) {
        wrapped[index] = static_cast<std::byte>(0x80U + index);
    }
    std::array<std::byte, maximum_key_material_size> encoded{};
    const auto result = encode_key_material({
            .keys = EncryptionKey::even,
            .salt = salt,
            .key_length = 16,
            .wrapped_keys = wrapped,
        },
        encoded);
    REQUIRE(result);
    REQUIRE_EQ(result.bytes_written, 56U);
    REQUIRE_EQ(encoded[0], std::byte{0x12});
    REQUIRE_EQ(encoded[1], std::byte{0x20});
    REQUIRE_EQ(encoded[2], std::byte{0x29});
    REQUIRE_EQ(encoded[3], std::byte{0x01});
    REQUIRE_EQ(encoded[8], std::byte{0x02});
    REQUIRE_EQ(encoded[10], std::byte{0x02});
    REQUIRE_EQ(encoded[14], std::byte{0x04});
    REQUIRE_EQ(encoded[15], std::byte{0x04});

    const auto decoded = decode_key_material(
        std::span{encoded}.first(result.bytes_written));
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.key_material.keys, EncryptionKey::even);
    REQUIRE_EQ(decoded.key_material.key_length, 16U);
    REQUIRE_EQ(decoded.key_material.salt.size(), salt.size());
    REQUIRE_EQ(decoded.key_material.wrapped_keys.size(),
        wrapped.size());

    encoded[11] = std::byte{1};
    REQUIRE_EQ(decode_key_material(
                   std::span{encoded}.first(result.bytes_written))
                   .error,
        Error::invalid_key_material);
}

TEST(crypto_ctr_iv_uses_the_srt_packet_index_layout)
{
    std::array<std::byte, srt_salt_size> salt{};
    for (std::size_t index = 0; index < salt.size(); ++index) {
        salt[index] = static_cast<std::byte>(index);
    }
    const auto iv = make_srt_ctr_initialization_vector(
        SequenceNumber{0x0102'0304U}, salt);
    const auto expected = bytes_from_hex<16>(
        "000102030405060708090b090f090000");
    REQUIRE_EQ(iv, expected);
}

TEST(crypto_gcm_contract_matches_current_srt_iv_and_aad_layout)
{
    REQUIRE_EQ(static_cast<std::uint8_t>(CryptoMode::automatic), 0U);
    REQUIRE_EQ(static_cast<std::uint8_t>(CryptoMode::aes_ctr), 1U);
    REQUIRE_EQ(static_cast<std::uint8_t>(CryptoMode::aes_gcm), 2U);
    REQUIRE_EQ(static_cast<std::uint8_t>(KeyMaterialCipher::aes_gcm), 4U);
    REQUIRE_EQ(
        static_cast<std::uint8_t>(KeyMaterialAuthentication::aes_gcm), 1U);
    REQUIRE_EQ(aes_ctr_crypto_suite.authentication_tag_size, 0U);
    REQUIRE_EQ(aes_gcm_crypto_suite.initialization_vector_size, 12U);
    REQUIRE_EQ(aes_gcm_crypto_suite.authentication_tag_size, 16U);

    const auto salt =
        bytes_from_hex<srt_salt_size>("000102030405060708090a0b0c0d0e0f");
    const auto iv =
        make_srt_gcm_initialization_vector(SequenceNumber {0x0102'0304U}, salt);
    REQUIRE_EQ(iv, bytes_from_hex<12>("0001020304050607090b090f"));

    const DataHeader header {
        .sequence = SequenceNumber {0x0102'0304U},
        .message_number = 0x0123'4567U,
        .boundary = MessageBoundary::solo,
        .in_order = true,
        .encryption_key = EncryptionKey::even,
        .retransmitted = true,
        .timestamp = PacketTimestamp {0x89ab'cdefU},
        .destination_socket_id = 0x1020'3040U,
    };
    const auto aad = make_srt_gcm_additional_authenticated_data(header);
    REQUIRE_EQ(aad, bytes_from_hex<16>("01020304e923456789abcdef10203040"));
}

TEST(crypto_key_material_codec_accepts_only_exact_ctr_and_gcm_suites)
{
    const auto salt =
        bytes_from_hex<srt_salt_size>("000102030405060708090a0b0c0d0e0f");
    std::array<std::byte, 24> wrapped {};
    std::array<std::byte, maximum_key_material_size> encoded {};
    const auto gcm = encode_key_material(
        {
            .keys = EncryptionKey::even,
            .cipher = KeyMaterialCipher::aes_gcm,
            .authentication = KeyMaterialAuthentication::aes_gcm,
            .salt = salt,
            .key_length = 16,
            .wrapped_keys = wrapped,
        },
        encoded);
    REQUIRE(gcm);
    REQUIRE_EQ(encoded[8], std::byte {0x04});
    REQUIRE_EQ(encoded[9], std::byte {0x01});
    const auto decoded_gcm =
        decode_key_material(std::span {encoded}.first(gcm.bytes_written));
    REQUIRE(decoded_gcm);
    REQUIRE_EQ(decoded_gcm.key_material.cipher, KeyMaterialCipher::aes_gcm);
    REQUIRE_EQ(decoded_gcm.key_material.authentication,
        KeyMaterialAuthentication::aes_gcm);

    REQUIRE_EQ(encode_key_material(
                   {
                       .keys = EncryptionKey::even,
                       .cipher = KeyMaterialCipher::aes_gcm,
                       .authentication = KeyMaterialAuthentication::none,
                       .salt = salt,
                       .key_length = 16,
                       .wrapped_keys = wrapped,
                   },
                   encoded)
                   .error,
        Error::invalid_key_material);
    REQUIRE_EQ(encode_key_material(
                   {
                       .keys = EncryptionKey::even,
                       .cipher = KeyMaterialCipher::aes_ctr,
                       .authentication = KeyMaterialAuthentication::aes_gcm,
                       .salt = salt,
                       .key_length = 16,
                       .wrapped_keys = wrapped,
                   },
                   encoded)
                   .error,
        Error::invalid_key_material);

    const auto ctr = encode_key_material(
        {
            .keys = EncryptionKey::even,
            .salt = salt,
            .key_length = 16,
            .wrapped_keys = wrapped,
        },
        encoded);
    REQUIRE(ctr);
    for (std::uint16_t cipher = 0; cipher <= 0xffU; ++cipher) {
        for (std::uint16_t authentication = 0; authentication <= 0xffU;
            ++authentication) {
            encoded[8] = static_cast<std::byte>(cipher);
            encoded[9] = static_cast<std::byte>(authentication);
            const bool exact_ctr = cipher == 2U && authentication == 0U;
            const bool exact_gcm = cipher == 4U && authentication == 1U;
            REQUIRE_EQ(static_cast<bool>(decode_key_material(
                           std::span {encoded}.first(ctr.bytes_written))),
                exact_ctr || exact_gcm);
        }
    }
}

TEST(crypto_mode_negotiation_matches_the_frozen_caller_and_rendezvous_tables)
{
    constexpr std::array modes {
        CryptoMode::automatic,
        CryptoMode::aes_ctr,
        CryptoMode::aes_gcm,
    };
    constexpr std::array caller_listener_expected {
        CryptoMode::aes_ctr,
        CryptoMode::aes_ctr,
        CryptoMode::automatic,
        CryptoMode::aes_ctr,
        CryptoMode::aes_ctr,
        CryptoMode::automatic,
        CryptoMode::aes_gcm,
        CryptoMode::automatic,
        CryptoMode::aes_gcm,
    };
    constexpr std::array rendezvous_expected {
        CryptoMode::aes_ctr,
        CryptoMode::aes_ctr,
        CryptoMode::automatic,
        CryptoMode::aes_ctr,
        CryptoMode::aes_ctr,
        CryptoMode::automatic,
        CryptoMode::automatic,
        CryptoMode::automatic,
        CryptoMode::aes_gcm,
    };

    for (const auto context : {
             CryptoNegotiationContext::caller_listener,
             CryptoNegotiationContext::rendezvous,
         }) {
        const auto& expected =
            context == CryptoNegotiationContext::caller_listener
            ? caller_listener_expected
            : rendezvous_expected;
        for (std::size_t initiator = 0; initiator < modes.size(); ++initiator) {
            for (std::size_t responder = 0; responder < modes.size();
                ++responder) {
                const auto selected = negotiate_crypto_mode(
                    context, modes[initiator], modes[responder]);
                const auto expected_mode =
                    expected[initiator * modes.size() + responder];
                REQUIRE_EQ(static_cast<bool>(selected),
                    expected_mode != CryptoMode::automatic);
                REQUIRE_EQ(selected.effective_mode, expected_mode);
            }
        }
    }

    REQUIRE(!negotiate_crypto_mode(static_cast<CryptoNegotiationContext>(0xffU),
        CryptoMode::aes_ctr, CryptoMode::aes_ctr));
    REQUIRE(!negotiate_crypto_mode(CryptoNegotiationContext::caller_listener,
        static_cast<CryptoMode>(0xffU), CryptoMode::aes_ctr));
}

TEST(crypto_provider_matches_pbkdf2_rfc6070_and_rfc3394)
{
    CryptoProvider& provider = default_crypto_provider();
    std::array<std::byte, 20> derived{};
    REQUIRE_EQ(provider.pbkdf2_hmac_sha1(
                   as_bytes("password"), as_bytes("salt"), 1, derived),
        Error::none);
    REQUIRE_EQ(derived, bytes_from_hex<20>(
        "0c60c80f961f0e71f3a9b524af6012062fe037a6"));

    const auto kek = bytes_from_hex<16>(
        "000102030405060708090a0b0c0d0e0f");
    const auto plaintext = bytes_from_hex<16>(
        "00112233445566778899aabbccddeeff");
    const auto expected = bytes_from_hex<24>(
        "1fa68b0a8112b447aef34bd8fb5a7b82"
        "9d3e862371d2cfe5");
    std::array<std::byte, 24> wrapped{};
    std::size_t wrapped_size = 0;
    REQUIRE_EQ(provider.wrap_key(
                   kek, plaintext, wrapped, wrapped_size),
        Error::none);
    REQUIRE_EQ(wrapped_size, wrapped.size());
    REQUIRE_EQ(wrapped, expected);

    std::array<std::byte, 16> unwrapped{};
    std::size_t unwrapped_size = 0;
    REQUIRE_EQ(provider.unwrap_key(
                   kek, wrapped, unwrapped, unwrapped_size),
        Error::none);
    REQUIRE_EQ(unwrapped_size, plaintext.size());
    REQUIRE_EQ(unwrapped, plaintext);

    // One-register (8B wrap / 16B unwrap) inputs fail with cryptographic_failure
    // across all backends; empty wrap / <16B unwrap fail with invalid_key_material.
    std::array<std::byte, 8> single_register {};
    std::array<std::byte, 16> short_wrapped {};
    std::size_t short_written = 0;
    REQUIRE_EQ(
        provider.wrap_key(kek, single_register, short_wrapped, short_written),
        Error::cryptographic_failure);
    REQUIRE_EQ(
        provider.unwrap_key(kek, short_wrapped, single_register, short_written),
        Error::cryptographic_failure);
    REQUIRE_EQ(provider.unwrap_key(
                   kek, single_register, single_register, short_written),
        Error::invalid_key_material);
}

TEST(crypto_session_clear_passthrough_supports_overlapping_spans)
{
    CryptoSession clear_session {CryptoConfiguration {}};
    const std::array original {std::byte {1}, std::byte {2}, std::byte {3},
        std::byte {4}, std::byte {5}, std::byte {6}, std::byte {7},
        std::byte {8}};
    constexpr std::size_t count = 6;
    for (const std::size_t source_offset : {0U, 2U}) {
        for (const std::size_t destination_offset : {0U, 2U}) {
            auto expected = original;
            std::copy_n(original.begin() + source_offset, count,
                expected.begin() + destination_offset);
            auto bytes = original;
            auto source = std::span {bytes}.subspan(source_offset, count);
            auto destination =
                std::span {bytes}.subspan(destination_offset, count);
            EncryptionKey key = EncryptionKey::even;
            REQUIRE_EQ(clear_session.encrypt(
                           SequenceNumber {1}, source, destination, key),
                Error::none);
            REQUIRE_EQ(key, EncryptionKey::none);
            REQUIRE_EQ(bytes, expected);

            bytes = original;
            REQUIRE_EQ(clear_session.decrypt(EncryptionKey::none,
                           SequenceNumber {1}, source, destination),
                Error::none);
            REQUIRE_EQ(bytes, expected);
        }
    }
}

TEST(crypto_provider_matches_the_nist_aes_ctr_vector)
{
    CryptoProvider& provider = default_crypto_provider();
    const auto key = bytes_from_hex<16>(
        "2b7e151628aed2a6abf7158809cf4f3c");
    const auto iv = bytes_from_hex<16>(
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    const auto plaintext = bytes_from_hex<16>(
        "6bc1bee22e409f96e93d7e117393172a");
    const auto expected = bytes_from_hex<16>(
        "874d6191b620e3261bef6864990db6ce");
    std::unique_ptr<PayloadCipher> cipher;
    REQUIRE_EQ(provider.make_aes_ctr_cipher(key, cipher),
        Error::none);
    REQUIRE(cipher != nullptr);
    std::array<std::byte, 16> encrypted{};
    REQUIRE_EQ(cipher->transform(iv, plaintext, encrypted),
        Error::none);
    REQUIRE_EQ(encrypted, expected);
    std::array<std::byte, 16> decrypted{};
    REQUIRE_EQ(cipher->transform(iv, encrypted, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, plaintext);
}

TEST(crypto_provider_matches_the_frozen_srt_aes_gcm_fixtures)
{
    CryptoProvider& provider = default_crypto_provider();
    REQUIRE(provider.supports_aes_gcm());

    const auto plaintext =
        bytes_from_hex<32>("00112233445566778899aabbccddeeff"
                           "102132435465768798a9bacbdcedfe0f");
    const auto aad = bytes_from_hex<srt_gcm_additional_data_size>(
        "01020304e923456789abcdef10203040");
    require_gcm_fixture(bytes_from_hex<16>("000102030405060708090a0b0c0d0e0f"),
        bytes_from_hex<srt_gcm_initialization_vector_size>(
            "0001020304050607090b090f"),
        aad, plaintext,
        bytes_from_hex<32>("990fcbbac96d671e1a01107984225f50"
                           "4a6ab0b0cadb1158d94af3e1c8c1ed10"),
        bytes_from_hex<srt_gcm_authentication_tag_size>(
            "303da5bcffef8a9ce2c610e2e004ecc5"));

    require_gcm_fixture(
        bytes_from_hex<24>("000102030405060708090a0b0c0d0e0f1011121314151617"),
        bytes_from_hex<srt_gcm_initialization_vector_size>(
            "000102030405060718293a4b"),
        bytes_from_hex<srt_gcm_additional_data_size>(
            "10203040e923456789abcdef10203040"),
        plaintext,
        bytes_from_hex<32>("35f7f6d94a3276c4c4a035530eeaed66"
                           "5330c7abddf5ad0e260a698a1fc133bd"),
        bytes_from_hex<srt_gcm_authentication_tag_size>(
            "84da2e44dcf705af36293e22f27af6f7"));

    require_gcm_fixture(bytes_from_hex<32>("000102030405060708090a0b0c0d0e0f"
                                           "101112131415161718191a1b1c1d1e1f"),
        bytes_from_hex<srt_gcm_initialization_vector_size>(
            "000102030405060777f6f5f5"),
        bytes_from_hex<srt_gcm_additional_data_size>(
            "7ffffffee923456789abcdef10203040"),
        plaintext,
        bytes_from_hex<32>("f719ca09aa1164d5032cd246fcce30c6"
                           "b2a1a96cfa511ee26047cbea924fd7e4"),
        bytes_from_hex<srt_gcm_authentication_tag_size>(
            "d1e882ca6c0870dd38ae75b8c1323a3f"));
}

TEST(crypto_provider_rejects_invalid_aes_gcm_buffers_and_keys)
{
    CryptoProvider& provider = default_crypto_provider();
    std::unique_ptr<AuthenticatedPayloadCipher> cipher;
    const auto key = bytes_from_hex<16>("000102030405060708090a0b0c0d0e0f");
    REQUIRE_EQ(provider.make_aes_gcm_cipher(key, cipher), Error::none);
    REQUIRE(cipher != nullptr);

    std::array<std::byte, 15> invalid_key {};
    REQUIRE_EQ(provider.make_aes_gcm_cipher(invalid_key, cipher),
        Error::invalid_key_material);
    REQUIRE(cipher == nullptr);

    REQUIRE_EQ(provider.make_aes_gcm_cipher(key, cipher), Error::none);
    const auto iv = bytes_from_hex<srt_gcm_initialization_vector_size>(
        "0001020304050607090b090f");
    const auto aad = bytes_from_hex<srt_gcm_additional_data_size>(
        "01020304e923456789abcdef10203040");
    const auto plaintext =
        bytes_from_hex<16>("00112233445566778899aabbccddeeff");
    std::array<std::byte, 15> too_small {};
    std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
    REQUIRE_EQ(cipher->seal(iv, aad, plaintext, too_small, tag),
        Error::buffer_too_small);

    std::array<std::byte, 16> ciphertext {};
    REQUIRE_EQ(cipher->seal(iv, aad, plaintext, ciphertext,
                   std::span {tag}.first(tag.size() - 1U)),
        Error::buffer_too_small);
    REQUIRE_EQ(cipher->open(iv, aad, ciphertext, tag, too_small),
        Error::buffer_too_small);
}

TEST(crypto_provider_matches_the_nist_empty_aes_gcm_vector)
{
    CryptoProvider& provider = default_crypto_provider();
    const std::array<std::byte, 16> key {};
    const std::array<std::byte, srt_gcm_initialization_vector_size> iv {};
    const std::array<std::byte, 0> empty {};
    std::unique_ptr<AuthenticatedPayloadCipher> cipher;
    REQUIRE_EQ(provider.make_aes_gcm_cipher(key, cipher), Error::none);

    std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
    REQUIRE_EQ(cipher->seal(iv, empty, empty, std::span<std::byte> {}, tag),
        Error::none);
    REQUIRE_EQ(tag,
        bytes_from_hex<srt_gcm_authentication_tag_size>(
            "58e2fccefa7e3061367f1d57a4e7455a"));
    REQUIRE_EQ(cipher->open(iv, empty, empty, tag, std::span<std::byte> {}),
        Error::none);
}

TEST(crypto_session_confirms_distinct_initial_bidirectional_data_keys)
{
    for (const auto context : {CryptoNegotiationContext::caller_listener,
             CryptoNegotiationContext::rendezvous}) {
        for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
            for (const std::size_t key_length : {16U, 24U, 32U}) {
                const CryptoConfiguration configuration {
                    .passphrase = "directional regression fixture",
                    .mode = mode,
                    .negotiation_context = context,
                    .enable_aes_gcm = true,
                    .key_length = key_length,
                };
                CryptoSession caller {configuration};
                REQUIRE(caller.allows_plaintext_fallback());
                auto listener_configuration = configuration;
                listener_configuration.key_length = 16;
                if (context == CryptoNegotiationContext::caller_listener) {
                    listener_configuration.mode = CryptoMode::automatic;
                }
                CryptoSession listener {listener_configuration};
                REQUIRE_EQ(caller.start_initiator(), Error::none);
                const std::vector<std::byte> handshake_key(
                    caller.pending_key_material().begin(),
                    caller.pending_key_material().end());
                REQUIRE_EQ(listener.accept_key_material(handshake_key, true),
                    Error::none);
                REQUIRE_EQ(caller.acknowledge_key_material(
                               listener.key_material_response(), true),
                    Error::none);
                REQUIRE(!caller.ready_to_send_data());
                REQUIRE(!caller.allows_plaintext_fallback());
                REQUIRE(!listener.allows_plaintext_fallback());

                const std::vector<std::byte> caller_key(
                    caller.pending_key_material().begin(),
                    caller.pending_key_material().end());
                const std::vector<std::byte> listener_key(
                    listener.pending_key_material().begin(),
                    listener.pending_key_material().end());

                // Lost responses and duplicate requests retain the same pending
                // directional key rather than generating new material forever.
                REQUIRE_EQ(listener.accept_key_material(handshake_key, true),
                    Error::none);
                REQUIRE(std::equal(listener_key.begin(), listener_key.end(),
                    listener.pending_key_material().begin(),
                    listener.pending_key_material().end()));
                std::array<std::byte, 4> no_secret {};
                no_secret.back() = std::byte {
                    static_cast<unsigned char>(CryptoState::no_secret)};
                for (auto* session : {&caller, &listener}) {
                    REQUIRE_EQ(
                        session->acknowledge_key_material(no_secret, false),
                        Error::cryptographic_failure);
                    REQUIRE_EQ(session->sender_state(), CryptoState::securing);
                    REQUIRE(!session->ready_to_send_data());
                }
                REQUIRE(!listener.ready_to_send_data());

                REQUIRE(!caller_key.empty());
                REQUIRE(!listener_key.empty());
                REQUIRE(caller_key != handshake_key);
                REQUIRE(listener_key != handshake_key);
                REQUIRE(caller_key != listener_key);
                REQUIRE_EQ(listener.key_length(), key_length);
                REQUIRE_EQ(listener.effective_mode(), mode);

                // A duplicate handshake acknowledgement cannot authorize DATA
                // under the separately generated directional key.
                REQUIRE_EQ(caller.acknowledge_key_material(handshake_key, true),
                    Error::none);
                REQUIRE(!caller.ready_to_send_data());

                const auto clear =
                    bytes_from_hex<16>("00112233445566778899aabbccddeeff");
                std::array<std::byte, 16> forward {}, reverse {}, opened {};
                std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
                EncryptionKey selector = EncryptionKey::none;
                DataHeader header {
                    .sequence = SequenceNumber {123456},
                    .encryption_key = EncryptionKey::odd,
                    .destination_socket_id = 111,
                };
                if (mode == CryptoMode::aes_gcm) {
                    REQUIRE_EQ(
                        caller.seal(header, clear, forward, tag, selector),
                        Error::cryptographic_failure);
                } else {
                    REQUIRE_EQ(caller.encrypt(
                                   header.sequence, clear, forward, selector),
                        Error::cryptographic_failure);
                }

                // Captured outbound KMREQ must never become our receive key.
                for (auto* session : {&caller, &listener}) {
                    const auto& reflected =
                        session == &caller ? caller_key : listener_key;
                    REQUIRE_EQ(session->accept_key_material(reflected, false),
                        Error::invalid_key_material);
                    REQUIRE_EQ(session->receiver_state(), CryptoState::secured);
                }

                REQUIRE_EQ(listener.accept_key_material(caller_key, false),
                    Error::none);
                REQUIRE_EQ(caller.acknowledge_key_material(
                               listener.key_material_response(), false),
                    Error::none);
                REQUIRE_EQ(caller.accept_key_material(listener_key, false),
                    Error::none);
                REQUIRE_EQ(listener.acknowledge_key_material(
                               caller.key_material_response(), false),
                    Error::none);
                REQUIRE(caller.ready_to_send_data());
                REQUIRE(listener.ready_to_send_data());

                // Replayed initial material must not replace the separately
                // confirmed peer receive key in either direction.
                REQUIRE_EQ(caller.accept_key_material(handshake_key, false),
                    Error::none);
                REQUIRE_EQ(listener.accept_key_material(handshake_key, false),
                    Error::none);

                if (mode == CryptoMode::aes_gcm) {
                    REQUIRE_EQ(
                        caller.seal(header, clear, forward, tag, selector),
                        Error::none);
                    REQUIRE_EQ(listener.open(header, forward, tag, opened),
                        Error::none);
                    REQUIRE_EQ(opened, clear);
                    header.destination_socket_id = 222;
                    REQUIRE_EQ(
                        listener.seal(header, clear, reverse, tag, selector),
                        Error::none);
                    REQUIRE_EQ(
                        caller.open(header, reverse, tag, opened), Error::none);
                } else {
                    REQUIRE_EQ(caller.encrypt(
                                   header.sequence, clear, forward, selector),
                        Error::none);
                    REQUIRE_EQ(listener.decrypt(
                                   selector, header.sequence, forward, opened),
                        Error::none);
                    REQUIRE_EQ(opened, clear);
                    REQUIRE_EQ(listener.encrypt(
                                   header.sequence, clear, reverse, selector),
                        Error::none);
                    REQUIRE_EQ(caller.decrypt(
                                   selector, header.sequence, reverse, opened),
                        Error::none);
                }
                REQUIRE_EQ(opened, clear);
                if (mode == CryptoMode::aes_ctr) {
                    // A byte-exact KMRSP can still be reflected in legacy CTR;
                    // it must not make reflected DATA decrypt as peer data.
                    REQUIRE_EQ(
                        caller.acknowledge_key_material(caller_key, false),
                        Error::none);
                    REQUIRE_EQ(caller.decrypt(
                                   selector, header.sequence, forward, opened),
                        Error::none);
                    REQUIRE(opened != clear);
                }
                // Equal plaintext and sequence must not expose a shared
                // keystream in opposite directions of one connection.
                REQUIRE(forward != reverse);
            }
        }
    }
}

TEST(crypto_session_accepts_refresh_rates_below_the_nonce_period)
{
    for (const auto mode :
        {CryptoMode::automatic, CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        for (const auto refresh :
            {3U, default_key_refresh_rate, SequenceNumber::mask}) {
            CryptoSession session {{
                .passphrase = "native refresh boundary fixture",
                .mode = mode,
                .enable_aes_gcm = true,
                .refresh_rate_packets = refresh,
                .preannouncement_packets = 1,
            }};
            REQUIRE_EQ(session.start_initiator(), Error::none);
            REQUIRE(!session.pending_key_material().empty());
        }
    }
}

TEST(crypto_session_adaptive_announcement_preserves_minimum_and_refresh_budget)
{
    for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        for (const auto floor :
            {0ULL, 1ULL, std::numeric_limits<unsigned long long>::max()}) {
            const CryptoConfiguration configuration {
                .passphrase = "adaptive key horizon fixture",
                .mode = mode,
                .enable_aes_gcm = true,
                .refresh_rate_packets = 17,
                .preannouncement_packets = 2,
            };
            CryptoSession sender {configuration};
            CryptoSession receiver {configuration};
            REQUIRE_EQ(sender.start_initiator(), Error::none);
            REQUIRE_EQ(receiver.accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
            sender.set_preannouncement_floor(floor);
            const unsigned announcement_at = floor > 8U ? 9U : 15U;
            for (unsigned position = 0; position < 16; ++position) {
                REQUIRE_EQ(sender.prepare_data_packet(position), Error::none);
                REQUIRE_EQ(!sender.pending_key_material().empty(),
                    position >= announcement_at);
                REQUIRE(sender.ready_to_send_data());
                REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::even);
                REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
            }
            REQUIRE_EQ(sender.packets_on_active_key(), 16U);
            // Unconfirmed successor: the bounded overrun keeps DATA flowing.
            REQUIRE(sender.ready_to_send_data());
            const auto request = sender.pending_key_material();
            const std::vector saved(request.begin(), request.end());
            sender.set_preannouncement_floor(0U);
            REQUIRE_EQ(sender.prepare_rotation(), Error::none);
            REQUIRE(std::equal(saved.begin(), saved.end(),
                sender.pending_key_material().begin(),
                sender.pending_key_material().end()));
            REQUIRE_EQ(
                receiver.accept_key_material(request, false), Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
            REQUIRE(sender.ready_to_send_data());
            REQUIRE_EQ(sender.prepare_data_packet(16U), Error::none);
            REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
            REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);
            REQUIRE_EQ(sender.packets_on_active_key(), 0U);
        }
    }
}

TEST(crypto_session_rejects_refresh_rates_at_or_above_the_nonce_period)
{
    for (const auto mode :
        {CryptoMode::automatic, CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        CryptoConfiguration configuration {
            .passphrase = "native refresh boundary fixture",
            .mode = mode,
            .enable_aes_gcm = true,
        };
        CryptoSession valid_sender {configuration};
        REQUIRE_EQ(valid_sender.start_initiator(), Error::none);
        for (const auto refresh : {SequenceNumber::modulus, 0xffff'ffffU}) {
            configuration.refresh_rate_packets = refresh;
            CryptoSession initiator {configuration};
            REQUIRE_EQ(initiator.start_initiator(), Error::invalid_state);
            REQUIRE(initiator.pending_key_material().empty());
            REQUIRE(!initiator.ready_to_send_data());
            CryptoSession responder {configuration};
            REQUIRE_EQ(responder.accept_key_material(
                           valid_sender.pending_key_material(), false),
                Error::invalid_state);
            REQUIRE(responder.key_material_response().empty());
            REQUIRE(!responder.ready_to_send_data());
        }
    }
}

TEST(crypto_session_plaintext_fallback_stops_after_key_confirmation)
{
    const CryptoConfiguration configuration {
        .passphrase = "optional encryption policy fixture",
        .refresh_rate_packets = 4,
        .preannouncement_packets = 1,
    };
    CryptoSession sender {configuration};
    CryptoSession receiver {configuration};
    REQUIRE(sender.allows_plaintext_fallback());
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE(sender.allows_plaintext_fallback());
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE(!receiver.allows_plaintext_fallback());
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    REQUIRE(!sender.allows_plaintext_fallback());
    REQUIRE_EQ(sender.receiver_state(), CryptoState::unsecured);
    for (unsigned i = 0; i < 3; ++i) {
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    }
    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
    REQUIRE(!sender.allows_plaintext_fallback());
}

namespace {

void secure_sender(CryptoSession& sender, CryptoSession& receiver)
{
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
}

} // namespace

TEST(crypto_key_rotation_accounts_for_gaps_before_sending)
{
    const CryptoConfiguration configuration {
        .passphrase = "sequence gap fixture",
        .refresh_rate_packets = 8,
        .preannouncement_packets = 2};
    CryptoSession sender {configuration}, receiver {configuration};
    secure_sender(sender, receiver);
    REQUIRE_EQ(sender.prepare_data_packet(0), Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.prepare_data_packet(6), Error::none);
    REQUIRE_EQ(sender.packets_on_active_key(), 6U);
    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
    REQUIRE_EQ(sender.prepare_data_packet(6), Error::none);
    REQUIRE_EQ(sender.packets_on_active_key(), 6U);
    // The selected candidate expires before transmission: its position still
    // counts when the following packet becomes the new candidate. Positions
    // past the refresh interval stay within the bounded overrun.
    REQUIRE_EQ(sender.prepare_data_packet(10), Error::none);
    REQUIRE_EQ(sender.packets_on_active_key(), 10U);
    REQUIRE(sender.ready_to_send_data());
    // A gap reaching the overrun bound pauses new DATA until confirmation.
    REQUIRE_EQ(sender.prepare_data_packet(15), Error::none);
    REQUIRE_EQ(sender.packets_on_active_key(), 15U);
    REQUIRE(!sender.ready_to_send_data());
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    REQUIRE(sender.ready_to_send_data());
    const auto old_key = sender.active_sender_key();
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE(sender.active_sender_key() != old_key);
    REQUIRE_EQ(sender.packets_on_active_key(), 0U);
}

TEST(crypto_key_rotation_counts_large_gaps_without_signed_wrap)
{
    for (const auto gap : {std::uint64_t {SequenceNumber::half_range},
             std::uint64_t {SequenceNumber::half_range} + 123U}) {
        const CryptoConfiguration configuration {
            .passphrase = "large gap fixture",
            .refresh_rate_packets = maximum_key_refresh_rate};
        CryptoSession sender {configuration}, receiver {configuration};
        secure_sender(sender, receiver);
        REQUIRE_EQ(sender.prepare_data_packet(0), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender.prepare_data_packet(gap), Error::none);
        REQUIRE_EQ(sender.packets_on_active_key(), gap);
        // At the 2^30 refresh cap, the overrun bound is the 31-bit IV space.
        REQUIRE_EQ(sender.ready_to_send_data(),
            gap + 1U < std::uint64_t {SequenceNumber::mask});
        REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
    }
}

TEST(crypto_key_budget_rejects_complete_cycles_before_encryption)
{
    const CryptoConfiguration configuration {
        .passphrase = "wrap prevention fixture",
        .refresh_rate_packets = maximum_key_refresh_rate};
    for (const auto position : {std::uint64_t {SequenceNumber::mask},
             std::uint64_t {SequenceNumber::modulus},
             2U * std::uint64_t {SequenceNumber::modulus},
             std::numeric_limits<std::uint64_t>::max()}) {
        CryptoSession sender {configuration}, receiver {configuration};
        secure_sender(sender, receiver);
        REQUIRE_EQ(sender.prepare_data_packet(0), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(
            sender.prepare_data_packet(position), Error::cryptographic_failure);
        REQUIRE_EQ(sender.packets_on_active_key(), 1U);
    }
}

TEST(crypto_key_rotation_cap_announces_before_boundary)
{
    const CryptoConfiguration configuration {
        .passphrase = "refresh cap fixture",
        .refresh_rate_packets = maximum_key_refresh_rate};
    CryptoSession sender {configuration}, receiver {configuration};
    secure_sender(sender, receiver);
    REQUIRE_EQ(sender.prepare_data_packet(0), Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    const auto threshold =
        effective_key_refresh_cap - default_key_preannouncement;
    REQUIRE_EQ(sender.prepare_data_packet(threshold - 1U), Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
    REQUIRE_EQ(sender.prepare_data_packet(threshold), Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
}

TEST(crypto_session_directional_key_generation_failure_blocks_data)
{
    const CryptoConfiguration configuration {
        .passphrase = "directional random failure fixture",
    };
    for (const bool fail_at_caller : {false, true}) {
        CtrOnlyCryptoProvider provider;
        CryptoSession caller {configuration, provider};
        CryptoSession listener {configuration, provider};
        REQUIRE_EQ(caller.start_initiator(), Error::none);
        if (fail_at_caller) {
            REQUIRE_EQ(listener.accept_key_material(
                           caller.pending_key_material(), true),
                Error::none);
            provider.fail_random_bytes();
            REQUIRE_EQ(caller.acknowledge_key_material(
                           listener.key_material_response(), true),
                Error::cryptographic_failure);
        } else {
            provider.fail_random_bytes();
            REQUIRE_EQ(listener.accept_key_material(
                           caller.pending_key_material(), true),
                Error::cryptographic_failure);
        }
        auto& failed = fail_at_caller ? caller : listener;
        REQUIRE(!failed.ready_to_send_data());
        REQUIRE(!failed.allows_plaintext_fallback());
        const std::array<std::byte, 16> clear {};
        std::array<std::byte, 16> ciphertext {};
        ciphertext.fill(std::byte {0x5a});
        EncryptionKey key = EncryptionKey::none;
        REQUIRE(failed.encrypt(SequenceNumber {1}, clear, ciphertext, key)
            != Error::none);
        REQUIRE_EQ(key, EncryptionKey::none);
        REQUIRE(std::all_of(
            ciphertext.begin(), ciphertext.end(), [](std::byte value) {
                return value == std::byte {0x5a};
            }));
    }
}

TEST(crypto_session_rejects_an_oversized_passphrase_without_truncating_it)
{
    std::array<char, maximum_passphrase_size + 1U> passphrase {};
    passphrase.fill('p');
    CryptoSession session {{
        .passphrase = std::string_view {passphrase.data(), passphrase.size()},
    }};
    REQUIRE_EQ(session.start_initiator(), Error::invalid_state);
    REQUIRE(!session.enabled());
}

TEST(crypto_session_seals_and_opens_every_gcm_key_size_for_caller_listener_data)
{
    for (const std::size_t key_length : {16U, 24U, 32U}) {
        const CryptoConfiguration configuration {
            .passphrase = "authenticated session keys",
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = key_length,
        };
        CryptoSession sender {configuration};
        CryptoSession receiver {configuration};
        REQUIRE_EQ(sender.configured_mode(), CryptoMode::aes_gcm);
        REQUIRE_EQ(sender.effective_mode(), CryptoMode::automatic);
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        REQUIRE_EQ(sender.effective_mode(), CryptoMode::aes_gcm);

        const auto request = sender.pending_key_material();
        const auto decoded = decode_key_material(request);
        REQUIRE(decoded);
        REQUIRE_EQ(decoded.key_material.cipher, KeyMaterialCipher::aes_gcm);
        REQUIRE_EQ(decoded.key_material.authentication,
            KeyMaterialAuthentication::aes_gcm);
        REQUIRE_EQ(decoded.key_material.key_length, key_length);
        REQUIRE_EQ(receiver.accept_key_material(request, true), Error::none);
        REQUIRE_EQ(receiver.effective_mode(), CryptoMode::aes_gcm);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), true),
            Error::none);
        confirm_directional_test_keys(sender, receiver);

        REQUIRE(sender.ready_to_send_data());
        const auto clear =
            bytes_from_hex<16>("00112233445566778899aabbccddeeff");
        std::array<std::byte, 16> ciphertext {};
        EncryptionKey key = EncryptionKey::none;
        // The legacy tagless transform remains CTR-only. Authenticated DATA
        // must use the header-bound seal/open interface below.
        REQUIRE_EQ(sender.encrypt(SequenceNumber {7}, clear, ciphertext, key),
            Error::unsupported);
        REQUIRE_EQ(key, EncryptionKey::none);

        std::array<std::byte, 16> plaintext;
        plaintext.fill(std::byte {0xa5});
        REQUIRE_EQ(receiver.decrypt(EncryptionKey::odd, SequenceNumber {7},
                       ciphertext, plaintext),
            Error::unsupported);
        REQUIRE(std::all_of(
            plaintext.begin(), plaintext.end(), [](std::byte value) {
                return value == std::byte {0};
            }));

        const DataHeader header {
            .sequence = SequenceNumber {7},
            .message_number = 19,
            .boundary = MessageBoundary::solo,
            .in_order = true,
            .encryption_key = sender.active_sender_key(),
            .timestamp = PacketTimestamp {0x1122'3344U},
            .destination_socket_id = 0x5566'7788U,
        };
        std::array<std::byte, 16> protected_ciphertext {};
        std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
        REQUIRE_EQ(sender.seal(header, clear, protected_ciphertext, tag, key),
            Error::none);
        REQUIRE_EQ(key, EncryptionKey::odd);
        REQUIRE(!std::equal(
            clear.begin(), clear.end(), protected_ciphertext.begin()));

        DataHeader wrong_selector = header;
        wrong_selector.encryption_key = EncryptionKey::even;
        protected_ciphertext.fill(std::byte {0xa5});
        tag.fill(std::byte {0xa5});
        key = EncryptionKey::even;
        REQUIRE_EQ(
            sender.seal(wrong_selector, clear, protected_ciphertext, tag, key),
            Error::invalid_state);
        REQUIRE_EQ(key, EncryptionKey::none);
        REQUIRE(std::all_of(protected_ciphertext.begin(),
            protected_ciphertext.end(), [](std::byte value) {
                return value == std::byte {0};
            }));
        REQUIRE(std::all_of(tag.begin(), tag.end(), [](std::byte value) {
            return value == std::byte {0};
        }));

        REQUIRE_EQ(sender.seal(header, clear, protected_ciphertext, tag, key),
            Error::none);

        plaintext.fill(std::byte {0xa5});
        REQUIRE_EQ(receiver.open(header, protected_ciphertext, tag, plaintext),
            Error::none);
        REQUIRE_EQ(plaintext, clear);

        DataHeader retransmitted = header;
        retransmitted.retransmitted = true;
        plaintext.fill(std::byte {0xa5});
        REQUIRE_EQ(
            receiver.open(retransmitted, protected_ciphertext, tag, plaintext),
            Error::none);
        REQUIRE_EQ(plaintext, clear);

        DataHeader altered = header;
        altered.timestamp = PacketTimestamp {0x1122'3345U};
        plaintext.fill(std::byte {0xa5});
        REQUIRE_EQ(receiver.open(altered, protected_ciphertext, tag, plaintext),
            Error::authentication_failure);
        REQUIRE(std::all_of(
            plaintext.begin(), plaintext.end(), [](std::byte value) {
                return value == std::byte {0};
            }));
    }
}

TEST(crypto_session_rejects_gcm_before_key_setup_when_provider_lacks_support)
{
    CtrOnlyCryptoProvider provider;
    CryptoSession session(
        {
            .passphrase = "provider capability gate",
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
        },
        provider);
    REQUIRE_EQ(session.start_initiator(), Error::unsupported);
    REQUIRE_EQ(session.sender_state(), CryptoState::bad_crypto_mode);
    REQUIRE_EQ(session.effective_mode(), CryptoMode::automatic);
    REQUIRE(session.pending_key_material().empty());
}

TEST(crypto_session_keeps_gcm_disabled_without_the_internal_milestone_gate)
{
    CryptoSession disabled_initiator {{
        .passphrase = "production remains ctr only",
        .mode = CryptoMode::aes_gcm,
    }};
    REQUIRE_EQ(disabled_initiator.start_initiator(), Error::unsupported);
    REQUIRE_EQ(disabled_initiator.sender_state(), CryptoState::bad_crypto_mode);

    CryptoSession enabled_initiator {{
        .passphrase = "production remains ctr only",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
    }};
    REQUIRE_EQ(enabled_initiator.start_initiator(), Error::none);
    CryptoSession production_default {{
        .passphrase = "production remains ctr only",
    }};
    REQUIRE_EQ(production_default.accept_key_material(
                   enabled_initiator.pending_key_material(), false),
        Error::unsupported);
    REQUIRE_EQ(
        production_default.receiver_state(), CryptoState::bad_crypto_mode);
    REQUIRE_EQ(production_default.effective_mode(), CryptoMode::automatic);
}

TEST(crypto_session_enforces_gcm_negotiation_context_and_mode_mismatches)
{
    const CryptoConfiguration gcm_caller {
        .passphrase = "mode negotiation secret",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
    };
    CryptoSession caller {gcm_caller};
    REQUIRE_EQ(caller.start_initiator(), Error::none);

    CryptoSession automatic_listener {{
        .passphrase = "mode negotiation secret",
        .enable_aes_gcm = true,
    }};
    REQUIRE_EQ(automatic_listener.accept_key_material(
                   caller.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(automatic_listener.effective_mode(), CryptoMode::aes_gcm);

    CryptoSession ctr_listener {{
        .passphrase = "mode negotiation secret",
        .mode = CryptoMode::aes_ctr,
        .enable_aes_gcm = true,
    }};
    REQUIRE_EQ(
        ctr_listener.accept_key_material(caller.pending_key_material(), false),
        Error::unsupported);
    REQUIRE_EQ(ctr_listener.receiver_state(), CryptoState::bad_crypto_mode);
    REQUIRE_EQ(ctr_listener.effective_mode(), CryptoMode::automatic);
    REQUIRE(ctr_listener.key_material_response().empty());

    CryptoSession automatic_rendezvous {{
        .passphrase = "mode negotiation secret",
        .negotiation_context = CryptoNegotiationContext::rendezvous,
        .enable_aes_gcm = true,
    }};
    REQUIRE_EQ(automatic_rendezvous.accept_key_material(
                   caller.pending_key_material(), false),
        Error::unsupported);
    REQUIRE_EQ(
        automatic_rendezvous.receiver_state(), CryptoState::bad_crypto_mode);
    REQUIRE_EQ(automatic_rendezvous.effective_mode(), CryptoMode::automatic);

    CryptoSession gcm_rendezvous {{
        .passphrase = "mode negotiation secret",
        .mode = CryptoMode::aes_gcm,
        .negotiation_context = CryptoNegotiationContext::rendezvous,
        .enable_aes_gcm = true,
    }};
    REQUIRE_EQ(gcm_rendezvous.accept_key_material(
                   caller.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(gcm_rendezvous.effective_mode(), CryptoMode::aes_gcm);
}

TEST(crypto_session_seals_opens_and_rotates_gcm_in_rendezvous_context)
{
    const CryptoConfiguration configuration {
        .passphrase = "authenticated rendezvous session",
        .mode = CryptoMode::aes_gcm,
        .negotiation_context = CryptoNegotiationContext::rendezvous,
        .enable_aes_gcm = true,
        .key_length = 16,
        .refresh_rate_packets = 4,
        .preannouncement_packets = 1,
    };
    CryptoSession sender {configuration};
    CryptoSession receiver {configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(
        sender.acknowledge_key_material(receiver.key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(sender, receiver);
    REQUIRE(sender.ready_to_send_data());

    EncryptionKey previous_key = EncryptionKey::none;
    std::size_t transitions = 0;
    for (std::uint32_t packet = 0; packet < 12U; ++packet) {
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        if (!sender.pending_key_material().empty()) {
            REQUIRE_EQ(receiver.accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }

        const auto plaintext =
            bytes_from_hex<16>("00112233445566778899aabbccddeeff");
        DataHeader header {
            .sequence = SequenceNumber {100U + packet},
            .message_number = packet + 1U,
            .boundary = MessageBoundary::solo,
            .in_order = true,
            .encryption_key = sender.active_sender_key(),
            .timestamp = PacketTimestamp {1'000U + packet},
            .destination_socket_id = 0x1234'5678U,
        };
        std::array<std::byte, 16> ciphertext {};
        std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
        std::array<std::byte, 16> opened {};
        EncryptionKey key = EncryptionKey::none;
        REQUIRE_EQ(
            sender.seal(header, plaintext, ciphertext, tag, key), Error::none);
        REQUIRE_EQ(key, header.encryption_key);
        REQUIRE_EQ(receiver.open(header, ciphertext, tag, opened), Error::none);
        REQUIRE_EQ(opened, plaintext);
        if (previous_key != EncryptionKey::none && previous_key != key) {
            ++transitions;
        }
        previous_key = key;
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    }
    REQUIRE(transitions >= 2U);
}

TEST(crypto_session_rotates_gcm_keys_and_handles_stale_control_messages)
{
    const CryptoConfiguration configuration {
        .passphrase = "authenticated rotation secret",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32,
        .refresh_rate_packets = 4,
        .preannouncement_packets = 1,
    };
    CryptoSession sender {configuration};
    CryptoSession receiver {configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    const std::vector<std::byte> initial_request(
        sender.pending_key_material().begin(),
        sender.pending_key_material().end());
    REQUIRE_EQ(
        receiver.accept_key_material(initial_request, true), Error::none);
    const std::vector<std::byte> initial_response(
        receiver.key_material_response().begin(),
        receiver.key_material_response().end());
    REQUIRE_EQ(
        sender.acknowledge_key_material(initial_response, true), Error::none);
    confirm_directional_test_keys(sender, receiver);

    for (std::size_t packet = 0; packet < 3U; ++packet) {
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    }
    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
    const auto rotation_request = sender.pending_key_material();
    const auto decoded = decode_key_material(rotation_request);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.key_material.keys, EncryptionKey::reserved);
    REQUIRE_EQ(decoded.key_material.cipher, KeyMaterialCipher::aes_gcm);
    REQUIRE_EQ(decoded.key_material.authentication,
        KeyMaterialAuthentication::aes_gcm);

    REQUIRE_EQ(
        sender.acknowledge_key_material(initial_response, false), Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
    REQUIRE(!sender.pending_key_material().empty());
    REQUIRE_EQ(
        receiver.accept_key_material(rotation_request, false), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(rotation_request, false), Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::even);
    REQUIRE_EQ(sender.effective_mode(), CryptoMode::aes_gcm);
    REQUIRE_EQ(receiver.effective_mode(), CryptoMode::aes_gcm);

    REQUIRE_EQ(
        receiver.accept_key_material(initial_request, false), Error::none);
    REQUIRE(std::equal(receiver.key_material_response().begin(),
        receiver.key_material_response().end(), initial_request.begin(),
        initial_request.end()));
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);
    REQUIRE_EQ(receiver.effective_mode(), CryptoMode::aes_gcm);
}

TEST(crypto_session_exchanges_bidirectional_keys_and_rotates)
{
    const CryptoConfiguration configuration{
        .passphrase = "correct horse battery",
        .key_length = 16,
        .refresh_rate_packets = 8,
        .preannouncement_packets = 2,
    };
    CryptoSession initiator{configuration};
    CryptoSession responder{configuration};
    REQUIRE_EQ(initiator.start_initiator(), Error::none);
    REQUIRE_EQ(initiator.sender_state(), CryptoState::securing);
    REQUIRE(!initiator.pending_key_material().empty());

    REQUIRE_EQ(responder.accept_key_material(
                   initiator.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(responder.sender_state(), CryptoState::securing);
    REQUIRE_EQ(responder.receiver_state(), CryptoState::secured);
    REQUIRE_EQ(initiator.acknowledge_key_material(
                   responder.key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(initiator, responder);
    REQUIRE_EQ(initiator.sender_state(), CryptoState::secured);
    REQUIRE_EQ(initiator.receiver_state(), CryptoState::secured);

    const auto clear = bytes_from_hex<20>(
        "00112233445566778899aabbccddeeff01020304");
    std::array<std::byte, 20> encrypted{};
    std::array<std::byte, 20> decrypted{};
    EncryptionKey key = EncryptionKey::none;
    REQUIRE_EQ(initiator.encrypt(
                   SequenceNumber{77}, clear, encrypted, key),
        Error::none);
    REQUIRE_EQ(key, EncryptionKey::odd);
    REQUIRE(encrypted != clear);
    REQUIRE_EQ(responder.decrypt(
                   key, SequenceNumber{77}, encrypted, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, clear);

    for (std::size_t index = 0; index < 6U; ++index) {
        REQUIRE_EQ(initiator.prepare_rotation(), Error::none);
        REQUIRE_EQ(initiator.note_data_packet_sent(), Error::none);
    }
    REQUIRE_EQ(initiator.prepare_rotation(), Error::none);
    const auto rotation_request =
        initiator.pending_key_material();
    REQUIRE(!rotation_request.empty());
    const auto decoded = decode_key_material(rotation_request);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.key_material.keys, EncryptionKey::reserved);
    REQUIRE_EQ(responder.accept_key_material(
                   rotation_request, false),
        Error::none);
    REQUIRE_EQ(initiator.acknowledge_key_material(
                   responder.key_material_response(), false),
        Error::none);

    REQUIRE_EQ(initiator.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(initiator.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(initiator.active_sender_key(), EncryptionKey::even);
    REQUIRE_EQ(initiator.packets_on_active_key(), 0U);

    REQUIRE_EQ(initiator.encrypt(
                   SequenceNumber{78}, clear, encrypted, key),
        Error::none);
    REQUIRE_EQ(key, EncryptionKey::even);
    REQUIRE_EQ(responder.decrypt(
                   key, SequenceNumber{78}, encrypted, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, clear);
}

TEST(crypto_session_decrypts_old_retransmission_after_key_reuse)
{
    const CryptoConfiguration configuration{
        .passphrase = "correct horse battery",
        .key_length = 32,
        .refresh_rate_packets = 4,
        .preannouncement_packets = 1,
    };
    CryptoSession sender{configuration};
    CryptoSession receiver{configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(receiver.accept_key_material(
                   sender.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(sender, receiver);

    const auto old_clear = bytes_from_hex<17>(
        "00112233445566778899aabbccddeeff01");
    std::array<std::byte, 17> old_ciphertext{};
    EncryptionKey old_key = EncryptionKey::none;
    SequenceNumber sequence{100};
    REQUIRE_EQ(sender.encrypt(
                   sequence, old_clear, old_ciphertext, old_key),
        Error::none);
    REQUIRE_EQ(old_key, EncryptionKey::odd);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    sequence = sequence.next();

    const auto clear = bytes_from_hex<17>(
        "102132435465768798a9bacbdcedfe0f11");
    std::array<std::byte, 17> ciphertext{};
    std::array<std::byte, 17> decrypted{};
    EncryptionKey packet_key = EncryptionKey::none;
    for (std::size_t packet = 0; packet < 7U; ++packet) {
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto request = sender.pending_key_material();
        if (!request.empty()) {
            REQUIRE_EQ(receiver.accept_key_material(
                           request, false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }
        REQUIRE_EQ(sender.encrypt(
                       sequence, clear, ciphertext, packet_key),
            Error::none);
        REQUIRE_EQ(receiver.decrypt(
                       packet_key, sequence,
                       ciphertext, decrypted),
            Error::none);
        REQUIRE_EQ(decrypted, clear);
        // The transport reports accepted CTR sequences after the receive
        // window validated them; the crypto session no longer infers them.
        receiver.note_accepted_receive_sequence(sequence);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        sequence = sequence.next();
    }

    // The even selector has now been announced for a new generation, while
    // the stored Haivision-style retransmission still carries the old even
    // ciphertext and its original packet sequence.
    REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);
    REQUIRE_EQ(receiver.decrypt(
                   old_key, SequenceNumber{100},
                   old_ciphertext, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, old_clear);

    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
    REQUIRE_EQ(sender.encrypt(
                   sequence, clear, ciphertext, packet_key),
        Error::none);
    REQUIRE_EQ(packet_key, EncryptionKey::odd);
    REQUIRE_EQ(receiver.decrypt(
                   packet_key, sequence,
                   ciphertext, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, clear);

    REQUIRE_EQ(receiver.decrypt(
                   old_key, SequenceNumber{100},
                   old_ciphertext, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, old_clear);
    REQUIRE_EQ(receiver.decrypt(
                   packet_key, sequence,
                   ciphertext, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, clear);
}

TEST(crypto_session_preserves_payloads_across_sustained_rotation_faults)
{
    const CryptoConfiguration configuration{
        .passphrase = "sustained rotation faults",
        .key_length = 32,
        .refresh_rate_packets = 500,
        .preannouncement_packets = 200,
    };
    CryptoSession sender{configuration};
    CryptoSession receiver{configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(receiver.accept_key_material(
                   sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);

    struct PendingPacket {
        SequenceNumber sequence;
        EncryptionKey key = EncryptionKey::none;
        std::array<std::byte, 32> ciphertext{};
        std::array<std::byte, 32> plaintext{};
        std::size_t deliver_after = 0;
    };
    std::vector<PendingPacket> pending;
    const std::array<std::size_t, 3> drops{
        495, 1'495, 2'495};
    const std::array<std::size_t, 3> reorders{
        995, 1'995, 2'995};
    const std::array<std::size_t, 6> delays{
        505, 1'005, 1'505, 2'005, 2'505, 3'005};
    const auto contains =
        [](const auto& values, std::size_t occurrence) {
        return std::find(
                   values.begin(), values.end(), occurrence)
            != values.end();
    };
    const auto deliver = [&receiver](const PendingPacket& packet) {
        std::array<std::byte, 32> decrypted{};
        REQUIRE_EQ(receiver.decrypt(
                       packet.key, packet.sequence,
                       packet.ciphertext, decrypted),
            Error::none);
        REQUIRE_EQ(decrypted, packet.plaintext);
        receiver.note_accepted_receive_sequence(packet.sequence);
    };

    SequenceNumber sequence{100};
    for (std::size_t occurrence = 1;
         occurrence <= 3'500; ++occurrence) {
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto request = sender.pending_key_material();
        if (!request.empty()) {
            REQUIRE_EQ(receiver.accept_key_material(
                           request, false),
                Error::none);
            // Haivision may repeat a KMREQ until its response arrives.
            REQUIRE_EQ(receiver.accept_key_material(
                           request, false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }

        PendingPacket packet;
        packet.sequence = sequence;
        for (std::size_t index = 0;
             index < packet.plaintext.size(); ++index) {
            packet.plaintext[index] = static_cast<std::byte>(
                (occurrence * 17U + index) & 0xffU);
        }
        REQUIRE_EQ(sender.encrypt(
                       packet.sequence, packet.plaintext,
                       packet.ciphertext, packet.key),
            Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);

        if (contains(drops, occurrence)) {
            // Model TSBPD/NAK latency that lets the selector be reused
            // multiple times before the missing packet is retransmitted.
            packet.deliver_after = 3'501U;
            pending.push_back(packet);
        } else if (contains(reorders, occurrence)) {
            packet.deliver_after = occurrence + 1U;
            pending.push_back(packet);
        } else if (contains(delays, occurrence)) {
            packet.deliver_after = occurrence + 40U;
            pending.push_back(packet);
        } else {
            deliver(packet);
        }

        for (auto candidate = pending.begin();
             candidate != pending.end();) {
            if (candidate->deliver_after > occurrence) {
                ++candidate;
                continue;
            }
            deliver(*candidate);
            candidate = pending.erase(candidate);
        }
        sequence = sequence.next();
    }
    for (const auto& packet : pending) {
        deliver(packet);
    }
}

TEST(crypto_session_rejects_ciphertext_older_than_bounded_key_history)
{
    const CryptoConfiguration configuration{
        .passphrase = "bounded receive key history",
        .key_length = 16,
        .refresh_rate_packets = 3,
        .preannouncement_packets = 1,
    };
    CryptoSession sender{configuration};
    CryptoSession receiver{configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(receiver.accept_key_material(
                   sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);

    const std::array<std::byte, 16> clear{
        std::byte{0x01}, std::byte{0x02}, std::byte{0x03},
        std::byte{0x04}, std::byte{0x05}, std::byte{0x06},
        std::byte{0x07}, std::byte{0x08}, std::byte{0x09},
        std::byte{0x0a}, std::byte{0x0b}, std::byte{0x0c},
        std::byte{0x0d}, std::byte{0x0e}, std::byte{0x0f},
        std::byte{0x10},
    };
    std::array<std::byte, 16> old_ciphertext{};
    EncryptionKey old_key = EncryptionKey::none;
    REQUIRE_EQ(sender.encrypt(
                   SequenceNumber{100}, clear,
                   old_ciphertext, old_key),
        Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);

    SequenceNumber sequence{101};
    for (std::size_t occurrence = 2;
         occurrence <= 40; ++occurrence) {
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto request = sender.pending_key_material();
        if (!request.empty()) {
            REQUIRE_EQ(receiver.accept_key_material(
                           request, false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }

        std::array<std::byte, 16> ciphertext{};
        std::array<std::byte, 16> plaintext{};
        EncryptionKey key = EncryptionKey::none;
        REQUIRE_EQ(sender.encrypt(
                       sequence, clear, ciphertext, key),
            Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(receiver.decrypt(
                       key, sequence, ciphertext, plaintext),
            Error::none);
        REQUIRE_EQ(plaintext, clear);
        receiver.note_accepted_receive_sequence(sequence);
        sequence = sequence.next();
    }

    std::array<std::byte, 16> decrypted{};
    REQUIRE_EQ(receiver.decrypt(
                   old_key, SequenceNumber{100},
                   old_ciphertext, decrypted),
        Error::cryptographic_failure);
}

TEST(crypto_session_routes_current_key_past_old_half_range_ceiling)
{
    const CryptoConfiguration configuration {
        .passphrase = "long receive key history fixture",
        .key_length = 16,
        .refresh_rate_packets = maximum_key_refresh_rate,
        .preannouncement_packets = 1,
    };
    CryptoSession old_sender {configuration};
    CryptoSession current_sender {configuration};
    CryptoSession receiver {configuration};
    REQUIRE_EQ(old_sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(old_sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(old_sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);

    const SequenceNumber old_sequence {SequenceNumber::mask - 20U};
    const std::array<std::byte, 16> old_clear {std::byte {0x31}};
    const std::array<std::byte, 16> current_clear {std::byte {0x72}};
    std::array<std::byte, 16> ciphertext {};
    std::array<std::byte, 16> plaintext {};
    EncryptionKey key = EncryptionKey::none;
    REQUIRE_EQ(old_sender.encrypt(old_sequence, old_clear, ciphertext, key),
        Error::none);
    REQUIRE_EQ(receiver.decrypt(key, old_sequence, ciphertext, plaintext),
        Error::none);
    REQUIRE_EQ(plaintext, old_clear);
    receiver.note_accepted_receive_sequence(old_sequence);

    REQUIRE_EQ(current_sender.start_initiator(), Error::none);
    REQUIRE_EQ(receiver.accept_key_material(
                   current_sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(current_sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    const SequenceNumber current_start = old_sequence.advanced(6U);
    REQUIRE_EQ(
        current_sender.encrypt(current_start, current_clear, ciphertext, key),
        Error::none);
    REQUIRE_EQ(receiver.decrypt(key, current_start, ciphertext, plaintext),
        Error::none);
    REQUIRE_EQ(plaintext, current_clear);
    receiver.note_accepted_receive_sequence(current_start);

    // Model accepted progress across an otherwise omitted long flight. Every
    // observation advances by at most one receive-window-sized step.
    for (std::uint32_t offset = 8'192U;
        offset < SequenceNumber::half_range - 10U; offset += 8'192U) {
        receiver.note_accepted_receive_sequence(old_sequence.advanced(offset));
    }
    const SequenceNumber near_boundary =
        old_sequence.advanced(SequenceNumber::half_range - 10U);
    REQUIRE_EQ(
        current_sender.encrypt(near_boundary, current_clear, ciphertext, key),
        Error::none);
    REQUIRE_EQ(receiver.decrypt(key, near_boundary, ciphertext, plaintext),
        Error::none);
    REQUIRE_EQ(plaintext, current_clear);
    receiver.note_accepted_receive_sequence(near_boundary);

    const SequenceNumber past_boundary =
        old_sequence.advanced(SequenceNumber::half_range + 1U);
    REQUIRE_EQ(
        current_sender.encrypt(past_boundary, current_clear, ciphertext, key),
        Error::none);
    REQUIRE_EQ(receiver.decrypt(key, past_boundary, ciphertext, plaintext),
        Error::none);
    REQUIRE_EQ(plaintext, current_clear);
}

TEST(crypto_session_ignores_aged_discarded_receive_key_ceiling)
{
    const CryptoConfiguration configuration {
        .passphrase = "discarded receive ceiling fixture",
        .key_length = 16,
        .refresh_rate_packets = maximum_key_refresh_rate,
        .preannouncement_packets = 1,
    };
    CryptoSession receiver {configuration};
    std::array<std::unique_ptr<CryptoSession>, 7> senders {};
    const std::array<std::byte, 16> clear {std::byte {0x5a}};
    std::array<std::byte, 16> ciphertext {};
    std::array<std::byte, 16> plaintext {};
    EncryptionKey key = EncryptionKey::none;

    for (std::uint32_t index = 0; index < 6U; ++index) {
        senders[index] = std::make_unique<CryptoSession>(configuration);
        REQUIRE_EQ(senders[index]->start_initiator(), Error::none);
        REQUIRE_EQ(receiver.accept_key_material(
                       senders[index]->pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(senders[index]->acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
        const SequenceNumber sequence {index};
        REQUIRE_EQ(senders[index]->encrypt(sequence, clear, ciphertext, key),
            Error::none);
        REQUIRE_EQ(receiver.decrypt(key, sequence, ciphertext, plaintext),
            Error::none);
        REQUIRE_EQ(plaintext, clear);
        receiver.note_accepted_receive_sequence(sequence);
    }

    const SequenceNumber delayed_sequence {SequenceNumber::half_range + 1U};
    std::array<std::byte, 16> delayed_ciphertext {};
    EncryptionKey delayed_key = EncryptionKey::none;
    REQUIRE_EQ(senders[5]->encrypt(
                   delayed_sequence, clear, delayed_ciphertext, delayed_key),
        Error::none);
    for (std::uint32_t offset = 8'192U;
        offset < SequenceNumber::half_range + 10U; offset += 8'192U) {
        receiver.note_accepted_receive_sequence(SequenceNumber {offset});
    }
    const SequenceNumber frontier {SequenceNumber::half_range + 10U};
    REQUIRE_EQ(
        senders[5]->encrypt(frontier, clear, ciphertext, key), Error::none);
    REQUIRE_EQ(
        receiver.decrypt(key, frontier, ciphertext, plaintext), Error::none);
    REQUIRE_EQ(plaintext, clear);
    receiver.note_accepted_receive_sequence(frontier);

    senders[6] = std::make_unique<CryptoSession>(configuration);
    REQUIRE_EQ(senders[6]->start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(senders[6]->pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(receiver.decrypt(delayed_key, delayed_sequence,
                   delayed_ciphertext, plaintext),
        Error::none);
    REQUIRE_EQ(plaintext, clear);
}

TEST(crypto_session_derives_each_directional_kek_once_across_rotations)
{
    // The salt is constant per direction for the life of a session, so the
    // 2048-iteration PBKDF2 must run once per direction, not once per key
    // material message. Forged KMREQs with a different salt still derive.
    CtrOnlyCryptoProvider provider;
    const CryptoConfiguration configuration {
        .passphrase = "one derivation per direction",
        .key_length = 16,
        .refresh_rate_packets = 5,
        .preannouncement_packets = 2,
    };
    CryptoSession sender {configuration, provider};
    CryptoSession receiver {configuration, provider};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    const std::size_t after_handshake = provider.pbkdf2_calls();
    REQUIRE(after_handshake >= 2U);

    const auto clear = bytes_from_hex<16>("000102030405060708090a0b0c0d0e0f");
    std::array<std::byte, 16> ciphertext {};
    std::array<std::byte, 16> plaintext {};
    SequenceNumber sequence {100};
    std::size_t exchanged = 0;
    for (std::size_t packet = 0; packet < 40U; ++packet) {
        EncryptionKey key = EncryptionKey::none;
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto request = sender.pending_key_material();
        if (!request.empty()) {
            ++exchanged;
            REQUIRE_EQ(
                receiver.accept_key_material(request, false), Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }
        REQUIRE_EQ(
            sender.encrypt(sequence, clear, ciphertext, key), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(receiver.decrypt(key, sequence, ciphertext, plaintext),
            Error::none);
        REQUIRE_EQ(plaintext, clear);
        receiver.note_accepted_receive_sequence(sequence);
        sequence = sequence.next();
    }
    REQUIRE(exchanged >= 5U);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_handshake);
}

TEST(crypto_session_does_not_cache_unwrappable_fresh_salt)
{
    CtrOnlyCryptoProvider provider;
    const CryptoConfiguration configuration {
        .passphrase = "cache only validated receive kek",
        .key_length = 16,
        .refresh_rate_packets = 5,
        .preannouncement_packets = 2,
    };
    CryptoSession sender {configuration};
    CryptoSession receiver {configuration, provider};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    const std::vector<std::byte> initial_request {
        sender.pending_key_material().begin(),
        sender.pending_key_material().end()};
    REQUIRE_EQ(
        receiver.accept_key_material(initial_request, false), Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    const std::size_t after_initial = provider.pbkdf2_calls();

    auto forged = initial_request;
    const auto decoded = decode_key_material(forged);
    REQUIRE(decoded);
    const std::size_t salt_offset = static_cast<std::size_t>(
        decoded.key_material.salt.data() - forged.data());
    forged[salt_offset + srt_salt_size - 1U] ^= std::byte {0x01};
    REQUIRE_EQ(receiver.accept_key_material(forged, false),
        Error::cryptographic_failure);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_initial + 1U);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);

    std::vector<std::byte> rotation_request;
    for (int sent = 0; sent < 8 && rotation_request.empty(); ++sent) {
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto pending = sender.pending_key_material();
        rotation_request.assign(pending.begin(), pending.end());
    }
    REQUIRE(!rotation_request.empty());
    REQUIRE_EQ(
        receiver.accept_key_material(rotation_request, false), Error::none);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_initial + 1U);
}

TEST(crypto_runtime_budgets_uncached_key_derivations)
{
    using namespace robotweax::srt::compat;
    CtrOnlyCryptoProvider provider;
    const CryptoConfiguration configuration {
        .passphrase = "budget runtime key derivations",
        .key_length = 16,
        .refresh_rate_packets = 5,
        .preannouncement_packets = 2,
    };
    CryptoSession sender {configuration};
    auto receiver_crypto =
        std::make_shared<CryptoSession>(configuration, provider);
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    const std::vector<std::byte> initial_request {
        sender.pending_key_material().begin(),
        sender.pending_key_material().end()};
    REQUIRE_EQ(receiver_crypto->accept_key_material(initial_request, false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver_crypto->key_material_response(), false),
        Error::none);
    const std::size_t after_initial = provider.pbkdf2_calls();

    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, Ipv4Endpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 49}, .port = 14'209};
    std::uint64_t now = 1'000'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 490,
        .initial_sequence = SequenceNumber {900},
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = receiver_crypto,
        .now_function = [](void* context) noexcept -> std::uint64_t {
            return *static_cast<std::uint64_t*>(context);
        },
        .now_context = &now,
    }};
    PacketView request {
        .kind = PacketKind::control,
        .control = {.type = ControlType::user_defined,
            .subtype = key_material_request_subtype,
            .destination_socket_id = 490},
    };
    auto forged = initial_request;
    const auto decoded = decode_key_material(forged);
    REQUIRE(decoded);
    const std::size_t salt_offset = static_cast<std::size_t>(
        decoded.key_material.salt.data() - forged.data());
    const std::byte original_salt_byte =
        forged[salt_offset + srt_salt_size - 1U];
    forged[salt_offset + srt_salt_size - 1U] =
        original_salt_byte ^ std::byte {0x01};
    request.payload = forged;
    const Ipv4Endpoint foreign_peer {
        .address = {192, 0, 2, 50}, .port = peer.port};
    runtime.process_packet(request, foreign_peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_initial);
    // First-seen salts draw from a bucket of four tokens; the fifth distinct
    // salt within the refill interval is not derived.
    for (std::uint8_t index = 1; index <= 5; ++index) {
        forged[salt_offset + srt_salt_size - 1U] =
            original_salt_byte ^ static_cast<std::byte>(index);
        request.payload = forged;
        runtime.process_packet(request, peer);
        REQUIRE(!runtime.broken());
    }
    REQUIRE_EQ(provider.pbkdf2_calls(), after_initial + 4U);
    // A denied request gets the independent retry lane, but repeating it
    // again at the same instant must not trigger another derivation.
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_initial + 5U);
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_initial + 5U);
    const std::size_t after_bucket = provider.pbkdf2_calls();

    std::vector<std::byte> rotation_request;
    for (int sent = 0; sent < 8 && rotation_request.empty(); ++sent) {
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto pending = sender.pending_key_material();
        rotation_request.assign(pending.begin(), pending.end());
    }
    REQUIRE(!rotation_request.empty());
    request.payload = rotation_request;
    runtime.process_packet(request, peer);
    REQUIRE(!runtime.broken());
    REQUIRE_EQ(receiver_crypto->key_material_response().size(),
        rotation_request.size());
    REQUIRE(std::equal(rotation_request.begin(), rotation_request.end(),
        receiver_crypto->key_material_response().begin()));
    REQUIRE_EQ(provider.pbkdf2_calls(), after_bucket);

    // One token refills per 100 ms.
    now += 100'000;
    forged[salt_offset + srt_salt_size - 1U] =
        original_salt_byte ^ std::byte {0x06};
    request.payload = forged;
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_bucket + 1U);
    forged[salt_offset + srt_salt_size - 1U] =
        original_salt_byte ^ std::byte {0x07};
    request.payload = forged;
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_bucket + 1U);
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_bucket + 2U);
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_bucket + 2U);

    CryptoSession fresh_sender {configuration};
    REQUIRE_EQ(fresh_sender.start_initiator(), Error::none);
    const auto fresh_request = fresh_sender.pending_key_material();
    now += 100'000;
    request.payload = fresh_request;
    runtime.process_packet(request, peer);
    REQUIRE(!runtime.broken());
    REQUIRE_EQ(provider.pbkdf2_calls(), after_bucket + 3U);
    REQUIRE(std::equal(fresh_request.begin(), fresh_request.end(),
        receiver_crypto->key_material_response().begin()));
}

TEST(crypto_runtime_fresh_salt_retry_survives_a_forged_salt_flood)
{
    // A recent retry can use its own derivation lane while the first-seen
    // budget is exhausted. This trace does not exercise filter collisions
    // or saturation, which can still cause contention under attack.
    using namespace robotweax::srt::compat;
    CtrOnlyCryptoProvider provider;
    const CryptoConfiguration configuration {
        .passphrase = "fresh salt retry under flood",
        .key_length = 16,
        .refresh_rate_packets = 5,
        .preannouncement_packets = 2,
    };
    CryptoSession sender {configuration};
    auto receiver_crypto =
        std::make_shared<CryptoSession>(configuration, provider);
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    const std::vector<std::byte> initial_request {
        sender.pending_key_material().begin(),
        sender.pending_key_material().end()};
    REQUIRE_EQ(receiver_crypto->accept_key_material(initial_request, false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver_crypto->key_material_response(), false),
        Error::none);

    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, Ipv4Endpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 51}, .port = 14'210};
    std::uint64_t now = 1'000'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 491,
        .initial_sequence = SequenceNumber {900},
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = receiver_crypto,
        .now_function = [](void* context) noexcept -> std::uint64_t {
            return *static_cast<std::uint64_t*>(context);
        },
        .now_context = &now,
    }};
    PacketView request {
        .kind = PacketKind::control,
        .control = {.type = ControlType::user_defined,
            .subtype = key_material_request_subtype,
            .destination_socket_id = 491},
    };
    auto forged = initial_request;
    const auto decoded = decode_key_material(forged);
    REQUIRE(decoded);
    const std::size_t salt_offset = static_cast<std::size_t>(
        decoded.key_material.salt.data() - forged.data());
    const auto flood = [&](std::uint8_t from, std::uint8_t to) {
        for (std::uint8_t index = from; index <= to; ++index) {
            forged[salt_offset + srt_salt_size - 1U] =
                static_cast<std::byte>(index);
            forged[salt_offset + srt_salt_size - 2U] =
                static_cast<std::byte>(~index);
            request.payload = forged;
            runtime.process_packet(request, peer);
            REQUIRE(!runtime.broken());
            now += 1'000;
        }
    };
    flood(1, 40);
    const std::size_t after_flood = provider.pbkdf2_calls();

    // The legitimate peer announces a new directional key with a fresh salt
    // while the flood continues: its first copy finds no token.
    CryptoSession fresh_sender {configuration};
    REQUIRE_EQ(fresh_sender.start_initiator(), Error::none);
    const std::vector<std::byte> fresh_request {
        fresh_sender.pending_key_material().begin(),
        fresh_sender.pending_key_material().end()};
    request.payload = fresh_request;
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_flood);
    flood(41, 60);
    // Its retry (same salt) is admitted through the repeat lane although
    // the flood keeps the first-seen bucket empty.
    request.payload = fresh_request;
    runtime.process_packet(request, peer);
    REQUIRE(!runtime.broken());
    REQUIRE(std::equal(fresh_request.begin(), fresh_request.end(),
        receiver_crypto->key_material_response().begin()));
    REQUIRE_EQ(receiver_crypto->receiver_state(), CryptoState::secured);
}

namespace {

void verify_fresh_salt_retry_under_history_churn(unsigned scenario)
{
    // A 4,000/s distinct-salt flood churns beyond the old 256-entry history
    // between genuine retries. It must not erase a recent retry candidate.
    using namespace robotweax::srt::compat;
    CtrOnlyCryptoProvider provider;
    const CryptoConfiguration configuration {
        .passphrase = "fresh salt retry under flood",
        .key_length = 16,
        .refresh_rate_packets = 5,
        .preannouncement_packets = 2,
    };
    CtrOnlyCryptoProvider sender_provider;
    sender_provider.deterministic_random_bytes(0x10);
    CryptoSession sender {configuration, sender_provider};
    auto receiver_crypto =
        std::make_shared<CryptoSession>(configuration, provider);
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    const std::vector<std::byte> initial_request {
        sender.pending_key_material().begin(),
        sender.pending_key_material().end()};
    REQUIRE_EQ(receiver_crypto->accept_key_material(initial_request, false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver_crypto->key_material_response(), false),
        Error::none);

    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, Ipv4Endpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    const Ipv4Endpoint peer {.address = {192, 0, 2, 51}, .port = 14'210};
    std::uint64_t now = 1'000'000;
    ConnectionRuntime runtime {{
        .channel = channel,
        .peer = peer,
        .peer_socket_id = 491,
        .initial_sequence = SequenceNumber {900},
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = receiver_crypto,
        .now_function = [](void* context) noexcept -> std::uint64_t {
            return *static_cast<std::uint64_t*>(context);
        },
        .now_context = &now,
    }};
    PacketView request {
        .kind = PacketKind::control,
        .control = {.type = ControlType::user_defined,
            .subtype = key_material_request_subtype,
            .destination_socket_id = 491},
    };
    auto forged = initial_request;
    const auto decoded = decode_key_material(forged);
    REQUIRE(decoded);
    const std::size_t salt_offset = static_cast<std::size_t>(
        decoded.key_material.salt.data() - forged.data());
    const auto flood = [&](std::uint32_t from, std::uint32_t to) {
        for (std::uint32_t index = from; index <= to; ++index) {
            forged[salt_offset + srt_salt_size - 1U] =
                static_cast<std::byte>(index & 0xffU);
            forged[salt_offset + srt_salt_size - 2U] =
                static_cast<std::byte>((index >> 8U) & 0xffU);
            request.payload = forged;
            runtime.process_packet(request, peer);
            REQUIRE(!runtime.broken());
            now += 250;
        }
    };
    flood(1, 401);
    const std::size_t after_flood = provider.pbkdf2_calls();

    // The legitimate peer announces a new directional key with a fresh salt
    // while the flood continues: its first copy finds no token.
    CtrOnlyCryptoProvider fresh_provider;
    fresh_provider.deterministic_random_bytes(0x80);
    CryptoSession fresh_sender {configuration, fresh_provider};
    REQUIRE_EQ(fresh_sender.start_initiator(), Error::none);
    const std::vector<std::byte> fresh_request {
        fresh_sender.pending_key_material().begin(),
        fresh_sender.pending_key_material().end()};
    request.payload = fresh_request;
    runtime.process_packet(request, peer);
    REQUIRE_EQ(provider.pbkdf2_calls(), after_flood);
    flood(402, 802);
    if (scenario == 1U) {
        now += 99'500;
    } else if (scenario == 2U) {
        now += 300'000;
        flood(803, 806);
        const auto before_expired_retry = provider.pbkdf2_calls();
        request.payload = fresh_request;
        runtime.process_packet(request, peer);
        REQUIRE_EQ(provider.pbkdf2_calls(), before_expired_retry);
        REQUIRE(!std::equal(fresh_request.begin(), fresh_request.end(),
            receiver_crypto->key_material_response().begin()));
        // A denied, aged-out request is remembered again for its next retry.
        now += 100'000;
    }
    // Its retry (same salt) is admitted through the repeat lane although
    // the flood keeps the first-seen bucket empty.
    request.payload = fresh_request;
    runtime.process_packet(request, peer);
    REQUIRE(!runtime.broken());
    REQUIRE(std::equal(fresh_request.begin(), fresh_request.end(),
        receiver_crypto->key_material_response().begin()));
    REQUIRE_EQ(receiver_crypto->receiver_state(), CryptoState::secured);
}

} // namespace

TEST(crypto_runtime_fresh_salt_retry_survives_history_churn)
{
    for (const auto scenario : {0U, 1U, 2U}) {
        verify_fresh_salt_retry_under_history_churn(scenario);
    }
}

TEST(crypto_session_routes_ctr_keys_from_transport_accepted_sequences)
{
    // AES-CTR cannot authenticate a packet, so decrypt() itself records no
    // sequence for key-generation routing. The transport reports sequences
    // the receive window accepted through note_accepted_receive_sequence();
    // an unreported decrypt attempt must leave routing unchanged and genuine
    // traffic must keep decrypting across rotations.
    const CryptoConfiguration configuration {
        .passphrase = "accepted sequences route keys",
        .key_length = 16,
        .refresh_rate_packets = 5,
        .preannouncement_packets = 2,
    };
    CryptoSession sender {configuration};
    CryptoSession receiver {configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);

    const auto clear = bytes_from_hex<16>("000102030405060708090a0b0c0d0e0f");
    std::array<std::byte, 16> ciphertext {};
    std::array<std::byte, 16> plaintext {};
    SequenceNumber sequence {100};
    const auto exchange_keys = [&] {
        const auto request = sender.pending_key_material();
        if (!request.empty()) {
            REQUIRE_EQ(
                receiver.accept_key_material(request, false), Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }
    };
    const auto send_one = [&] {
        EncryptionKey key = EncryptionKey::none;
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        exchange_keys();
        REQUIRE_EQ(
            sender.encrypt(sequence, clear, ciphertext, key), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(receiver.decrypt(key, sequence, ciphertext, plaintext),
            Error::none);
        REQUIRE_EQ(plaintext, clear);
        receiver.note_accepted_receive_sequence(sequence);
        sequence = sequence.next();
    };
    send_one();

    // A decrypt attempt the transport never accepts (out of window) is not
    // reported and must not influence later key selection.
    std::array<std::byte, 16> unaccepted {};
    (void)receiver.decrypt(EncryptionKey::even,
        sequence.advanced((1U << 30) - 1U), ciphertext, unaccepted);

    for (std::size_t packet = 0; packet < 40U; ++packet) {
        send_one();
    }
}

namespace {

// Direct-session model of a runtime that lags behind the control path by a
// burst longer than the pre-announcement window: DATA still encrypted with
// the retiring generation arrives after the KMREQ that replaced its selector,
// above every sequence accepted so far. Positions follow the probe recorded
// for the PR #387 KM-1 finding: refresh 32, pre-announcement 8, the first
// successor announced at position 24 and the even selector replaced at 56.
struct GenerationOrderFixture {
    struct Packet {
        DataHeader header;
        std::array<std::byte, 32> ciphertext {};
        std::array<std::byte, 32> plaintext {};
        std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
    };

    explicit GenerationOrderFixture(bool gcm, bool selector_less_notes = false,
        SequenceNumber base = SequenceNumber {100}, bool in_place = false,
        CryptoProvider* receiver_provider = nullptr)
        : gcm_ {gcm}, selector_less_notes_ {selector_less_notes}
        , in_place_ {in_place}, base_ {base}
        , configuration_ {
              .passphrase = "generation order fixture",
              .mode = gcm ? CryptoMode::aes_gcm : CryptoMode::aes_ctr,
              .enable_aes_gcm = gcm,
              .key_length = 32,
              .refresh_rate_packets = 32,
              .preannouncement_packets = 8,
          }
        , sender {configuration_}
        , receiver {configuration_,
              receiver_provider != nullptr ? *receiver_provider
                                           : default_crypto_provider()}
    {
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        REQUIRE_EQ(
            receiver.accept_key_material(sender.pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
    }

    // Encrypts the packet at `position`, exchanging any announcement the
    // sender prepares first. Returns the packet without delivering it.
    [[nodiscard]] Packet send(unsigned position)
    {
        REQUIRE_EQ(position, next_position_);
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        if (!sender.pending_key_material().empty()) {
            ++exchanges;
            const auto announcement = sender.pending_key_material();
            last_announcement.assign(announcement.begin(), announcement.end());
            REQUIRE_EQ(
                receiver.accept_key_material(announcement, false), Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }
        Packet packet;
        packet.header.sequence = base_.advanced(position);
        packet.header.message_number = position + 1U;
        packet.header.encryption_key = sender.active_sender_key();
        for (unsigned index = 0; index < packet.plaintext.size(); ++index) {
            packet.plaintext[index] =
                static_cast<std::byte>((position * 17U + index * 29U) & 255U);
        }
        EncryptionKey selector = EncryptionKey::none;
        if (gcm_) {
            REQUIRE_EQ(sender.seal(packet.header, packet.plaintext,
                           packet.ciphertext, packet.tag, selector),
                Error::none);
        } else {
            REQUIRE_EQ(sender.encrypt(packet.header.sequence, packet.plaintext,
                           packet.ciphertext, selector),
                Error::none);
        }
        packet.header.encryption_key = selector;
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        ++next_position_;
        return packet;
    }

    // Delivers the packet; a successful round trip is reported to the
    // session the way the transport reports an accepted CTR sequence.
    [[nodiscard]] Error receive(const Packet& packet)
    {
        // In-place reception decrypts the packet's own buffer, as a
        // transport that reuses the datagram storage does.
        std::array<std::byte, 32> output {};
        if (in_place_) {
            output = packet.ciphertext;
        }
        const std::span<const std::byte> input = in_place_
            ? std::span<const std::byte> {output}
            : std::span<const std::byte> {packet.ciphertext};
        const Error error = gcm_
            ? receiver.open(packet.header, input, packet.tag, output)
            : receiver.decrypt(packet.header.encryption_key,
                  packet.header.sequence, input, output);
        if (error != Error::none) {
            if (in_place_) {
                // A rejected in-place attempt must keep the ciphertext.
                REQUIRE_EQ(output, packet.ciphertext);
            }
            return error;
        }
        if (output != packet.plaintext) {
            return Error::authentication_failure;
        }
        if (!gcm_) {
            if (selector_less_notes_) {
                receiver.note_accepted_receive_sequence(packet.header.sequence);
            } else {
                receiver.note_accepted_receive_sequence(
                    packet.header.encryption_key, packet.header.sequence);
            }
        }
        return Error::none;
    }

    void send_and_receive(unsigned first, unsigned last)
    {
        for (unsigned position = first; position <= last; ++position) {
            REQUIRE_EQ(receive(send(position)), Error::none);
        }
    }

    // Delivers the most recent announcement again, as a duplicated or
    // retransmitted KMREQ does.
    void redeliver_last_announcement()
    {
        REQUIRE(!last_announcement.empty());
        REQUIRE_EQ(receiver.accept_key_material(last_announcement, false),
            Error::none);
    }

    bool gcm_;
    bool selector_less_notes_;
    bool in_place_;
    SequenceNumber base_;
    CryptoConfiguration configuration_;
    CryptoSession sender;
    CryptoSession receiver;
    std::vector<std::byte> last_announcement;
    unsigned exchanges = 0;
    unsigned next_position_ = 0;
};

// Wraps the default provider to count authenticated opens and, on request,
// to fail them after writing tentative output, as a provider may.
class ObservedOpenProvider final : public CryptoProvider {
    class Cipher final : public AuthenticatedPayloadCipher {
    public:
        Cipher(std::unique_ptr<AuthenticatedPayloadCipher> cipher,
            ObservedOpenProvider& owner)
            : cipher_(std::move(cipher))
            , owner_(owner)
        {
        }
        Error seal(std::span<const std::byte> iv,
            std::span<const std::byte> aad, std::span<const std::byte> input,
            std::span<std::byte> output,
            std::span<std::byte> tag) noexcept override
        {
            return cipher_->seal(iv, aad, input, output, tag);
        }
        Error open(std::span<const std::byte> iv,
            std::span<const std::byte> aad, std::span<const std::byte> input,
            std::span<const std::byte> tag,
            std::span<std::byte> output) noexcept override
        {
            ++owner_.opens;
            if (owner_.fail_open) {
                std::fill(output.begin(), output.end(), std::byte {0x7b});
                return Error::cryptographic_failure;
            }
            return cipher_->open(iv, aad, input, tag, output);
        }

    private:
        std::unique_ptr<AuthenticatedPayloadCipher> cipher_;
        ObservedOpenProvider& owner_;
    };
    CryptoProvider& delegate_ = default_crypto_provider();

public:
    unsigned opens = 0;
    bool fail_open = false;
    Error random_bytes(std::span<std::byte> out) noexcept override
    {
        return delegate_.random_bytes(out);
    }
    Error pbkdf2_hmac_sha1(std::span<const std::byte> p,
        std::span<const std::byte> s, std::uint32_t n,
        std::span<std::byte> out) noexcept override
    {
        return delegate_.pbkdf2_hmac_sha1(p, s, n, out);
    }
    Error wrap_key(std::span<const std::byte> k, std::span<const std::byte> in,
        std::span<std::byte> out, std::size_t& n) noexcept override
    {
        return delegate_.wrap_key(k, in, out, n);
    }
    Error unwrap_key(std::span<const std::byte> k,
        std::span<const std::byte> in, std::span<std::byte> out,
        std::size_t& n) noexcept override
    {
        return delegate_.unwrap_key(k, in, out, n);
    }
    Error make_aes_ctr_cipher(std::span<const std::byte> k,
        std::unique_ptr<PayloadCipher>& out) noexcept override
    {
        return delegate_.make_aes_ctr_cipher(k, out);
    }
    bool supports_aes_gcm() const noexcept override
    {
        return delegate_.supports_aes_gcm();
    }
    Error make_aes_gcm_cipher(std::span<const std::byte> k,
        std::unique_ptr<AuthenticatedPayloadCipher>& out) noexcept override
    {
        std::unique_ptr<AuthenticatedPayloadCipher> cipher;
        const auto result = delegate_.make_aes_gcm_cipher(k, cipher);
        if (result == Error::none) {
            out = std::make_unique<Cipher>(std::move(cipher), *this);
        }
        return result;
    }
    void secure_erase(std::span<std::byte> out) noexcept override
    {
        delegate_.secure_erase(out);
    }
};

void verify_lagging_frontier_repair(bool gcm, bool selector_less_notes)
{
    GenerationOrderFixture fixture {gcm, selector_less_notes};
    fixture.send_and_receive(0, 22);
    // Everything from 23 on is delayed past the announcement at 56 that
    // replaces the even selector. The receive frontier stays at 22.
    std::vector<GenerationOrderFixture::Packet> delayed;
    for (unsigned position = 23; position <= 56; ++position) {
        delayed.push_back(fixture.send(position));
    }
    REQUIRE_EQ(fixture.exchanges, 2U);
    REQUIRE_EQ(delayed.front().header.encryption_key, EncryptionKey::even);
    REQUIRE_EQ(delayed[9].header.encryption_key, EncryptionKey::odd);

    // The retiring even generation still owns position 23: the companion
    // odd generation has not been seen, so the frontier is no boundary.
    REQUIRE_EQ(fixture.receive(delayed[0]), Error::none);
    // An even packet inside the odd generation's accepted range is invalid
    // once that range is known; check it after the repair below.
    for (std::size_t index = 1; index < delayed.size(); ++index) {
        REQUIRE_EQ(fixture.receive(delayed[index]), Error::none);
    }
    GenerationOrderFixture::Packet relabeled = delayed[17];
    REQUIRE_EQ(relabeled.header.encryption_key, EncryptionKey::odd);
    relabeled.header.encryption_key = EncryptionKey::even;
    REQUIRE_EQ(fixture.receive(relabeled), Error::cryptographic_failure);

    // The replacement even generation starts at 64 and routes to the new
    // key now that the odd generation separates it from the retired one.
    fixture.send_and_receive(57, 70);
    REQUIRE_EQ(fixture.send(71).header.encryption_key, EncryptionKey::even);
}

void verify_companion_first_repair(bool gcm)
{
    GenerationOrderFixture fixture {gcm};
    fixture.send_and_receive(0, 22);
    std::vector<GenerationOrderFixture::Packet> delayed;
    for (unsigned position = 23; position <= 56; ++position) {
        delayed.push_back(fixture.send(position));
    }
    REQUIRE_EQ(fixture.exchanges, 2U);
    // Repairs of the odd generation arrive before the even stragglers; the
    // accepted odd positions then bound the retired even generation.
    REQUIRE_EQ(fixture.receive(delayed[17]), Error::none);
    REQUIRE_EQ(fixture.receive(delayed[33]), Error::none);
    REQUIRE_EQ(fixture.receive(delayed[0]), Error::none);
    REQUIRE_EQ(fixture.receive(delayed[8]), Error::none);
    // A new-generation packet routes to the replacement before the gap in
    // the odd generation is repaired.
    for (unsigned position = 57; position <= 63; ++position) {
        (void)fixture.send(position);
    }
    fixture.send_and_receive(64, 66);
    for (std::size_t index = 1; index < delayed.size(); ++index) {
        if (index != 8 && index != 17 && index != 33) {
            REQUIRE_EQ(fixture.receive(delayed[index]), Error::none);
        }
    }
}

void verify_ordered_and_advanced_controls(bool gcm)
{
    for (const bool advanced : {false, true}) {
        GenerationOrderFixture fixture {gcm};
        fixture.send_and_receive(0, 22);
        const auto held = fixture.send(23);
        if (advanced) {
            fixture.send_and_receive(24, 55);
            (void)fixture.send(56);
        } else {
            fixture.send_and_receive(24, 56);
        }
        REQUIRE_EQ(fixture.exchanges, 2U);
        REQUIRE_EQ(fixture.receive(held), Error::none);
        fixture.send_and_receive(57, 70);
    }
}

// Twelve generations of 32 positions: each selector is reused six times.
// The last five packets of every generation are held back until the
// announcement that replaces their selector has been accepted, so every
// generation delivers stragglers across its own replacement, optionally
// across the 31-bit rollover and into the packet's own buffer.
void verify_repeated_reuse(bool gcm, SequenceNumber base, bool in_place)
{
    GenerationOrderFixture fixture {gcm, false, base, in_place};
    std::vector<GenerationOrderFixture::Packet> held;
    std::vector<GenerationOrderFixture::Packet> delivered;
    for (unsigned position = 0; position < 12U * 32U; ++position) {
        auto packet = fixture.send(position);
        if (position % 32U == 24U && position >= 56U) {
            // The announcement replacing the previous generation's selector
            // was just accepted; its stragglers now arrive, newest first.
            std::vector<GenerationOrderFixture::Packet> still_held;
            for (auto it = held.rbegin(); it != held.rend(); ++it) {
                if (it->header.message_number <= position - 24U - 31U + 32U) {
                    REQUIRE_EQ(fixture.receive(*it), Error::none);
                    delivered.push_back(*it);
                } else {
                    still_held.push_back(*it);
                }
            }
            held.assign(still_held.rbegin(), still_held.rend());
        }
        if (position % 32U >= 27U) {
            held.push_back(packet);
        } else {
            REQUIRE_EQ(fixture.receive(packet), Error::none);
            delivered.push_back(packet);
        }
    }
    REQUIRE_EQ(fixture.exchanges, 12U);
    // A packet relabeled with the companion selector inside that
    // companion's accepted range is rejected before any decryption.
    for (const std::size_t index : {std::size_t {40}, std::size_t {300}}) {
        auto relabeled = delivered[index];
        relabeled.header.encryption_key =
            relabeled.header.encryption_key == EncryptionKey::even
            ? EncryptionKey::odd
            : EncryptionKey::even;
        REQUIRE_EQ(fixture.receive(relabeled), Error::cryptographic_failure);
    }
}

// Trusted receive progress through most of the sequence space, reported the
// way the transport reports accepted sequences. A generation retired before
// that progress must not decrypt a packet whose finite sequence is reused.
void verify_retired_generation_expires(bool gcm)
{
    GenerationOrderFixture fixture {gcm};
    fixture.send_and_receive(0, 22);
    const auto straggler = fixture.send(23);
    fixture.send_and_receive(24, 56);
    REQUIRE_EQ(fixture.exchanges, 2U);
    {
        // Control: the same straggler is accepted while its generation is
        // within its lifetime.
        GenerationOrderFixture control {gcm};
        control.send_and_receive(0, 22);
        const auto early = control.send(23);
        control.send_and_receive(24, 56);
        REQUIRE_EQ(control.receive(early), Error::none);
    }
    const SequenceNumber frontier = SequenceNumber {100}.advanced(56);
    for (unsigned step = 1; step <= 7; ++step) {
        fixture.receiver.note_accepted_receive_sequence(
            frontier.advanced(step << 28));
    }
    // One position below the straggler, a full cycle later.
    fixture.receiver.note_accepted_receive_sequence(
        SequenceNumber {100}.advanced(22));
    const Error result = fixture.receive(straggler);
    REQUIRE(result != Error::none);
    if (gcm) {
        REQUIRE_EQ(result, Error::authentication_failure);
    }
}

// A duplicated announcement neither reinstalls keys nor disturbs the
// generation bounds that route stragglers.
void verify_duplicate_announcement(bool gcm)
{
    GenerationOrderFixture fixture {gcm};
    fixture.send_and_receive(0, 22);
    std::vector<GenerationOrderFixture::Packet> delayed;
    for (unsigned position = 23; position <= 56; ++position) {
        delayed.push_back(fixture.send(position));
    }
    REQUIRE_EQ(fixture.exchanges, 2U);
    fixture.redeliver_last_announcement();
    fixture.redeliver_last_announcement();
    REQUIRE_EQ(fixture.receive(delayed[0]), Error::none);
    fixture.redeliver_last_announcement();
    for (std::size_t index = 1; index < delayed.size(); ++index) {
        REQUIRE_EQ(fixture.receive(delayed[index]), Error::none);
    }
    fixture.redeliver_last_announcement();
    fixture.send_and_receive(57, 70);
}

// Nothing was accepted before the announcement that replaced the first
// generation's selector. The retired generation has no retirement position;
// its lifetime is anchored at the first accepted packet and it still serves
// its DATA. For CTR the very first packets are ambiguous until a companion
// generation packet is accepted, so a companion packet arrives first there.
void verify_retirement_before_any_data(bool gcm)
{
    GenerationOrderFixture fixture {gcm};
    std::vector<GenerationOrderFixture::Packet> delayed;
    for (unsigned position = 0; position <= 56; ++position) {
        delayed.push_back(fixture.send(position));
    }
    REQUIRE_EQ(fixture.exchanges, 2U);
    if (!gcm) {
        REQUIRE_EQ(delayed[40].header.encryption_key, EncryptionKey::odd);
        REQUIRE_EQ(fixture.receive(delayed[40]), Error::none);
    }
    for (std::size_t index = 0; index < delayed.size(); ++index) {
        if (gcm || index != 40) {
            REQUIRE_EQ(fixture.receive(delayed[index]), Error::none);
        }
    }
    fixture.send_and_receive(57, 70);
}

// A second sender with the same passphrase announces a fresh key pair in one
// message (a re-key, not a rotation) while stragglers of both retired
// generations are still outstanding. Stragglers route to their retired
// generations, the first packets of the new pair to the new keys.
void verify_fresh_pair_rekey(bool gcm)
{
    GenerationOrderFixture fixture {gcm};
    fixture.send_and_receive(0, 19);
    const auto even_straggler = fixture.send(20);
    fixture.send_and_receive(21, 34);
    const auto odd_straggler = fixture.send(35);
    fixture.send_and_receive(36, 40);
    REQUIRE_EQ(fixture.exchanges, 1U);
    REQUIRE_EQ(even_straggler.header.encryption_key, EncryptionKey::even);
    REQUIRE_EQ(odd_straggler.header.encryption_key, EncryptionKey::odd);

    CryptoSession other {fixture.configuration_};
    REQUIRE_EQ(other.start_initiator(), Error::none);
    REQUIRE_EQ(fixture.receiver.accept_key_material(
                   other.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(other.acknowledge_key_material(
                   fixture.receiver.key_material_response(), false),
        Error::none);

    const auto fresh = [&](unsigned position) {
        GenerationOrderFixture::Packet packet;
        packet.header.sequence = SequenceNumber {100}.advanced(position);
        packet.header.message_number = position + 1U;
        packet.header.encryption_key = other.active_sender_key();
        for (unsigned index = 0; index < packet.plaintext.size(); ++index) {
            packet.plaintext[index] =
                static_cast<std::byte>((position * 13U + index * 7U) & 255U);
        }
        EncryptionKey selector = EncryptionKey::none;
        if (gcm) {
            REQUIRE_EQ(other.seal(packet.header, packet.plaintext,
                           packet.ciphertext, packet.tag, selector),
                Error::none);
        } else {
            REQUIRE_EQ(other.encrypt(packet.header.sequence, packet.plaintext,
                           packet.ciphertext, selector),
                Error::none);
        }
        packet.header.encryption_key = selector;
        REQUIRE_EQ(other.note_data_packet_sent(), Error::none);
        return packet;
    };
    REQUIRE_EQ(other.active_sender_key(), EncryptionKey::even);
    for (unsigned position = 41; position <= 48; ++position) {
        REQUIRE_EQ(fixture.receive(fresh(position)), Error::none);
    }
    REQUIRE_EQ(fixture.receive(even_straggler), Error::none);
    REQUIRE_EQ(fixture.receive(odd_straggler), Error::none);
    for (unsigned position = 49; position <= 52; ++position) {
        REQUIRE_EQ(fixture.receive(fresh(position)), Error::none);
    }
}

} // namespace

TEST(crypto_session_fresh_key_pair_rekey_keeps_stragglers_and_new_keys_apart)
{
    for (const bool gcm : {false, true}) {
        verify_fresh_pair_rekey(gcm);
    }
}

TEST(crypto_session_routes_lagging_frontier_repairs_to_the_retired_generation)
{
    for (const bool gcm : {false, true}) {
        verify_lagging_frontier_repair(gcm, false);
        verify_companion_first_repair(gcm);
        verify_ordered_and_advanced_controls(gcm);
    }
    // The selector-less acceptance report attributes the most recent
    // decrypt() the same way.
    verify_lagging_frontier_repair(false, true);
}

TEST(crypto_session_routes_stragglers_across_repeated_selector_reuse_and_wrap)
{
    for (const bool gcm : {false, true}) {
        verify_repeated_reuse(gcm, SequenceNumber {100}, false);
        verify_repeated_reuse(gcm, SequenceNumber {100}, true);
        // The 31-bit sequence rolls over inside the seventh generation.
        verify_repeated_reuse(gcm, SequenceNumber {0x7fffffffU - 200U}, false);
        verify_repeated_reuse(gcm, SequenceNumber {0x7fffffffU - 200U}, true);
    }
}

TEST(crypto_session_generation_retired_before_any_data_still_serves_its_data)
{
    for (const bool gcm : {false, true}) {
        verify_retirement_before_any_data(gcm);
    }
}

TEST(crypto_session_retired_generation_expires_after_half_sequence_space)
{
    for (const bool gcm : {false, true}) {
        verify_retired_generation_expires(gcm);
    }
}

TEST(crypto_session_duplicate_announcements_keep_generation_routing)
{
    for (const bool gcm : {false, true}) {
        verify_duplicate_announcement(gcm);
    }
}

TEST(crypto_session_gcm_verifies_tag_among_possible_generations_only)
{
    // The whole odd generation is missing: even DATA of the replacement
    // generation arrives with no companion position to separate it from the
    // retired even generation seen at the frontier. Position alone cannot
    // decide; the tag identifies the key among exactly those two.
    ObservedOpenProvider provider;
    GenerationOrderFixture fixture {
        true, false, SequenceNumber {100}, false, &provider};
    fixture.send_and_receive(0, 22);
    std::vector<GenerationOrderFixture::Packet> lost;
    for (unsigned position = 23; position <= 63; ++position) {
        lost.push_back(fixture.send(position));
    }
    REQUIRE_EQ(fixture.exchanges, 2U);
    const auto first = fixture.send(64);
    REQUIRE_EQ(first.header.encryption_key, EncryptionKey::even);
    provider.opens = 0;
    REQUIRE_EQ(fixture.receive(first), Error::none);
    REQUIRE_EQ(provider.opens, 2U);
    // The verified tag recorded the replacement generation's position, so
    // the next packet routes without a second attempt.
    provider.opens = 0;
    REQUIRE_EQ(fixture.receive(fixture.send(65)), Error::none);
    REQUIRE_EQ(provider.opens, 1U);
    // A retired-generation straggler still routes to its own key.
    provider.opens = 0;
    REQUIRE_EQ(fixture.receive(lost[0]), Error::none);
    REQUIRE_EQ(provider.opens, 1U);
    // A corrupted tag is tried against every possible generation and then
    // rejected without publishing plaintext.
    auto corrupted = lost[1];
    corrupted.tag[0] ^= std::byte {1};
    provider.opens = 0;
    REQUIRE_EQ(fixture.receive(corrupted), Error::authentication_failure);
    REQUIRE(provider.opens >= 1U);
    REQUIRE(provider.opens <= 2U);
    // A provider failure other than authentication stops immediately.
    provider.fail_open = true;
    provider.opens = 0;
    REQUIRE_EQ(fixture.receive(lost[2]), Error::cryptographic_failure);
    REQUIRE_EQ(provider.opens, 1U);
    provider.fail_open = false;
    REQUIRE_EQ(fixture.receive(lost[2]), Error::none);
}

TEST(crypto_session_ctr_ambiguous_generation_recovers_once_companion_is_seen)
{
    // The same missing-generation case without authentication: CTR cannot
    // identify the key for the first replacement-generation packet (see
    // docs/encryption.md), records no position for it, and routes correctly
    // as soon as one companion-generation packet is accepted.
    GenerationOrderFixture fixture {false};
    fixture.send_and_receive(0, 22);
    std::vector<GenerationOrderFixture::Packet> lost;
    for (unsigned position = 23; position <= 63; ++position) {
        lost.push_back(fixture.send(position));
    }
    const auto first = fixture.send(64);
    REQUIRE_EQ(first.header.encryption_key, EncryptionKey::even);
    const Error ambiguous = fixture.receive(first);
    REQUIRE(
        ambiguous == Error::none || ambiguous == Error::authentication_failure);
    REQUIRE_EQ(lost[9].header.encryption_key, EncryptionKey::odd);
    REQUIRE_EQ(fixture.receive(lost[9]), Error::none);
    REQUIRE_EQ(fixture.receive(fixture.send(65)), Error::none);
    REQUIRE_EQ(fixture.receive(first), Error::none);
    REQUIRE_EQ(fixture.receive(lost[0]), Error::none);

    // Without any companion packet, the policy ends once the companion
    // generation itself is retired: the announcement at 88 replaces the odd
    // selector, after which replacement-generation DATA routes to the newest
    // key again even though no odd position was ever accepted.
    GenerationOrderFixture stuck {false};
    stuck.send_and_receive(0, 22);
    for (unsigned position = 23; position <= 63; ++position) {
        (void)stuck.send(position);
    }
    std::vector<GenerationOrderFixture::Packet> fresh;
    for (unsigned position = 64; position <= 88; ++position) {
        fresh.push_back(stuck.send(position));
    }
    REQUIRE_EQ(stuck.exchanges, 3U);
    for (const auto& packet : fresh) {
        REQUIRE_EQ(stuck.receive(packet), Error::none);
    }
    stuck.send_and_receive(89, 100);
}

TEST(crypto_session_ctr_routes_by_reported_positions_of_late_copies)
{
    // A group member whose copies of one whole key generation arrive after
    // the group took those sequences from another member. Its receive window
    // accepts none of them. `reported` says whether their positions reach
    // the key routing anyway, as the transport now reports them.
    for (const bool reported : {false, true}) {
        GenerationOrderFixture fixture {false};
        fixture.send_and_receive(0, 31); // generation 0, even selector
        for (unsigned position = 32; position <= 63; ++position) {
            // Generation 1, odd selector: opened correctly every time.
            const auto packet = fixture.send(position);
            std::array<std::byte, 32> output {};
            REQUIRE_EQ(fixture.receiver.decrypt(packet.header.encryption_key,
                           packet.header.sequence, packet.ciphertext, output),
                Error::none);
            REQUIRE_EQ(output, packet.plaintext);
            if (reported) {
                fixture.receiver.note_accepted_receive_sequence(
                    packet.header.encryption_key, packet.header.sequence);
            }
        }
        // Generation 2 reuses the even selector; its key replaced the one of
        // generation 0, which is retained for late packets.
        const auto packet = fixture.send(64);
        REQUIRE_EQ(packet.header.encryption_key, EncryptionKey::even);
        std::array<std::byte, 32> output {};
        REQUIRE_EQ(fixture.receiver.decrypt(packet.header.encryption_key,
                       packet.header.sequence, packet.ciphertext, output),
            Error::none);
        // Without any position of generation 1 the routing cannot tell the
        // two even generations apart and picks the retired key by policy;
        // AES-CTR then yields bytes that are not the plaintext. With the
        // positions it picks the current key.
        REQUIRE_EQ(output == packet.plaintext, reported);
    }
}

TEST(crypto_session_gcm_failure_preserves_overlapping_inputs_for_retry)
{
    const CryptoConfiguration configuration {
        .passphrase = "transactional GCM open regression",
        .mode = CryptoMode::aes_gcm,
        .enable_aes_gcm = true,
        .key_length = 32,
    };
    ObservedOpenProvider provider;
    CryptoSession sender {configuration}, receiver {configuration, provider};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    DataHeader header {};
    header.sequence = SequenceNumber {100};
    header.encryption_key = sender.active_sender_key();
    std::array<std::byte, 32> clear {}, ciphertext {};
    for (std::size_t index = 0; index < clear.size(); ++index) {
        clear[index] = static_cast<std::byte>(index + 1U);
    }
    std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
    EncryptionKey selector;
    REQUIRE_EQ(
        sender.seal(header, clear, ciphertext, tag, selector), Error::none);
    REQUIRE_EQ(selector, header.encryption_key);
    auto bad_tag = tag;
    bad_tag[0] ^= std::byte {1};
    // Exact alias and both directions of partial overlap. In every case the
    // correct-tag retry uses the same input bytes after the rejected attempt.
    for (const auto offsets :
        {std::pair {0U, 0U}, std::pair {0U, 1U}, std::pair {1U, 0U}}) {
        for (unsigned failure = 0; failure < 5; ++failure) {
            std::array<std::byte, 35> storage;
            storage.fill(std::byte {0xa5});
            const auto buffer = std::span {storage}.subspan(1, 33);
            std::copy(ciphertext.begin(), ciphertext.end(),
                buffer.begin() + offsets.first);
            const auto input =
                std::span<const std::byte> {buffer}.subspan(offsets.first, 32);
            const auto output = std::span {buffer}.subspan(offsets.second, 32);
            auto failed_header = header;
            if (failure == 3) {
                failed_header.encryption_key = EncryptionKey::odd;
            }
            const auto supplied_tag = failure == 1
                ? std::span<const std::byte> {tag}.first(tag.size() - 1U)
                : std::span<const std::byte> {bad_tag};
            const auto supplied_output =
                failure == 2 ? output.first(31) : output;
            provider.fail_open = failure == 4;
            REQUIRE_EQ(receiver.open(
                           failed_header, input, supplied_tag, supplied_output),
                failure == 2 ? Error::buffer_too_small
                    : (failure == 3 || failure == 4)
                    ? Error::cryptographic_failure
                    : Error::authentication_failure);
            REQUIRE(std::equal(
                ciphertext.begin(), ciphertext.end(), input.begin()));
            if (offsets.first == 1 && offsets.second == 0) {
                REQUIRE_EQ(buffer[0], std::byte {0});
            }
            if (offsets.first == 0 && offsets.second == 1 && failure != 2) {
                REQUIRE_EQ(buffer[32], std::byte {0});
            }
            REQUIRE_EQ(storage.front(), std::byte {0xa5});
            REQUIRE_EQ(storage.back(), std::byte {0xa5});
            provider.fail_open = false;
            REQUIRE_EQ(receiver.open(header, input, tag, output), Error::none);
            REQUIRE(std::equal(clear.begin(), clear.end(), output.begin()));
            REQUIRE_EQ(storage.front(), std::byte {0xa5});
            REQUIRE_EQ(storage.back(), std::byte {0xa5});
        }
    }
    // The tag itself can overlap the destination, independently of DATA.
    for (const unsigned tag_offset : {0U, 8U, 24U}) {
        std::array<std::byte, 40> buffer;
        buffer.fill(std::byte {0xa5});
        std::copy(bad_tag.begin(), bad_tag.end(), buffer.begin() + tag_offset);
        const auto input_tag =
            std::span<const std::byte> {buffer}.subspan(tag_offset, tag.size());
        const auto output = std::span {buffer}.first(clear.size());
        REQUIRE_EQ(receiver.open(header, ciphertext, input_tag, output),
            Error::authentication_failure);
        REQUIRE(std::equal(bad_tag.begin(), bad_tag.end(), input_tag.begin()));
        for (unsigned index = 0; index < output.size(); ++index) {
            if (index < tag_offset || index >= tag_offset + tag.size()) {
                REQUIRE_EQ(output[index], std::byte {0});
            }
        }
        std::copy(tag.begin(), tag.end(), buffer.begin() + tag_offset);
        REQUIRE_EQ(
            receiver.open(header, ciphertext, input_tag, output), Error::none);
        REQUIRE(std::equal(clear.begin(), clear.end(), output.begin()));
    }
    // Empty and maximum DATA sizes retain the destination suffix on success.
    for (const std::size_t size :
        {std::size_t {0}, maximum_data_payload_size}) {
        std::array<std::byte, maximum_data_payload_size> input {}, encrypted {};
        std::array<std::byte, maximum_data_payload_size + 1U> output;
        output.fill(std::byte {0xa5});
        REQUIRE_EQ(sender.seal(header, std::span {input}.first(size),
                       std::span {encrypted}.first(size), tag, selector),
            Error::none);
        REQUIRE_EQ(receiver.open(
                       header, std::span {encrypted}.first(size), tag, output),
            Error::none);
        REQUIRE(
            std::equal(input.begin(), input.begin() + size, output.begin()));
        REQUIRE(std::all_of(
            output.begin() + size, output.end(), [](std::byte value) {
                return value == std::byte {0xa5};
            }));
    }
    CryptoSession disabled {{}};
    auto disabled_input = ciphertext;
    REQUIRE_EQ(disabled.open(header, disabled_input, tag, disabled_input),
        Error::unsupported);
    REQUIRE_EQ(disabled_input, ciphertext);
    std::array<std::byte, maximum_data_payload_size + 1U> oversized;
    oversized.fill(std::byte {0xa5});
    const auto original = oversized;
    REQUIRE_EQ(receiver.open(header, oversized, tag, oversized),
        Error::invalid_payload_size);
    REQUIRE_EQ(oversized, original);
}

TEST(key_material_state_uses_the_reference_byte_layout)
{
    // The reference implementation sends NOSECRET as 03 00 00 00 on the wire.
    const auto nosecret = encode_key_material_state(CryptoState::no_secret);
    REQUIRE_EQ(nosecret[0], std::byte {3});
    REQUIRE_EQ(nosecret[1], std::byte {0});
    REQUIRE_EQ(nosecret[2], std::byte {0});
    REQUIRE_EQ(nosecret[3], std::byte {0});

    const std::array little {
        std::byte {3}, std::byte {0}, std::byte {0}, std::byte {0}};
    const std::array big {
        std::byte {0}, std::byte {0}, std::byte {0}, std::byte {4}};
    const std::array zero {
        std::byte {0}, std::byte {0}, std::byte {0}, std::byte {0}};
    const std::array unknown {
        std::byte {6}, std::byte {0}, std::byte {0}, std::byte {0}};
    const std::array mixed {
        std::byte {3}, std::byte {0}, std::byte {0}, std::byte {4}};
    REQUIRE(decode_key_material_state(little) == CryptoState::no_secret);
    REQUIRE(decode_key_material_state(big) == CryptoState::bad_secret);
    REQUIRE(decode_key_material_state(zero) == CryptoState::unsecured);
    REQUIRE(!decode_key_material_state(unknown).has_value());
    REQUIRE(!decode_key_material_state(mixed).has_value());
    REQUIRE(
        !decode_key_material_state(std::span {little}.first(3)).has_value());

    // A reference NOSECRET response is recorded as NOSECRET, not BADSECRET.
    CryptoSession sender {{
        .passphrase = "reference state layout fixture",
    }};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(little, false),
        Error::cryptographic_failure);
    REQUIRE_EQ(sender.sender_state(), CryptoState::no_secret);
}

TEST(crypto_session_erases_pending_announcement_before_optional_fallback)
{
    CtrOnlyCryptoProvider provider;
    CryptoSession sender {
        {.passphrase = "optional erasure fixture", .key_length = 16}, provider};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE(!sender.pending_key_material().empty());
    provider.watch_erasure(sender.pending_key_material().data());
    REQUIRE_EQ(
        sender.continue_without_peer_key(CryptoState::no_secret), Error::none);
    REQUIRE(provider.observed_erasure());
    REQUIRE(sender.pending_key_material().empty());
    REQUIRE(sender.sending_without_peer_key());
}

TEST(crypto_session_reports_a_wrong_passphrase)
{
    CryptoSession sender{{
        .passphrase = "one passphrase",
    }};
    CryptoSession receiver{{
        .passphrase = "other password",
    }};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(receiver.accept_key_material(
                   sender.pending_key_material(), true),
        Error::cryptographic_failure);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::bad_secret);
}

TEST(secured_crypto_session_rejects_rogue_key_control_without_downgrade)
{
    const CryptoConfiguration configuration{
        .passphrase = "preserve secured crypto state",
        .key_length = 16,
        .refresh_rate_packets = 3,
        .preannouncement_packets = 1,
    };
    CryptoSession sender{configuration};
    CryptoSession receiver{configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    const std::vector<std::byte> initial_request(
        sender.pending_key_material().begin(),
        sender.pending_key_material().end());
    REQUIRE_EQ(receiver.accept_key_material(
                   initial_request, true),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(sender, receiver);
    REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);

    std::vector<std::byte> forged_request = initial_request;
    forged_request.back() ^= std::byte{0x01};
    REQUIRE_EQ(receiver.accept_key_material(
                   forged_request, false),
        Error::cryptographic_failure);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);

    forged_request.push_back(std::byte{0});
    REQUIRE_EQ(receiver.accept_key_material(
                   forged_request, false),
        Error::invalid_key_material);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);

    std::array<std::byte, 4> forged_response {};
    for (const std::uint8_t state :
        {static_cast<std::uint8_t>(SRT_KM_S_BADCRYPTOMODE),
            static_cast<std::uint8_t>(SRT_KM_S_E_SIZE),
            static_cast<std::uint8_t>(SRT_KM_S_E_SIZE + 1)}) {
        forged_response.back() = static_cast<std::byte>(state);
        REQUIRE_EQ(sender.acknowledge_key_material(forged_response, false),
            Error::cryptographic_failure);
        REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
    }

    const auto clear = bytes_from_hex<17>(
        "00112233445566778899aabbccddeeff01");
    std::array<std::byte, 17> encrypted{};
    std::array<std::byte, 17> decrypted{};
    EncryptionKey key = EncryptionKey::none;
    REQUIRE_EQ(sender.encrypt(
                   SequenceNumber{91}, clear, encrypted, key),
        Error::none);
    REQUIRE_EQ(receiver.decrypt(
                   key, SequenceNumber{91}, encrypted, decrypted),
        Error::none);
    REQUIRE_EQ(decrypted, clear);

    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   forged_response, false),
        Error::cryptographic_failure);
    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);

    const auto rotation_request = sender.pending_key_material();
    REQUIRE_EQ(receiver.accept_key_material(
                   rotation_request, false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
}

TEST(initial_crypto_negotiation_can_report_optional_failure)
{
    CryptoSession sender{{
        .passphrase = "optional initial encryption",
        .key_length = 16,
    }};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);

    const std::array<std::byte, 4> no_secret{
        std::byte{0}, std::byte{0}, std::byte{0},
        static_cast<std::byte>(CryptoState::no_secret),
    };
    REQUIRE_EQ(sender.acknowledge_key_material(
                   no_secret, false),
        Error::cryptographic_failure);
    REQUIRE_EQ(sender.sender_state(), CryptoState::no_secret);
}

TEST(key_material_decoder_rejects_truncated_unaligned_and_oversized_requests)
{
    CryptoSession sender{{
        .passphrase = "bounded key material parser",
        .key_length = 32,
    }};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    const auto valid = sender.pending_key_material();
    REQUIRE(decode_key_material(valid));

    for (std::size_t size = 0; size < valid.size(); ++size) {
        REQUIRE_EQ(decode_key_material(valid.first(size)).error,
            Error::invalid_key_material);
    }

    std::vector<std::byte> trailing(valid.begin(), valid.end());
    for (std::size_t extra = 1; extra <= 4; ++extra) {
        trailing.push_back(std::byte{0});
        REQUIRE_EQ(decode_key_material(trailing).error,
            Error::invalid_key_material);
    }

    std::vector<std::byte> oversized(4'096, std::byte{0});
    std::copy(valid.begin(), valid.end(), oversized.begin());
    REQUIRE_EQ(decode_key_material(oversized).error,
        Error::invalid_key_material);
}

TEST(crypto_session_supports_every_specified_aes_key_length)
{
    for (const std::size_t key_length : {16U, 24U, 32U}) {
        const CryptoConfiguration configuration{
            .passphrase = "correct horse battery",
            .key_length = key_length,
        };
        CryptoSession sender{configuration};
        CryptoSession receiver{configuration};
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        const auto material =
            decode_key_material(sender.pending_key_material());
        REQUIRE(material);
        REQUIRE_EQ(material.key_material.key_length, key_length);
        REQUIRE_EQ(receiver.accept_key_material(
                       sender.pending_key_material(), true),
            Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), true),
            Error::none);
        confirm_directional_test_keys(sender, receiver);

        const auto clear = bytes_from_hex<17>(
            "00112233445566778899aabbccddeeff01");
        std::array<std::byte, 17> encrypted{};
        std::array<std::byte, 17> decrypted{};
        EncryptionKey key = EncryptionKey::none;
        REQUIRE_EQ(sender.encrypt(
                       SequenceNumber{91}, clear, encrypted, key),
            Error::none);
        REQUIRE_EQ(receiver.decrypt(
                       key, SequenceNumber{91},
                       encrypted, decrypted),
            Error::none);
        REQUIRE_EQ(decrypted, clear);
    }
}

TEST(crypto_session_pauses_after_the_bounded_refresh_overrun)
{
    const CryptoConfiguration configuration{
        .passphrase = "correct horse battery",
        .refresh_rate_packets = 4,
        .preannouncement_packets = 1,
    };
    CryptoSession sender{configuration};
    CryptoSession receiver{configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(receiver.accept_key_material(
                   sender.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(sender, receiver);

    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
    // The successor is announced but unconfirmed. The active key continues
    // for at most one further refresh period, then new DATA pauses.
    REQUIRE_EQ(sender.refresh_overrun_positions(), 0U);
    for (int packet = 0; packet < 4; ++packet) {
        REQUIRE(sender.ready_to_send_data());
        REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    }
    REQUIRE_EQ(sender.packets_on_active_key(), 7U);
    REQUIRE_EQ(sender.refresh_overrun_positions(), 3U);
    REQUIRE(!sender.ready_to_send_data());
    REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);
    REQUIRE_EQ(receiver.accept_key_material(
                   sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    REQUIRE(sender.ready_to_send_data());
    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::even);
}

TEST(crypto_session_survives_repeated_rotation_and_sequence_rollover)
{
    constexpr std::uint32_t refresh_rate = 4;
    constexpr std::size_t rotation_count = 5;
    const CryptoConfiguration configuration{
        .passphrase = "correct horse battery",
        .key_length = 32,
        .refresh_rate_packets = refresh_rate,
        .preannouncement_packets = 1,
    };
    CryptoSession sender{configuration};
    CryptoSession receiver{configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(receiver.accept_key_material(
                   sender.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), true),
        Error::none);
    confirm_directional_test_keys(sender, receiver);

    const auto clear = bytes_from_hex<17>(
        "00112233445566778899aabbccddeeff01");
    std::array<std::byte, 17> encrypted{};
    std::array<std::byte, 17> decrypted{};
    SequenceNumber sequence{SequenceNumber::mask - 2U};
    KeyMaterialBuffer first_request;
    KeyMaterialBuffer first_response;

    for (std::size_t rotation = 0;
         rotation < rotation_count; ++rotation) {
        const EncryptionKey key_before_rotation =
            rotation % 2U == 0U ? EncryptionKey::odd : EncryptionKey::even;
        REQUIRE_EQ(sender.active_sender_key(),
            key_before_rotation);

        for (std::uint32_t packet = 0;
             packet < refresh_rate; ++packet) {
            REQUIRE_EQ(sender.prepare_rotation(), Error::none);
            const auto request = sender.pending_key_material();
            if (!request.empty()) {
                const auto decoded = decode_key_material(request);
                REQUIRE(decoded);
                REQUIRE_EQ(decoded.key_material.keys,
                    EncryptionKey::reserved);
                if (rotation == 0U) {
                    std::copy(request.begin(), request.end(),
                        first_request.bytes.begin());
                    first_request.size = request.size();
                }
                if (rotation == 2U) {
                    REQUIRE_EQ(sender.acknowledge_key_material(
                                   first_response.view(), false),
                        Error::none);
                    REQUIRE_EQ(sender.sender_state(),
                        CryptoState::securing);
                    REQUIRE(!sender.pending_key_material().empty());
                }

                REQUIRE_EQ(receiver.accept_key_material(
                               request, false),
                    Error::none);
                REQUIRE_EQ(receiver.accept_key_material(
                               request, false),
                    Error::none);
                const auto response =
                    receiver.key_material_response();
                if (rotation == 0U) {
                    std::copy(response.begin(), response.end(),
                        first_response.bytes.begin());
                    first_response.size = response.size();
                }
                REQUIRE_EQ(sender.acknowledge_key_material(
                               response, false),
                    Error::none);
                REQUIRE_EQ(sender.acknowledge_key_material(
                               response, false),
                    Error::none);
                if (rotation == 2U) {
                    REQUIRE_EQ(receiver.accept_key_material(
                                   first_request.view(), false),
                        Error::none);
                    REQUIRE(std::equal(
                        receiver.key_material_response().begin(),
                        receiver.key_material_response().end(),
                        first_request.view().begin(),
                        first_request.view().end()));
                    REQUIRE_EQ(sender.acknowledge_key_material(
                                   receiver.key_material_response(),
                                   false),
                        Error::none);
                }
            }

            REQUIRE(sender.ready_to_send_data());
            EncryptionKey packet_key = EncryptionKey::none;
            REQUIRE_EQ(sender.encrypt(
                           sequence, clear, encrypted, packet_key),
                Error::none);
            REQUIRE_EQ(packet_key, key_before_rotation);
            REQUIRE_EQ(receiver.decrypt(
                           packet_key, sequence,
                           encrypted, decrypted),
                Error::none);
            REQUIRE_EQ(decrypted, clear);
            REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
            sequence = sequence.next();
        }

        const EncryptionKey key_after_rotation =
            key_before_rotation == EncryptionKey::odd ? EncryptionKey::even
                                                      : EncryptionKey::odd;
        REQUIRE_EQ(sender.active_sender_key(),
            key_after_rotation);
        REQUIRE_EQ(sender.packets_on_active_key(), 0U);
    }

    REQUIRE_EQ(sequence, SequenceNumber{17});
    REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);
}

TEST(crypto_session_ignores_a_replayed_request_for_a_retired_key)
{
    for (const auto key_length : {16U, 24U, 32U}) {
        for (const auto initial_sequence : {100U, SequenceNumber::mask - 15U}) {
            for (const CryptoMode mode :
                {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
                const CryptoConfiguration configuration {
                    .passphrase = "retired key replay",
                    .mode = mode,
                    .enable_aes_gcm = true,
                    .key_length = key_length,
                    .refresh_rate_packets = 3,
                    .preannouncement_packets = 1,
                };
                CryptoSession sender {configuration};
                CryptoSession receiver {configuration};
                REQUIRE_EQ(sender.start_initiator(), Error::none);
                REQUIRE_EQ(receiver.accept_key_material(
                               sender.pending_key_material(), false),
                    Error::none);
                REQUIRE_EQ(sender.acknowledge_key_material(
                               receiver.key_material_response(), false),
                    Error::none);

                const std::array<std::byte, 16> clear {std::byte {0x5a}};
                // Drive enough rotations that the earliest rotation request has aged
                // out of the receiver's raw message history (4 entries), while its key
                // is still one of the retired generations.
                std::vector<std::byte> first_rotation_request;
                std::size_t rotations = 0;
                std::size_t packets = 0;
                SequenceNumber sequence {initial_sequence};
                while (rotations < 7) {
                    REQUIRE(packets++ < 64U);
                    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
                    const auto request = sender.pending_key_material();
                    if (!request.empty()) {
                        if (first_rotation_request.empty()) {
                            first_rotation_request.assign(
                                request.begin(), request.end());
                        }
                        REQUIRE_EQ(sender.accept_key_material(request, false),
                            Error::invalid_key_material);
                        REQUIRE_EQ(receiver.accept_key_material(request, false),
                            Error::none);
                        REQUIRE_EQ(sender.acknowledge_key_material(
                                       receiver.key_material_response(), false),
                            Error::none);
                        ++rotations;
                    }
                    std::array<std::byte, 16> ciphertext {};
                    std::array<std::byte, 16> plaintext {};
                    EncryptionKey key = EncryptionKey::none;
                    const DataHeader header {
                        .sequence = sequence,
                        .message_number = 1,
                        .boundary = MessageBoundary::solo,
                        .in_order = true,
                        .encryption_key = sender.active_sender_key(),
                        .timestamp = PacketTimestamp {sequence.value()},
                        .destination_socket_id = 0x1234'5678U,
                    };
                    std::array<std::byte, srt_gcm_authentication_tag_size>
                        tag {};
                    if (mode == CryptoMode::aes_gcm) {
                        REQUIRE_EQ(
                            sender.seal(header, clear, ciphertext, tag, key),
                            Error::none);
                    } else {
                        REQUIRE_EQ(
                            sender.encrypt(sequence, clear, ciphertext, key),
                            Error::none);
                    }
                    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                    if (mode == CryptoMode::aes_gcm) {
                        REQUIRE_EQ(
                            receiver.open(header, ciphertext, tag, plaintext),
                            Error::none);
                    } else {
                        REQUIRE_EQ(receiver.decrypt(
                                       key, sequence, ciphertext, plaintext),
                            Error::none);
                    }
                    REQUIRE_EQ(plaintext, clear);
                    receiver.note_accepted_receive_sequence(sequence);
                    sequence = sequence.next();
                }
                REQUIRE(!first_rotation_request.empty());
                // Both keys in this old two-key announcement have since been
                // replaced locally, but must still not cross directions.
                REQUIRE_EQ(
                    sender.accept_key_material(first_rotation_request, false),
                    Error::invalid_key_material);

                // The replay is refused without touching the secured session ...
                REQUIRE_EQ(
                    receiver.accept_key_material(first_rotation_request, false),
                    Error::invalid_key_material);
                REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);

                // ... and the peer's current key keeps working.
                std::array<std::byte, 16> ciphertext {};
                std::array<std::byte, 16> plaintext {};
                EncryptionKey key = EncryptionKey::none;
                const DataHeader header {
                    .sequence = sequence,
                    .message_number = 1,
                    .boundary = MessageBoundary::solo,
                    .in_order = true,
                    .encryption_key = sender.active_sender_key(),
                    .timestamp = PacketTimestamp {sequence.value()},
                    .destination_socket_id = 0x1234'5678U,
                };
                if (mode == CryptoMode::aes_gcm) {
                    std::array<std::byte, srt_gcm_authentication_tag_size>
                        tag {};
                    REQUIRE_EQ(sender.seal(header, clear, ciphertext, tag, key),
                        Error::none);
                    REQUIRE_EQ(
                        receiver.open(header, ciphertext, tag, plaintext),
                        Error::none);
                } else {
                    REQUIRE_EQ(sender.encrypt(sequence, clear, ciphertext, key),
                        Error::none);
                    REQUIRE_EQ(
                        receiver.decrypt(key, sequence, ciphertext, plaintext),
                        Error::none);
                }
                REQUIRE_EQ(plaintext, clear);
            }
        }
    }
}

TEST(crypto_session_stale_response_cannot_release_a_pending_rotation)
{
    for (const auto key_length : {16U, 24U, 32U}) {
        for (const auto initial_sequence : {100U, SequenceNumber::mask - 2U}) {
            for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
                for (const auto prior_rotations : {0U, 32U}) {
                    const CryptoConfiguration configuration {
                        .passphrase = "stale response boundary fixture",
                        .mode = mode,
                        .enable_aes_gcm = true,
                        .key_length = key_length,
                        .refresh_rate_packets = 3,
                        .preannouncement_packets = 1,
                    };
                    CryptoSession sender {configuration};
                    CryptoSession receiver {configuration};
                    REQUIRE_EQ(sender.start_initiator(), Error::none);
                    REQUIRE_EQ(receiver.accept_key_material(
                                   sender.pending_key_material(), false),
                        Error::none);
                    const auto initial_response =
                        receiver.key_material_response();
                    const std::vector<std::byte> stale_response {
                        initial_response.begin(), initial_response.end()};
                    REQUIRE_EQ(sender.acknowledge_key_material(
                                   initial_response, false),
                        Error::none);
                    SequenceNumber sequence {initial_sequence};
                    std::size_t packets = 0;
                    const auto exchange = [&] {
                        REQUIRE(packets++ < 128U);
                        REQUIRE(sender.ready_to_send_data());
                        const std::array<std::byte, 16> clear {
                            std::byte {0xc3}, static_cast<std::byte>(packets)};
                        std::array<std::byte, 16> ciphertext {}, plaintext {};
                        std::array<std::byte, srt_gcm_authentication_tag_size>
                            tag {};
                        EncryptionKey selected = EncryptionKey::none;
                        const DataHeader header {
                            .sequence = sequence,
                            .message_number = 1,
                            .boundary = MessageBoundary::solo,
                            .in_order = true,
                            .encryption_key = sender.active_sender_key(),
                            .timestamp = PacketTimestamp {sequence.value()},
                            .destination_socket_id = 0x1234'5678U,
                        };
                        if (mode == CryptoMode::aes_gcm) {
                            REQUIRE_EQ(sender.seal(header, clear, ciphertext,
                                           tag, selected),
                                Error::none);
                            REQUIRE_EQ(receiver.open(
                                           header, ciphertext, tag, plaintext),
                                Error::none);
                        } else {
                            REQUIRE_EQ(sender.encrypt(sequence, clear,
                                           ciphertext, selected),
                                Error::none);
                            REQUIRE_EQ(receiver.decrypt(selected, sequence,
                                           ciphertext, plaintext),
                                Error::none);
                        }
                        REQUIRE_EQ(plaintext, clear);
                        receiver.note_accepted_receive_sequence(sequence);
                        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                        sequence = sequence.next();
                    };
                    for (unsigned rotation = 0; rotation < prior_rotations;
                        ++rotation) {
                        exchange();
                        exchange();
                        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
                        REQUIRE_EQ(receiver.accept_key_material(
                                       sender.pending_key_material(), false),
                            Error::none);
                        REQUIRE_EQ(sender.acknowledge_key_material(
                                       receiver.key_material_response(), false),
                            Error::none);
                        exchange();
                        REQUIRE_EQ(sender.packets_on_active_key(), 0U);
                    }
                    exchange();
                    exchange();
                    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
                    const auto request = sender.pending_key_material();
                    const std::vector<std::byte> pending {
                        request.begin(), request.end()};
                    REQUIRE(!pending.empty());
                    const auto active = sender.active_sender_key();
                    REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
                    // The unconfirmed successor does not stop DATA within the
                    // bounded overrun; only an exact KMRSP confirms it.
                    REQUIRE(sender.ready_to_send_data());
                    const auto stale_result = prior_rotations == 0U
                        ? Error::none
                        : Error::invalid_key_material;
                    for (unsigned duplicate = 0; duplicate < 2U; ++duplicate) {
                        REQUIRE_EQ(sender.acknowledge_key_material(
                                       stale_response, false),
                            stale_result);
                        REQUIRE_EQ(
                            sender.sender_state(), CryptoState::securing);
                        REQUIRE(sender.ready_to_send_data());
                        REQUIRE_EQ(sender.active_sender_key(), active);
                        REQUIRE_EQ(sender.packets_on_active_key(), 2U);
                        const auto still_pending =
                            sender.pending_key_material();
                        REQUIRE_EQ(std::vector<std::byte>(still_pending.begin(),
                                       still_pending.end()),
                            pending);
                    }
                    REQUIRE_EQ(receiver.accept_key_material(pending, false),
                        Error::none);
                    REQUIRE_EQ(sender.acknowledge_key_material(
                                   receiver.key_material_response(), false),
                        Error::none);
                    REQUIRE(sender.ready_to_send_data());
                    REQUIRE(sender.pending_key_material().empty());
                    REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
                    REQUIRE_EQ(
                        sender.acknowledge_key_material(stale_response, false),
                        stale_result);
                    REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
                    REQUIRE(sender.ready_to_send_data());
                    exchange();
                    REQUIRE(sender.active_sender_key() != active);
                    exchange();
                }
            }
        }
    }
}

TEST(crypto_session_recovers_legitimate_rotation_after_long_horizon_key_replay)
{
    for (const auto key_length : {16U, 24U, 32U}) {
        for (const auto initial_sequence : {100U, SequenceNumber::mask - 15U}) {
            for (const auto mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
                const CryptoConfiguration configuration {
                    .passphrase = "long horizon recovery fixture",
                    .mode = mode,
                    .enable_aes_gcm = true,
                    .key_length = key_length,
                    .refresh_rate_packets = 3,
                    .preannouncement_packets = 1,
                };
                CryptoSession sender {configuration};
                CryptoSession receiver {configuration};
                REQUIRE_EQ(sender.start_initiator(), Error::none);
                const auto initial_request = sender.pending_key_material();
                const std::vector<std::byte> recorded_request {
                    initial_request.begin(), initial_request.end()};
                REQUIRE_EQ(receiver.accept_key_material(initial_request, false),
                    Error::none);
                REQUIRE_EQ(sender.acknowledge_key_material(
                               receiver.key_material_response(), false),
                    Error::none);
                SequenceNumber sequence {initial_sequence};
                std::size_t announcements = 0;
                std::size_t packets = 0;
                const auto announce = [&] {
                    REQUIRE_EQ(sender.prepare_rotation(), Error::none);
                    const auto request = sender.pending_key_material();
                    if (!request.empty()) {
                        REQUIRE_EQ(receiver.accept_key_material(request, false),
                            Error::none);
                        REQUIRE_EQ(sender.acknowledge_key_material(
                                       receiver.key_material_response(), false),
                            Error::none);
                        ++announcements;
                    }
                };
                const auto exchange = [&] {
                    REQUIRE(packets++ < 160U);
                    const std::array<std::byte, 16> clear {
                        std::byte {0x5a}, static_cast<std::byte>(packets)};
                    std::array<std::byte, 16> ciphertext {}, plaintext {};
                    std::array<std::byte, srt_gcm_authentication_tag_size>
                        tag {};
                    EncryptionKey selected = EncryptionKey::none;
                    const DataHeader header {
                        .sequence = sequence,
                        .message_number = 1,
                        .boundary = MessageBoundary::solo,
                        .in_order = true,
                        .encryption_key = sender.active_sender_key(),
                        .timestamp = PacketTimestamp {sequence.value()},
                        .destination_socket_id = 0x1234'5678U,
                    };
                    if (mode == CryptoMode::aes_gcm) {
                        REQUIRE_EQ(sender.seal(header, clear, ciphertext, tag,
                                       selected),
                            Error::none);
                        REQUIRE_EQ(
                            receiver.open(header, ciphertext, tag, plaintext),
                            Error::none);
                    } else {
                        REQUIRE_EQ(sender.encrypt(
                                       sequence, clear, ciphertext, selected),
                            Error::none);
                        REQUIRE_EQ(receiver.decrypt(selected, sequence,
                                       ciphertext, plaintext),
                            Error::none);
                    }
                    REQUIRE_EQ(plaintext, clear);
                    receiver.note_accepted_receive_sequence(sequence);
                    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                    sequence = sequence.next();
                };
                // Thirty-two announcements age the initial material beyond both
                // bounded histories. This is a fixture horizon, not a wire epoch.
                do {
                    announce();
                    exchange();
                } while (announcements < 32U
                    || sender.active_sender_key() != EncryptionKey::even
                    || sender.packets_on_active_key() == 0U);

                const auto replay_result =
                    receiver.accept_key_material(recorded_request, false);
                // Do not require acceptance of an obsolete key: a future freshness
                // defense may reject it. The contract tested here is recovery.
                REQUIRE(replay_result == Error::none
                    || replay_result == Error::invalid_key_material);
                REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);

                // Advance to preannouncement with one DATA position lost in the
                // network. No corrupted plaintext is accepted during this gap.
                REQUIRE_EQ(sender.packets_on_active_key(), 1U);
                REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                sequence = sequence.next();
                const auto recovery_start = announcements;
                announce();
                REQUIRE_EQ(announcements, recovery_start + 1U);
                exchange();
                while (announcements < recovery_start + 4U) {
                    announce();
                    exchange();
                }
                REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);
            }
        }
    }
}

TEST(crypto_session_recovers_rotation_after_foreign_key_material)
{
    for (const CryptoMode mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        for (int prior_rotations = 0; prior_rotations != 4; ++prior_rotations) {
            const CryptoConfiguration configuration {
                .passphrase = "review rotation fixture",
                .mode = mode,
                .enable_aes_gcm = true,
                .refresh_rate_packets = 5,
                .preannouncement_packets = 1,
            };
            CryptoSession sender {configuration};
            CryptoSession receiver {configuration};
            CryptoSession foreign {configuration};
            REQUIRE_EQ(sender.start_initiator(), Error::none);
            REQUIRE_EQ(receiver.accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
            std::uint32_t next_sequence = 0;
            DataHeader last_header {};
            std::array<std::byte, 1> last_ciphertext {};
            std::array<std::byte, srt_gcm_authentication_tag_size> last_tag {};
            const auto send_packet = [&] {
                const SequenceNumber sequence {next_sequence};
                const std::array<std::byte, 1> clear {std::byte {42}};
                std::array<std::byte, 1> encrypted {}, decrypted {};
                EncryptionKey key = EncryptionKey::none;
                const DataHeader header {
                    .sequence = sequence,
                    .message_number = next_sequence + 1U,
                    .boundary = MessageBoundary::solo,
                    .in_order = true,
                    .encryption_key = sender.active_sender_key(),
                    .timestamp = PacketTimestamp {next_sequence},
                    .destination_socket_id = 0x1234'5678U,
                };
                if (mode == CryptoMode::aes_gcm) {
                    std::array<std::byte, srt_gcm_authentication_tag_size>
                        tag {};
                    REQUIRE_EQ(sender.seal(header, clear, encrypted, tag, key),
                        Error::none);
                    last_tag = tag;
                    REQUIRE_EQ(receiver.open(header, encrypted, tag, decrypted),
                        Error::none);
                } else {
                    REQUIRE_EQ(sender.encrypt(sequence, clear, encrypted, key),
                        Error::none);
                    REQUIRE_EQ(
                        receiver.decrypt(key, sequence, encrypted, decrypted),
                        Error::none);
                }
                REQUIRE_EQ(decrypted, clear);
                last_header = header;
                last_ciphertext = encrypted;
                receiver.note_accepted_receive_sequence(sequence);
                REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                ++next_sequence;
            };
            for (int rotation = 0; rotation < prior_rotations % 2; ++rotation) {
                for (int packet = 0; packet < 4; ++packet) {
                    send_packet();
                }
                REQUIRE_EQ(sender.prepare_rotation(), Error::none);
                REQUIRE_EQ(receiver.accept_key_material(
                               sender.pending_key_material(), false),
                    Error::none);
                REQUIRE_EQ(sender.acknowledge_key_material(
                               receiver.key_material_response(), false),
                    Error::none);
                send_packet();
            }
            for (int packet = 0; packet < 4; ++packet) {
                send_packet();
            }
            REQUIRE_EQ(foreign.start_initiator(), Error::none);
            if (prior_rotations >= 2) {
                REQUIRE_EQ(foreign.acknowledge_key_material(
                               foreign.pending_key_material(), false),
                    Error::none);
                for (int packet = 0; packet < 4; ++packet) {
                    REQUIRE_EQ(foreign.note_data_packet_sent(), Error::none);
                }
                REQUIRE_EQ(foreign.prepare_rotation(), Error::none);
            }
            REQUIRE_EQ(receiver.accept_key_material(
                           foreign.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.prepare_rotation(), Error::none);
            const auto legitimate_request = sender.pending_key_material();
            REQUIRE(!legitimate_request.empty());
            REQUIRE_EQ(receiver.accept_key_material(legitimate_request, false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
            // Retransmission keeps the original ciphertext and selector.
            std::array<std::byte, 1> retransmitted {};
            if (mode == CryptoMode::aes_gcm) {
                REQUIRE_EQ(receiver.open(last_header, last_ciphertext, last_tag,
                               retransmitted),
                    Error::none);
            } else {
                REQUIRE_EQ(
                    receiver.decrypt(last_header.encryption_key,
                        last_header.sequence, last_ciphertext, retransmitted),
                    Error::none);
            }
            REQUIRE_EQ(retransmitted[0], std::byte {42});
            // Both announced selectors must work immediately, including the
            // still-active key before the sender changes to its successor.
            send_packet();
            send_packet();
        }
    }
}

TEST(crypto_session_preserves_receive_keys_when_material_changes_key_identity)
{
    for (const CryptoMode mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        const CryptoConfiguration configuration {
            .passphrase = "key identity contract",
            .mode = mode,
            .enable_aes_gcm = true,
        };
        CryptoSession sender {configuration};
        CryptoSession receiver {configuration};
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        const auto original = sender.pending_key_material();
        REQUIRE_EQ(receiver.accept_key_material(original, false), Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
        for (std::size_t changed = 0; changed < 9U; ++changed) {
            std::vector<std::byte> material(original.begin(), original.end());
            if (changed < 8U) {
                material[key_material_header_size + changed] ^= std::byte {1};
            } else {
                material[3] = static_cast<std::byte>(EncryptionKey::odd);
            }
            REQUIRE_EQ(receiver.accept_key_material(material, false),
                Error::invalid_key_material);
            REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);
        }
        const std::array<std::byte, 1> clear {std::byte {42}};
        std::array<std::byte, 1> encrypted {}, decrypted {};
        EncryptionKey key = EncryptionKey::none;
        const DataHeader header {
            .sequence = SequenceNumber {100},
            .message_number = 1,
            .boundary = MessageBoundary::solo,
            .in_order = true,
            .encryption_key = sender.active_sender_key(),
            .timestamp = PacketTimestamp {100},
            .destination_socket_id = 123,
        };
        if (mode == CryptoMode::aes_gcm) {
            std::array<std::byte, srt_gcm_authentication_tag_size> tag {};
            REQUIRE_EQ(
                sender.seal(header, clear, encrypted, tag, key), Error::none);
            REQUIRE_EQ(
                receiver.open(header, encrypted, tag, decrypted), Error::none);
        } else {
            REQUIRE_EQ(sender.encrypt(header.sequence, clear, encrypted, key),
                Error::none);
            REQUIRE_EQ(
                receiver.decrypt(key, header.sequence, encrypted, decrypted),
                Error::none);
        }
        REQUIRE_EQ(decrypted, clear);
    }
}

TEST(crypto_session_replayed_companion_cannot_erase_received_generations)
{
    const unsigned horizon = 10;
    const auto modes = {
        CryptoMode::aes_ctr,
#ifdef ENABLE_AEAD_API_PREVIEW
        CryptoMode::aes_gcm,
#endif
    };
    for (const auto mode : modes) {
        CryptoConfiguration config {
            .passphrase = "private long horizon replay fixture",
            .mode = mode,
            .enable_aes_gcm = mode == CryptoMode::aes_gcm,
            .key_length = 16,
            .refresh_rate_packets = 3,
            .preannouncement_packets = 1};
        CryptoSession sender {config};
        auto receiver = std::make_shared<CryptoSession>(config);
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        auto request = sender.pending_key_material();
        std::vector<std::byte> recorded;
        REQUIRE_EQ(receiver->accept_key_material(request, false), Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver->key_material_response(), false),
            Error::none);
        const auto original = decode_key_material(request);
        REQUIRE(original);

        unsigned rotations = 0, packets = 0;
        std::array<std::byte, 32> saved_even {}, saved_odd {};
        DataHeader even_header {}, odd_header {};
        SequenceNumber seq {SequenceNumber::mask - 15U};
        const std::array<std::byte, 16> plaintext {
            std::byte {0x5a}, std::byte {0x33}};
        auto protect = [&](std::array<std::byte, 32>& wire,
                           DataHeader& header) {
            header = {.sequence = seq,
                .message_number = 1,
                .boundary = MessageBoundary::solo,
                .in_order = true,
                .encryption_key = sender.active_sender_key(),
                .timestamp = PacketTimestamp {1000},
                .destination_socket_id = 904};
            EncryptionKey key = EncryptionKey::none;
            auto error = mode == CryptoMode::aes_gcm
                ? sender.seal(header, plaintext, std::span {wire}.first(16),
                      std::span {wire}.last(16), key)
                : sender.encrypt(
                      seq, plaintext, std::span {wire}.first(16), key);
            header.encryption_key = key;
            return error;
        };
        while (rotations < horizon || sender.packets_on_active_key() == 0) {
            REQUIRE(packets++ <= 500);
            REQUIRE_EQ(sender.prepare_rotation(), Error::none);
            request = sender.pending_key_material();
            if (!request.empty()) {
                const auto km = decode_key_material(request);
                if (recorded.empty() && km
                    && km.key_material.keys == EncryptionKey::reserved)
                    recorded.assign(request.begin(), request.end());
                REQUIRE_EQ(
                    receiver->accept_key_material(request, false), Error::none);
                REQUIRE_EQ(sender.acknowledge_key_material(
                               receiver->key_material_response(), false),
                    Error::none);
                ++rotations;
            }
            std::array<std::byte, 32> wire {};
            DataHeader header;
            REQUIRE_EQ(protect(wire, header), Error::none);
            REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
            std::array<std::byte, 16> opened {};
            auto result = mode == CryptoMode::aes_gcm
                ? receiver->open(header, std::span {wire}.first(16),
                      std::span {wire}.last(16), opened)
                : receiver->decrypt(header.encryption_key, seq,
                      std::span {wire}.first(16), opened);
            REQUIRE_EQ(result, Error::none);
            REQUIRE_EQ(opened, plaintext);
            if (header.encryption_key == EncryptionKey::even) {
                saved_even = wire;
                even_header = header;
            } else {
                saved_odd = wire;
                odd_header = header;
            }
            receiver->note_accepted_receive_sequence(seq);
            seq = seq.next();
        }

        REQUIRE(!recorded.empty());
        REQUIRE_EQ(receiver->accept_key_material(recorded, false),
            Error::invalid_key_material);
        for (const auto which : {0, 1}) {
            const auto& wire = which == 0 ? saved_even : saved_odd;
            const auto& header = which == 0 ? even_header : odd_header;
            std::array<std::byte, 16> opened {};
            const auto result = mode == CryptoMode::aes_gcm
                ? receiver->open(header, std::span {wire}.first(16),
                      std::span {wire}.last(16), opened)
                : receiver->decrypt(header.encryption_key, header.sequence,
                      std::span {wire}.first(16), opened);
            REQUIRE_EQ(result, Error::none);
            REQUIRE_EQ(opened, plaintext);
        }
    }
}

TEST(session_authentication_hmac_sha256_rfc4231)
{
    std::array<std::byte, 20> key;
    key.fill(std::byte {0x0b});
    constexpr std::string_view message = "Hi There";
    std::array<std::byte, 32> tag {};
    REQUIRE_EQ(
        default_crypto_provider().hmac_sha256(key,
            std::as_bytes(std::span {message.data(), message.size()}), tag),
        Error::none);
    REQUIRE_EQ(tag,
        bytes_from_hex<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e"
                           "9376c2e32cff7"));
}

// A provider may offer a reusable keyed authenticator. Every tag it returns,
// not only the first, must equal the one-shot HMAC. OpenSSL 3.0.2 does not
// restart a keyed context on a null-key init; there the provider must decline
// (Error::unsupported) so callers use the one-shot path.
TEST(session_authentication_reusable_hmac_matches_one_shot_on_every_call)
{
    std::array<std::byte, 32> key;
    key.fill(std::byte {0x5a});
    std::unique_ptr<MessageAuthenticator> authenticator;
    const auto made =
        default_crypto_provider().make_hmac_sha256(key, authenticator);
    if (made == Error::unsupported) {
        REQUIRE(authenticator == nullptr);
        return;
    }
    REQUIRE_EQ(made, Error::none);
    REQUIRE(authenticator != nullptr);
    constexpr std::array<std::string_view, 4> messages {"first",
        "the second message is longer than one SHA-256 block: "
        "0123456789abcdef0123456789abcdef0123456789abcdef",
        "third", "first"};
    for (const auto message : messages) {
        const auto bytes =
            std::as_bytes(std::span {message.data(), message.size()});
        const std::size_t split = bytes.size() / 2U;
        const std::array<std::span<const std::byte>, 2> chunks {
            bytes.first(split), bytes.subspan(split)};
        std::array<std::byte, 32> reused {};
        std::array<std::byte, 32> one_shot {};
        REQUIRE_EQ(authenticator->compute(chunks, reused), Error::none);
        REQUIRE_EQ(default_crypto_provider().hmac_sha256(key, bytes, one_shot),
            Error::none);
        REQUIRE_EQ(reused, one_shot);
    }
}

namespace {
void establish_session_auth_pair(
    SessionAuthentication& caller, SessionAuthentication& listener)
{
    constexpr std::string_view password = "session-test-password";
    const auto secret =
        std::as_bytes(std::span {password.data(), password.size()});
    REQUIRE_EQ(caller.start(true), Error::none);
    REQUIRE_EQ(listener.start(false), Error::none);
    REQUIRE(caller.parameters().is_offer());
    REQUIRE_EQ(
        listener.establish(secret, caller.parameters(), 102, 101), Error::none);
    REQUIRE_EQ(
        caller.establish(secret, listener.parameters(), 101, 102), Error::none);
}
}

TEST(session_authentication_proofs_bind_both_peers_roles_and_key_material)
{
    SessionAuthentication caller(default_crypto_provider()),
        listener(default_crypto_provider());
    establish_session_auth_pair(caller, listener);
    const std::array material {std::byte {1}, std::byte {2}, std::byte {3}};
    SessionAuthenticationParameters proof;
    REQUIRE_EQ(listener.handshake_proof(false, material, proof), Error::none);
    REQUIRE(caller.verify_handshake(false, material, proof));
    REQUIRE(!caller.verify_handshake(true, material, proof));
    auto changed = material;
    changed[0] ^= std::byte {1};
    REQUIRE(!caller.verify_handshake(false, changed, proof));
    proof.listener_nonce[0] ^= std::byte {1};
    REQUIRE(!caller.verify_handshake(false, material, proof));
    REQUIRE_EQ(caller.handshake_proof(true, material, proof), Error::none);
    REQUIRE(listener.verify_handshake(true, material, proof));

    SessionAuthentication other_caller(default_crypto_provider()),
        other_listener(default_crypto_provider());
    establish_session_auth_pair(other_caller, other_listener);
    REQUIRE(!other_listener.verify_handshake(true, material, proof));
}

TEST(session_authentication_rejects_cross_session_reflection_and_stale_controls)
{
    SessionAuthentication caller(default_crypto_provider()),
        listener(default_crypto_provider());
    establish_session_auth_pair(caller, listener);
    SessionAuthentication other_caller(default_crypto_provider()),
        other_listener(default_crypto_provider());
    establish_session_auth_pair(other_caller, other_listener);
    const std::array first {
        std::byte {1}, std::byte {2}, std::byte {3}, std::byte {4}};
    const std::array second {
        std::byte {5}, std::byte {6}, std::byte {7}, std::byte {8}};
    std::array<std::byte, 128> request {}, response {}, retry {}, newer {};
    std::size_t request_size = 0, response_size = 0, retry_size = 0,
                newer_size = 0;
    REQUIRE_EQ(caller.seal(false, first, request, request_size), Error::none);
    REQUIRE_EQ(caller.seal(false, first, retry, retry_size), Error::none);
    REQUIRE_EQ(request, retry);
    std::span<const std::byte> material;
    const auto wire = std::span {request}.first(request_size);
    REQUIRE(!other_listener.open(false, wire, material));
    REQUIRE(!caller.open(false, wire, material));
    REQUIRE(!listener.open(true, wire, material));
    auto tampered = request;
    tampered[8] ^= std::byte {1};
    REQUIRE(!listener.open(
        false, std::span {tampered}.first(request_size), material));
    REQUIRE(listener.open(false, wire, material));
    REQUIRE(std::equal(
        material.begin(), material.end(), first.begin(), first.end()));
    REQUIRE(listener.open(false, wire, material));
    REQUIRE_EQ(
        listener.seal(true, first, response, response_size), Error::none);
    REQUIRE(
        caller.open(true, std::span {response}.first(response_size), material));
    REQUIRE_EQ(caller.seal(false, second, newer, newer_size), Error::none);
    REQUIRE(
        listener.open(false, std::span {newer}.first(newer_size), material));
    REQUIRE(!listener.open(false, wire, material));
    REQUIRE(!caller.open(
        true, std::span {response}.first(response_size), material));
    REQUIRE(!listener.open(false, first, material));
}

TEST(session_authentication_fails_closed_without_rng_or_hmac)
{
    CtrOnlyCryptoProvider failed_random;
    failed_random.fail_random_bytes();
    SessionAuthentication failed {failed_random};
    REQUIRE_EQ(failed.start(true), Error::cryptographic_failure);
    REQUIRE(!failed.ready());
    CtrOnlyCryptoProvider no_hmac;
    SessionAuthentication caller {no_hmac}, listener {no_hmac};
    REQUIRE_EQ(caller.start(true), Error::none);
    REQUIRE_EQ(listener.start(false), Error::none);
    const std::array secret {std::byte {1}, std::byte {2}};
    REQUIRE_EQ(
        listener.establish(secret, caller.parameters(), 200, 100), Error::none);
    REQUIRE_EQ(
        caller.establish(secret, listener.parameters(), 100, 200), Error::none);
    SessionAuthenticationParameters proof;
    REQUIRE(caller.handshake_proof(true, secret, proof) != Error::none);
    REQUIRE(!listener.verify_handshake(true, secret, proof));
}

TEST(session_authentication_rejects_key_replay_beyond_bounded_crypto_history)
{
    SessionAuthentication caller(default_crypto_provider()),
        listener(default_crypto_provider());
    establish_session_auth_pair(caller, listener);
    std::array<std::byte, 128> wire {}, first {}, response {},
        first_response {};
    std::size_t size = 0, first_size = 0, response_size = 0,
                first_response_size = 0;
    std::span<const std::byte> decoded;
    for (unsigned epoch = 0; epoch < 1024; ++epoch) {
        const std::array material {static_cast<std::byte>(epoch >> 8),
            static_cast<std::byte>(epoch & 255)};
        REQUIRE_EQ(caller.seal(false, material, wire, size), Error::none);
        REQUIRE(listener.open(false, std::span {wire}.first(size), decoded));
        REQUIRE_EQ(listener.seal(true, material, response, response_size),
            Error::none);
        REQUIRE(caller.open(
            true, std::span {response}.first(response_size), decoded));
        if (epoch == 0) {
            first = wire;
            first_size = size;
            first_response = response;
            first_response_size = response_size;
        } else {
            REQUIRE(!listener.open(
                false, std::span {first}.first(first_size), decoded));
            REQUIRE(!caller.open(true,
                std::span {first_response}.first(first_response_size),
                decoded));
            REQUIRE(
                listener.open(false, std::span {wire}.first(size), decoded));
        }
    }
}

TEST(session_authentication_parity_binds_header_session_role_and_replay_window)
{
    SessionAuthentication caller(default_crypto_provider()),
        listener(default_crypto_provider()),
        foreign_caller(default_crypto_provider()),
        foreign_listener(default_crypto_provider());
    establish_session_auth_pair(caller, listener);
    establish_session_auth_pair(foreign_caller, foreign_listener);
    DataHeader header;
    header.sequence = SequenceNumber {10};
    header.destination_socket_id = 102;
    const std::array parity {std::byte {1}, std::byte {2}, std::byte {3}};
    std::array<std::byte, 128> first {}, second {}, unseen {}, wire {};
    std::size_t size = 0;
    REQUIRE_EQ(caller.seal_fec(header, parity, first, size), Error::none);
    REQUIRE_EQ(size, parity.size() + authenticated_fec_overhead);
    const auto first_view = std::span {first}.first(size);
    std::span<const std::byte> opened;
    REQUIRE(!foreign_listener.open_fec(header, first_view, opened));
    REQUIRE(!caller.open_fec(header, first_view, opened));
    REQUIRE(!listener.open(false, first_view, opened));
    for (unsigned field = 0; field < 6; ++field) {
        auto changed = header;
        switch (field) {
        case 0:
            changed.sequence = SequenceNumber {11};
            break;
        case 1:
            changed.timestamp = PacketTimestamp {1};
            break;
        case 2:
            changed.destination_socket_id = 103;
            break;
        case 3:
            changed.encryption_key = EncryptionKey::odd;
            break;
        case 4:
            changed.retransmitted = true;
            break;
        case 5:
            changed.message_number = 1;
            break;
        }
        REQUIRE(!listener.open_fec(changed, first_view, opened));
    }
    wire = first;
    wire[0] =
        std::byte {0x7f}; // A forged future counter cannot evict valid IDs.
    REQUIRE(!listener.open_fec(header, std::span {wire}.first(size), opened));
    wire = first;
    wire[8] ^= std::byte {1};
    REQUIRE(!listener.open_fec(header, std::span {wire}.first(size), opened));
    REQUIRE_EQ(caller.seal_fec(header, parity, second, size), Error::none);
    REQUIRE(listener.open_fec(header, std::span {second}.first(size), opened));
    REQUIRE(
        listener.open_fec(header, first_view, opened)); // Reordering allowed.
    REQUIRE(
        std::equal(opened.begin(), opened.end(), parity.begin(), parity.end()));
    REQUIRE(!listener.open_fec(header, first_view, opened));
    REQUIRE_EQ(caller.seal_fec(header, parity, unseen, size), Error::none);
    for (unsigned i = 0; i < 1024; ++i) {
        REQUIRE_EQ(caller.seal_fec(header, parity, wire, size), Error::none);
        REQUIRE(
            listener.open_fec(header, std::span {wire}.first(size), opened));
        REQUIRE(!listener.open_fec(header, first_view, opened));
    }
    // A valid but never-seen datagram older than the window also fails closed.
    REQUIRE(!listener.open_fec(header, std::span {unseen}.first(size), opened));
    REQUIRE_EQ(listener.seal_fec(header, parity, wire, size), Error::none);
    REQUIRE(caller.open_fec(header, std::span {wire}.first(size), opened));
}

// --- Shared transmit key schedule (multicast dispatch) ---------------------

TEST(crypto_shared_schedule_maps_group_sequence_to_generation_and_selector)
{
    SharedTransmitKeySchedule schedule({
        .key_length = 16,
        .mode = CryptoMode::aes_ctr,
        .refresh_rate_packets = 64,
        .preannouncement_packets = 16,
        .origin = SequenceNumber {1'000U},
    });
    REQUIRE(!schedule.initialized());
    REQUIRE_EQ(schedule.initialize(), Error::none);
    REQUIRE(schedule.initialized());
    REQUIRE_EQ(schedule.key_length(), 16U);
    REQUIRE_EQ(schedule.refresh_rate_packets(), 64U);
    REQUIRE_EQ(schedule.preannouncement_packets(), 16U);

    // Positions count from the origin; the generation is positional.
    REQUIRE_EQ(schedule.position_of(SequenceNumber {1'000U}), 0U);
    REQUIRE_EQ(schedule.position_of(SequenceNumber {1'063U}), 63U);
    REQUIRE_EQ(schedule.generation_at(63U), 0U);
    REQUIRE_EQ(schedule.generation_at(64U), 1U);
    REQUIRE_EQ(schedule.generation_at(200U), 3U);
    REQUIRE_EQ(SharedTransmitKeySchedule::selector_of(0U), EncryptionKey::even);
    REQUIRE_EQ(SharedTransmitKeySchedule::selector_of(1U), EncryptionKey::odd);
    REQUIRE_EQ(SharedTransmitKeySchedule::selector_of(2U), EncryptionKey::even);
    // The announcement window is the last `preannouncement` positions.
    REQUIRE(!schedule.announcement_due(47U));
    REQUIRE(schedule.announcement_due(48U));
    REQUIRE(schedule.announcement_due(63U));
    REQUIRE(!schedule.announcement_due(64U));

    // A retransmitted (older) sequence maps behind the frontier and does
    // not move it; a newer one advances it.
    REQUIRE_EQ(schedule.position_of(SequenceNumber {1'200U}), 200U);
    REQUIRE_EQ(schedule.frontier_position(), 200U);
    REQUIRE_EQ(schedule.position_of(SequenceNumber {1'010U}), 10U);
    REQUIRE_EQ(schedule.frontier_position(), 200U);

    // Keys are stable per generation and distinct across generations; the
    // salt is one for the whole schedule.
    std::array<std::byte, 16> first {};
    std::array<std::byte, 16> again {};
    std::array<std::byte, 16> next {};
    REQUIRE_EQ(schedule.key_for(0U, first), Error::none);
    REQUIRE_EQ(schedule.key_for(0U, again), Error::none);
    REQUIRE(first == again);
    REQUIRE_EQ(schedule.key_for(1U, next), Error::none);
    REQUIRE(first != next);
    std::array<std::byte, srt_salt_size> salt_a {};
    std::array<std::byte, srt_salt_size> salt_b {};
    schedule.copy_salt(salt_a);
    schedule.copy_salt(salt_b);
    REQUIRE(salt_a == salt_b);
    REQUIRE(std::any_of(salt_a.begin(), salt_a.end(), [](std::byte value) {
        return value != std::byte {};
    }));

    // Only the next generation may be created on demand; a jump ahead is
    // refused, and a generation that fell out of the retained window too.
    std::array<std::byte, 16> key {};
    REQUIRE_EQ(schedule.key_for(3U, key), Error::invalid_state);
    REQUIRE_EQ(schedule.key_for(2U, key), Error::none);
    REQUIRE_EQ(schedule.key_for(3U, key), Error::none);
    REQUIRE_EQ(schedule.key_for(4U, key), Error::none);
    REQUIRE_EQ(schedule.key_for(0U, key), Error::invalid_state);
    REQUIRE_EQ(schedule.key_for(1U, key), Error::none);
    // Short destinations are refused before anything is copied.
    std::array<std::byte, 8> small {};
    REQUIRE_EQ(schedule.key_for(1U, small), Error::invalid_state);
}

TEST(crypto_shared_schedule_keeps_one_key_per_sequence_across_wraparound)
{
    // A generation period never exceeds half the sequence space, so a
    // sequence number recurring after 2^31 positions lands at least two
    // generations later and never meets the same key twice.
    SharedTransmitKeySchedule schedule({
        .key_length = 16,
        .mode = CryptoMode::aes_ctr,
        .refresh_rate_packets = static_cast<std::uint64_t>(1U) << 40U,
        .preannouncement_packets = 10,
        .origin = SequenceNumber {SequenceNumber::mask - 5U},
    });
    REQUIRE_EQ(schedule.refresh_rate_packets(),
        static_cast<std::uint64_t>(effective_key_refresh_cap));
    REQUIRE_EQ(schedule.initialize(), Error::none);
    // Crossing the 31-bit wrap keeps positions monotonic.
    REQUIRE_EQ(schedule.position_of(SequenceNumber {SequenceNumber::mask}), 5U);
    REQUIRE_EQ(schedule.position_of(SequenceNumber {0U}), 6U);
    REQUIRE_EQ(schedule.position_of(SequenceNumber {10U}), 16U);
    // The same sequence number one full cycle later is two generations on.
    const auto cycle = static_cast<std::uint64_t>(SequenceNumber::mask) + 1U;
    const std::uint64_t generation_now = schedule.generation_at(16U);
    const std::uint64_t generation_later = schedule.generation_at(16U + cycle);
    REQUIRE(generation_later >= generation_now + 2U);
    // Preannouncement is clamped strictly inside the period.
    SharedTransmitKeySchedule tight({
        .key_length = 16,
        .mode = CryptoMode::aes_ctr,
        .refresh_rate_packets = 9,
        .preannouncement_packets = 100,
    });
    REQUIRE_EQ(tight.preannouncement_packets(), 4U);
    // Unsupported key lengths and modes fail to initialize.
    SharedTransmitKeySchedule bad({.key_length = 7});
    REQUIRE_EQ(bad.initialize(), Error::invalid_state);
    SharedTransmitKeySchedule automatic({.mode = CryptoMode::automatic});
    REQUIRE_EQ(automatic.initialize(), Error::invalid_state);
}

TEST(crypto_shared_schedule_advances_unused_rotations_and_wraps)
{
    const SequenceNumber origin {SequenceNumber::mask - 3U};
    SharedTransmitKeySchedule schedule({
        .refresh_rate_packets = 64,
        .preannouncement_packets = 24,
        .origin = origin,
    });
    REQUIRE_EQ(schedule.initialize(), Error::none);
    std::array<std::byte, 16> initial {}, current {}, repeated {};
    REQUIRE_EQ(schedule.key_for(0, initial), Error::none);
    // Rejoin exactly at a rotation boundary after crossing the wire wrap.
    REQUIRE_EQ(schedule.advance_unused(origin, 512), Error::none);
    REQUIRE_EQ(schedule.frontier_position(), 512U);
    REQUIRE_EQ(schedule.position_of(origin.advanced(512)), 512U);
    REQUIRE_EQ(schedule.key_for(8, current), Error::none);
    REQUIRE(current != initial);
    REQUIRE_EQ(schedule.key_for(8, repeated), Error::none);
    REQUIRE_EQ(current, repeated);
    REQUIRE_EQ(schedule.key_for(0, repeated), Error::invalid_state);
    REQUIRE_EQ(schedule.key_for(10, repeated), Error::invalid_state);
    // Rejoin inside the announcement window: the successor remains usable.
    REQUIRE_EQ(schedule.advance_unused(origin.advanced(512), 40), Error::none);
    REQUIRE(schedule.announcement_due(schedule.frontier_position()));
    REQUIRE_EQ(schedule.key_for(9, repeated), Error::none);
    REQUIRE(repeated != current);
    // A whole wire cycle with bounded local increments never reuses a key.
    auto first = origin.advanced(552);
    for (int part = 0; part < 4; ++part) {
        constexpr auto count = SequenceNumber::half_range / 2U;
        REQUIRE_EQ(schedule.advance_unused(first, count), Error::none);
        first = first.advanced(count);
    }
    REQUIRE_EQ(schedule.frontier_position(),
        static_cast<std::uint64_t>(SequenceNumber::modulus) + 552U);
    REQUIRE_EQ(
        schedule.key_for(
            schedule.generation_at(schedule.frontier_position()), repeated),
        Error::none);
    REQUIRE(repeated != current);
}

TEST(crypto_shared_schedule_unused_advance_failure_preserves_keys_and_position)
{
    CtrOnlyCryptoProvider provider;
    SharedTransmitKeySchedule schedule({.refresh_rate_packets = 64}, provider);
    REQUIRE_EQ(schedule.initialize(), Error::none);
    std::array<std::byte, 16> initial {}, retained {};
    REQUIRE_EQ(schedule.key_for(0, initial), Error::none);
    provider.fail_random_bytes();
    // Generation 8 collides with generation 0's ring slot. Failure must
    // not erase the retained key or consume the caller's stream position.
    REQUIRE_EQ(schedule.advance_unused(SequenceNumber {0}, 512),
        Error::cryptographic_failure);
    REQUIRE_EQ(schedule.frontier_position(), 0U);
    REQUIRE_EQ(schedule.key_for(0, retained), Error::none);
    REQUIRE_EQ(initial, retained);
    REQUIRE_EQ(
        schedule.advance_unused(SequenceNumber {SequenceNumber::mask}, 1),
        Error::invalid_state);
    REQUIRE_EQ(
        schedule.advance_unused(SequenceNumber {0}, 0), Error::invalid_state);
    REQUIRE_EQ(
        schedule.advance_unused(SequenceNumber {0}, SequenceNumber::half_range),
        Error::invalid_state);
    REQUIRE_EQ(schedule.advance_unused(SequenceNumber {0}, 1), Error::none);
    REQUIRE_EQ(schedule.frontier_position(), 1U);
}

TEST(crypto_provider_aes_ctr_accepts_default_empty_spans)
{
    CryptoProvider& provider = default_crypto_provider();
    std::array<std::byte, aes_block_size> iv {};
    iv[0] = std::byte {0x42};
    for (const std::size_t key_size :
        {std::size_t {16}, std::size_t {24}, std::size_t {32}}) {
        std::array<std::byte, maximum_aes_key_size> key {};
        for (std::size_t index = 0; index < key_size; ++index) {
            key[index] = static_cast<std::byte>(index + 1U);
        }
        std::unique_ptr<PayloadCipher> cipher;
        REQUIRE_EQ(provider.make_aes_ctr_cipher(
                       std::span {key}.first(key_size), cipher),
            Error::none);
        REQUIRE(cipher != nullptr);
        const std::span<const std::byte> empty_input {};
        const std::span<std::byte> empty_output {};
        REQUIRE(empty_input.data() == nullptr);
        REQUIRE(empty_output.data() == nullptr);
        REQUIRE_EQ(
            cipher->transform(iv, empty_input, empty_output), Error::none);

        const std::array<std::byte, 19> plaintext {
            std::byte {0x11}, std::byte {0x22}, std::byte {0x33}};
        std::array<std::byte, 19> ciphertext {};
        std::array<std::byte, 19> roundtrip {};
        REQUIRE_EQ(cipher->transform(iv, plaintext, ciphertext), Error::none);
        REQUIRE_EQ(
            cipher->transform(iv, empty_input, empty_output), Error::none);
        REQUIRE_EQ(cipher->transform(iv, ciphertext, roundtrip), Error::none);
        REQUIRE_EQ(roundtrip, plaintext);
    }

    const CryptoConfiguration configuration {
        .passphrase = "empty-span-ctr-parity",
        .mode = CryptoMode::aes_ctr,
        .key_length = 16,
    };
    CryptoSession sender {configuration};
    CryptoSession receiver {configuration};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(sender.pending_key_material(), false),
        Error::none);
    REQUIRE_EQ(sender.acknowledge_key_material(
                   receiver.key_material_response(), false),
        Error::none);
    EncryptionKey selector = EncryptionKey::none;
    REQUIRE_EQ(sender.encrypt(SequenceNumber {7}, std::span<const std::byte> {},
                   std::span<std::byte> {}, selector),
        Error::none);
    REQUIRE_EQ(selector, EncryptionKey::even);
    REQUIRE_EQ(receiver.decrypt(selector, SequenceNumber {7},
                   std::span<const std::byte> {}, std::span<std::byte> {}),
        Error::none);
}

TEST(crypto_session_retract_unsecured_receiver_failure_preserves_secured_state)
{
    CryptoSession sender {{.passphrase = "retract-sender-secret"}};
    CryptoSession receiver {{.passphrase = "retract-receiver-secret"}};
    CryptoSession wrong {{.passphrase = "different-passphrase"}};
    REQUIRE_EQ(sender.start_initiator(), Error::none);
    REQUIRE_EQ(wrong.start_initiator(), Error::none);

    REQUIRE_EQ(receiver.accept_key_material(wrong.pending_key_material(), true),
        Error::cryptographic_failure);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::bad_secret);
    receiver.retract_unsecured_receiver_failure();
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::unsecured);
    REQUIRE(receiver.allows_plaintext_fallback());

    CryptoSession matching {{.passphrase = "retract-receiver-secret"}};
    REQUIRE_EQ(matching.start_initiator(), Error::none);
    REQUIRE_EQ(
        receiver.accept_key_material(matching.pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);
    receiver.retract_unsecured_receiver_failure();
    REQUIRE_EQ(receiver.receiver_state(), CryptoState::secured);
}

TEST(
    crypto_runtime_standby_discard_syncs_frontier_across_half_range_and_rotations)
{
    using namespace robotweax::srt::compat;
    constexpr std::uint32_t refresh_rate = 1U << 27U;
    constexpr std::uint32_t preannounce = 64U;
    constexpr std::uint64_t total_skip =
        static_cast<std::uint64_t>(SequenceNumber::half_range) + 100U;
    constexpr std::uint32_t step_size = 1U << 25U;

    for (const CryptoMode mode : {CryptoMode::aes_ctr, CryptoMode::aes_gcm}) {
        for (const bool startup_packet_received : {false, true}) {
            const CryptoConfiguration configuration {
                .passphrase = "standby-failover-frontier-sync",
                .mode = mode,
                .enable_aes_gcm = mode == CryptoMode::aes_gcm,
                .key_length = 16,
                .refresh_rate_packets = refresh_rate,
                .preannouncement_packets = preannounce,
            };
            CryptoSession sender {configuration};
            auto receiver_crypto =
                std::make_shared<CryptoSession>(configuration);
            REQUIRE_EQ(sender.start_initiator(), Error::none);
            REQUIRE_EQ(receiver_crypto->accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver_crypto->key_material_response(), false),
                Error::none);

            const auto channel = std::make_shared<DatagramChannel>();
            channel->set_send_hook_for_testing(
                [](std::span<const std::byte> bytes, IpEndpoint,
                    void*) noexcept -> UdpIoResult {
                    return {.bytes_transferred = bytes.size()};
                },
                nullptr);
            const Ipv4Endpoint peer {
                .address = {192, 0, 2, 77}, .port = 15'200};
            std::uint64_t now = 1'000'000;
            SocketOptions options;
            REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets, 32),
                Error::none);
            const SequenceNumber initial {SequenceNumber::mask - 500U};
            NegotiatedLiveOptions live_options {};
            live_options.receive_tsbpd = false;
            live_options.send_tsbpd = false;
            ConnectionRuntime standby {{
                .channel = channel,
                .peer = peer,
                .local_socket_id = 770,
                .peer_socket_id = 771,
                .initial_sequence = initial,
                .options = options,
                .negotiated_options = live_options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = receiver_crypto,
                .now_function = [](void* context) noexcept -> std::uint64_t {
                    return *static_cast<std::uint64_t*>(context);
                },
                .now_context = &now,
            }};

            const auto make_wire_data = [&](SequenceNumber seq,
                                            std::uint64_t stream_pos,
                                            std::byte fill,
                                            std::vector<std::byte>& storage) {
                REQUIRE_EQ(sender.prepare_data_packet(stream_pos), Error::none);
                const auto pending_km = sender.pending_key_material();
                if (!pending_km.empty()) {
                    PacketView kmreq {
                        .kind = PacketKind::control,
                        .control =
                            {
                                .type = ControlType::user_defined,
                                .subtype = key_material_request_subtype,
                                .destination_socket_id = 770,
                            },
                        .payload = pending_km,
                    };
                    standby.process_packet(kmreq, peer);
                    REQUIRE_EQ(
                        sender.acknowledge_key_material(
                            receiver_crypto->key_material_response(), false),
                        Error::none);
                }
                std::array<std::byte, 24> clear {};
                clear.fill(fill);
                PacketView packet {
                    .kind = PacketKind::data,
                    .data =
                        {
                            .sequence = seq,
                            .message_number = static_cast<std::uint32_t>(
                                (stream_pos % 1000U) + 1U),
                            .boundary = MessageBoundary::solo,
                            .in_order = true,
                            .encryption_key = sender.active_sender_key(),
                            .timestamp = PacketTimestamp {1'000U},
                            .destination_socket_id = 770,
                        },
                };
                EncryptionKey key = EncryptionKey::none;
                if (mode == CryptoMode::aes_gcm) {
                    storage.resize(
                        clear.size() + srt_gcm_authentication_tag_size);
                    REQUIRE_EQ(sender.seal(packet.data, clear,
                                   std::span {storage}.first(clear.size()),
                                   std::span {storage}.last(
                                       srt_gcm_authentication_tag_size),
                                   key),
                        Error::none);
                } else {
                    storage.resize(clear.size());
                    REQUIRE_EQ(
                        sender.encrypt(seq, clear, storage, key), Error::none);
                }
                packet.data.encryption_key = key;
                packet.payload = storage;
                REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                return packet;
            };

            std::uint64_t pos = 0;
            SequenceNumber cursor = initial;
            REQUIRE_EQ(sender.prepare_data_packet(0), Error::none);
            if (startup_packet_received) {
                std::vector<std::byte> wire;
                const auto first_pkt =
                    make_wire_data(cursor, pos, std::byte {0x11}, wire);
                standby.process_packet(first_pkt, peer);
                std::array<std::byte, 64> out {};
                const auto rcv = standby.receive_message(out, false, -1);
                REQUIRE_EQ(rcv.status, MessageIoStatus::success);
                REQUIRE_EQ(rcv.bytes, 24U);
                REQUIRE_EQ(out[0], std::byte {0x11});
                ++pos;
                cursor = cursor.next();
            }

            std::size_t rotations_observed = 0;
            while (pos < total_skip) {
                const std::uint64_t boundary =
                    ((pos / refresh_rate) + 1U) * refresh_rate;
                const std::uint64_t announce_pos = boundary - preannounce;
                const std::uint64_t last_in_gen = boundary - 1U;
                std::uint64_t next_pos = std::min(pos + step_size, total_skip);
                if (pos < announce_pos && next_pos > announce_pos) {
                    next_pos = announce_pos;
                } else if (pos < last_in_gen && next_pos > last_in_gen) {
                    next_pos = last_in_gen;
                }
                const auto delta = static_cast<std::uint32_t>(next_pos - pos);
                pos = next_pos;
                cursor = cursor.advanced(delta);
                REQUIRE_EQ(sender.prepare_data_packet(pos), Error::none);
                const auto pending_km = sender.pending_key_material();
                if (!pending_km.empty()) {
                    ++rotations_observed;
                    PacketView kmreq {
                        .kind = PacketKind::control,
                        .control =
                            {
                                .type = ControlType::user_defined,
                                .subtype = key_material_request_subtype,
                                .destination_socket_id = 770,
                            },
                        .payload = pending_km,
                    };
                    standby.process_packet(kmreq, peer);
                    REQUIRE_EQ(
                        sender.acknowledge_key_material(
                            receiver_crypto->key_material_response(), false),
                        Error::none);
                }
                if (pos == last_in_gen && pos < total_skip) {
                    REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                    ++pos;
                    cursor = cursor.next();
                }
                REQUIRE(standby.discard_received_before(cursor));
            }
            REQUIRE_EQ(rotations_observed, 8U);

            std::vector<std::byte> failover_wire;
            const auto failover_pkt =
                make_wire_data(cursor, pos, std::byte {0x7e}, failover_wire);
            standby.process_packet(failover_pkt, peer);
            std::array<std::byte, 64> delivered {};
            const auto result = standby.receive_message(delivered, false, -1);
            REQUIRE_EQ(result.status, MessageIoStatus::success);
            REQUIRE_EQ(result.bytes, 24U);
            REQUIRE(std::all_of(
                delivered.begin(), delivered.begin() + 24, [](std::byte b) {
                    return b == std::byte {0x7e};
                }));
            REQUIRE_EQ(standby.statistics(false, true)
                           .total.receiver_undecryptable.packets,
                0U);
        }
    }
}

TEST(crypto_runtime_gcm_out_of_window_replays_never_poison_receive_positions)
{
    using namespace robotweax::srt::compat;
    for (const bool with_fec : {false, true}) {
        // 1. Overrun wraparound replay: P_0 replayed past 2^30 + 100 overrun
        // positions must be rejected without poisoning Gen 1.
        {
            const CryptoConfiguration configuration {
                .passphrase = "gcm-overrun-replay-guard",
                .mode = CryptoMode::aes_gcm,
                .enable_aes_gcm = true,
                .key_length = 16,
                .refresh_rate_packets = maximum_key_refresh_rate,
                .preannouncement_packets = 16,
            };
            CryptoSession sender {configuration};
            auto receiver_crypto =
                std::make_shared<CryptoSession>(configuration);
            REQUIRE_EQ(sender.start_initiator(), Error::none);
            REQUIRE_EQ(receiver_crypto->accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver_crypto->key_material_response(), false),
                Error::none);

            const auto channel = std::make_shared<DatagramChannel>();
            channel->set_send_hook_for_testing(
                [](std::span<const std::byte> bytes, IpEndpoint,
                    void*) noexcept -> UdpIoResult {
                    return {.bytes_transferred = bytes.size()};
                },
                nullptr);
            const Ipv4Endpoint peer {
                .address = {192, 0, 2, 88}, .port = 15'300};
            std::uint64_t now = 2'000'000;
            SocketOptions options;
            REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets, 16),
                Error::none);
            if (with_fec) {
                REQUIRE_EQ(options.set_packet_filter(
                               "fec,cols:4,rows:1,layout:staircase,arq:always"),
                    Error::none);
            }
            const SequenceNumber initial {500U};
            NegotiatedLiveOptions live_options {};
            live_options.receive_tsbpd = false;
            live_options.send_tsbpd = false;
            ConnectionRuntime runtime {{
                .channel = channel,
                .peer = peer,
                .local_socket_id = 880,
                .peer_socket_id = 881,
                .initial_sequence = initial,
                .options = options,
                .negotiated_options = live_options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = receiver_crypto,
                .now_function = [](void* context) noexcept -> std::uint64_t {
                    return *static_cast<std::uint64_t*>(context);
                },
                .now_context = &now,
            }};

            const auto seal_packet = [&](SequenceNumber seq,
                                         std::uint64_t stream_pos,
                                         std::byte fill,
                                         std::vector<std::byte>& storage) {
                REQUIRE_EQ(sender.prepare_data_packet(stream_pos), Error::none);
                std::array<std::byte, 16> clear {};
                clear.fill(fill);
                PacketView pkt {
                    .kind = PacketKind::data,
                    .data =
                        {
                            .sequence = seq,
                            .message_number = static_cast<std::uint32_t>(
                                (stream_pos % 1000U) + 1U),
                            .boundary = MessageBoundary::solo,
                            .in_order = true,
                            .encryption_key = sender.active_sender_key(),
                            .timestamp = PacketTimestamp {2'000U},
                            .destination_socket_id = 880,
                        },
                };
                storage.resize(clear.size() + srt_gcm_authentication_tag_size);
                EncryptionKey key = EncryptionKey::none;
                REQUIRE_EQ(sender.seal(pkt.data, clear,
                               std::span {storage}.first(clear.size()),
                               std::span {storage}.last(
                                   srt_gcm_authentication_tag_size),
                               key),
                    Error::none);
                pkt.data.encryption_key = key;
                pkt.payload = storage;
                REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                return pkt;
            };

            std::vector<std::byte> p0_wire;
            const PacketView p0 =
                seal_packet(initial, 0U, std::byte {0xa1}, p0_wire);
            runtime.process_packet(p0, peer);
            std::array<std::byte, 64> out {};
            REQUIRE_EQ(runtime.receive_message(out, false, -1).status,
                MessageIoStatus::success);

            constexpr std::uint32_t step = 1U << 25U;
            constexpr std::uint64_t announce_at =
                static_cast<std::uint64_t>(effective_key_refresh_cap) - 16U;
            std::uint64_t pos = 1U;
            SequenceNumber cursor = initial.next();
            while (pos < announce_at) {
                const std::uint64_t next_pos =
                    std::min(pos + step, announce_at);
                const auto delta = static_cast<std::uint32_t>(next_pos - pos);
                pos = next_pos;
                cursor = cursor.advanced(delta);
                REQUIRE(runtime.discard_received_before(cursor));
            }
            REQUIRE_EQ(sender.prepare_data_packet(pos), Error::none);
            const auto gen1_km = sender.pending_key_material();
            REQUIRE(!gen1_km.empty());
            std::vector<std::byte> gen1_km_copy(gen1_km.begin(), gen1_km.end());
            runtime.process_packet(
                {.kind = PacketKind::control,
                    .control = {.type = ControlType::user_defined,
                        .subtype = key_material_request_subtype,
                        .destination_socket_id = 880},
                    .payload = gen1_km_copy},
                peer);

            // Enter refresh_overrun without acknowledging KMRSP on sender yet.
            const std::uint64_t overrun_pos =
                static_cast<std::uint64_t>(SequenceNumber::half_range) + 100U;
            const auto overrun_delta =
                static_cast<std::uint32_t>(overrun_pos - pos);
            pos = overrun_pos;
            cursor = cursor.advanced(overrun_delta);
            REQUIRE(runtime.discard_received_before(cursor));

            std::vector<std::byte> overrun_wire;
            const PacketView overrun_pkt =
                seal_packet(cursor, pos, std::byte {0xb2}, overrun_wire);
            REQUIRE_EQ(overrun_pkt.data.encryption_key, EncryptionKey::even);
            runtime.process_packet(overrun_pkt, peer);
            REQUIRE_EQ(runtime.receive_message(out, false, -1).status,
                MessageIoStatus::success);
            REQUIRE_EQ(out[0], std::byte {0xb2});

            // Replay P_0 (initial, Gen 0 even) while first_stored_sequence is
            // initial + 2^30 + 101: modular distance is +(2^30 - 101).
            REQUIRE_EQ(runtime.statistics(false, true)
                           .total.receiver_undecryptable.packets,
                0U);
            runtime.process_packet(p0, peer);
            REQUIRE_EQ(runtime.statistics(false, true)
                           .total.receiver_undecryptable.packets,
                1U);

            // Now confirm Gen 1 on sender: the next consumed packet completes
            // the overdue switch to Gen 1 (odd), and subsequent packets carry
            // Gen 1 (odd).
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver_crypto->key_material_response(), false),
                Error::none);
            ++pos;
            cursor = cursor.next();
            std::vector<std::byte> switch_wire;
            const PacketView switch_pkt =
                seal_packet(cursor, pos, std::byte {0xb9}, switch_wire);
            REQUIRE_EQ(switch_pkt.data.encryption_key, EncryptionKey::even);
            runtime.process_packet(switch_pkt, peer);
            REQUIRE_EQ(runtime.receive_message(out, false, -1).status,
                MessageIoStatus::success);

            ++pos;
            cursor = cursor.next();
            std::vector<std::byte> gen1_wire;
            const PacketView gen1_pkt =
                seal_packet(cursor, pos, std::byte {0xc3}, gen1_wire);
            REQUIRE_EQ(gen1_pkt.data.encryption_key, EncryptionKey::odd);
            runtime.process_packet(gen1_pkt, peer);
            const auto gen1_rcv = runtime.receive_message(out, false, -1);
            REQUIRE_EQ(gen1_rcv.status, MessageIoStatus::success);
            REQUIRE_EQ(gen1_rcv.bytes, 16U);
            REQUIRE_EQ(out[0], std::byte {0xc3});
            REQUIRE_EQ(runtime.statistics(false, true)
                           .total.receiver_undecryptable.packets,
                1U);
        }

        // 2. Within-epoch beyond-window authentic packet + companion-lost tag
        // disambiguation through ConnectionRuntime.
        {
            const CryptoConfiguration configuration {
                .passphrase = "gcm-beyond-window-and-companion-loss",
                .mode = CryptoMode::aes_gcm,
                .enable_aes_gcm = true,
                .key_length = 16,
                .refresh_rate_packets = 16,
                .preannouncement_packets = 4,
            };
            ObservedOpenProvider provider;
            CryptoSession sender {configuration};
            auto receiver_crypto =
                std::make_shared<CryptoSession>(configuration, provider);
            REQUIRE_EQ(sender.start_initiator(), Error::none);
            REQUIRE_EQ(receiver_crypto->accept_key_material(
                           sender.pending_key_material(), false),
                Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver_crypto->key_material_response(), false),
                Error::none);

            const auto channel = std::make_shared<DatagramChannel>();
            channel->set_send_hook_for_testing(
                [](std::span<const std::byte> bytes, IpEndpoint,
                    void*) noexcept -> UdpIoResult {
                    return {.bytes_transferred = bytes.size()};
                },
                nullptr);
            const Ipv4Endpoint peer {
                .address = {192, 0, 2, 89}, .port = 15'301};
            std::uint64_t now = 3'000'000;
            SocketOptions options;
            REQUIRE_EQ(options.set(SocketOption::receive_buffer_packets, 8),
                Error::none);
            if (with_fec) {
                REQUIRE_EQ(options.set_packet_filter(
                               "fec,cols:4,rows:1,layout:staircase,arq:always"),
                    Error::none);
            }
            const SequenceNumber initial {1'000U};
            NegotiatedLiveOptions live_options {};
            live_options.receive_tsbpd = false;
            live_options.send_tsbpd = false;
            ConnectionRuntime runtime {{
                .channel = channel,
                .peer = peer,
                .local_socket_id = 890,
                .peer_socket_id = 891,
                .initial_sequence = initial,
                .options = options,
                .negotiated_options = live_options,
                .origin = ConnectionRuntime::Clock::now(),
                .crypto = receiver_crypto,
                .now_function = [](void* context) noexcept -> std::uint64_t {
                    return *static_cast<std::uint64_t*>(context);
                },
                .now_context = &now,
            }};

            struct WirePacket {
                DataHeader header;
                std::vector<std::byte> payload;
            };
            const auto produce = [&](unsigned offset) {
                REQUIRE_EQ(sender.prepare_data_packet(offset), Error::none);
                const auto pending = sender.pending_key_material();
                if (!pending.empty()) {
                    runtime.process_packet(
                        {.kind = PacketKind::control,
                            .control = {.type = ControlType::user_defined,
                                .subtype = key_material_request_subtype,
                                .destination_socket_id = 890},
                            .payload = pending},
                        peer);
                    REQUIRE_EQ(
                        sender.acknowledge_key_material(
                            receiver_crypto->key_material_response(), false),
                        Error::none);
                }
                WirePacket wp {};
                wp.header = {
                    .sequence = initial.advanced(offset),
                    .message_number = offset + 1U,
                    .boundary = MessageBoundary::solo,
                    .in_order = true,
                    .encryption_key = sender.active_sender_key(),
                    .timestamp = PacketTimestamp {3'000U + offset},
                    .destination_socket_id = 890,
                };
                std::array<std::byte, 16> clear {};
                clear.fill(static_cast<std::byte>((offset + 1U) & 0xffU));
                wp.payload.resize(
                    clear.size() + srt_gcm_authentication_tag_size);
                EncryptionKey key = EncryptionKey::none;
                REQUIRE_EQ(sender.seal(wp.header, clear,
                               std::span {wp.payload}.first(clear.size()),
                               std::span {wp.payload}.last(
                                   srt_gcm_authentication_tag_size),
                               key),
                    Error::none);
                wp.header.encryption_key = key;
                REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
                return wp;
            };

            std::vector<WirePacket> packets;
            for (unsigned i = 0; i <= 35U; ++i) {
                packets.push_back(produce(i));
            }
            // Deliver 0..10 (Gen 0 even), leave 11..15 (Gen 0) and 16..31
            // (entire Gen 1 odd!) undelivered, then send beyond-window Gen 2
            // packet 32 while window is still [11, 19): it must NOT commit
            // Gen 2's position while rejected as beyond_window!
            std::array<std::byte, 64> out {};
            for (unsigned i = 0; i <= 10U; ++i) {
                runtime.process_packet({.kind = PacketKind::data,
                                           .data = packets[i].header,
                                           .payload = packets[i].payload},
                    peer);
                REQUIRE_EQ(runtime.receive_message(out, false, -1).status,
                    MessageIoStatus::success);
            }
            REQUIRE_EQ(packets[32].header.encryption_key, EncryptionKey::even);
            runtime.process_packet({.kind = PacketKind::data,
                                       .data = packets[32].header,
                                       .payload = packets[32].payload},
                peer);
            // If beyond-window packet 32 had committed Gen 2's position, Gen 2's
            // accepted floor would already be set and packet 32 wouldn't retry
            // or Gen 0 straggler 11 could still open cleanly. Verify Gen 0
            // straggler 11 opens in 1 attempt, then advance window to 32 and
            // verify Gen 2 packet 32 disambiguates via tag and commits!
            provider.opens = 0;
            runtime.process_packet({.kind = PacketKind::data,
                                       .data = packets[11].header,
                                       .payload = packets[11].payload},
                peer);
            REQUIRE_EQ(provider.opens, 1U);
            REQUIRE_EQ(runtime.receive_message(out, false, -1).status,
                MessageIoStatus::success);
            REQUIRE_EQ(out[0], std::byte {12});

            REQUIRE(runtime.discard_received_before(initial.advanced(32U)));
            provider.opens = 0;
            runtime.process_packet({.kind = PacketKind::data,
                                       .data = packets[32].header,
                                       .payload = packets[32].payload},
                peer);
            REQUIRE_EQ(provider.opens, 2U);
            REQUIRE_EQ(runtime.receive_message(out, false, -1).status,
                MessageIoStatus::success);
            REQUIRE_EQ(out[0], std::byte {33});

            // Once packet 32 was accepted by ReceiveBuffer and committed,
            // packet 33 routes directly to Gen 2 in a single AEAD open!
            provider.opens = 0;
            runtime.process_packet({.kind = PacketKind::data,
                                       .data = packets[33].header,
                                       .payload = packets[33].payload},
                peer);
            REQUIRE_EQ(provider.opens, 1U);
            REQUIRE_EQ(runtime.receive_message(out, false, -1).status,
                MessageIoStatus::success);
            REQUIRE_EQ(out[0], std::byte {34});
        }
    }
}

TEST(
    random_initial_sequence_excludes_max_sequence_and_redraws_without_modulo_bias)
{
    using namespace robotweax::srt::compat;
    REQUIRE(!random_initial_sequence(nullptr, nullptr).has_value());

    struct ScriptedWords {
        std::span<const std::uint32_t> words;
        std::size_t cursor = 0;
        static std::optional<std::uint32_t> next(void* opaque) noexcept
        {
            auto& self = *static_cast<ScriptedWords*>(opaque);
            if (self.cursor >= self.words.size()) {
                return std::nullopt;
            }
            return self.words[self.cursor++];
        }
    };

    // 0xFFFFFFFF and 0x7FFFFFFF both mask to SequenceNumber::mask (0x7FFFFFFF)
    // and must redraw rather than returning 0x7FFFFFFF or failing prematurely.
    constexpr std::array<std::uint32_t, 6> words {
        0xFFFFFFFFU,
        0x7FFFFFFFU,
        0x80000000U,
        0xFFFFFFFFU,
        0x7FFFFFFEU,
        0x7FFFFFFFU,
    };
    ScriptedWords scripted {.words = words};
    const auto first = random_initial_sequence(&ScriptedWords::next, &scripted);
    REQUIRE(first.has_value());
    REQUIRE_EQ(*first, 0U);
    REQUIRE_EQ(scripted.cursor, 3U);

    const auto second =
        random_initial_sequence(&ScriptedWords::next, &scripted);
    REQUIRE(second.has_value());
    REQUIRE_EQ(*second, 0x7FFFFFFEU);
    REQUIRE_EQ(scripted.cursor, 5U);

    // Exhaustion after rejecting 0x7FFFFFFF fails closed with std::nullopt.
    const auto exhausted =
        random_initial_sequence(&ScriptedWords::next, &scripted);
    REQUIRE(!exhausted.has_value());
    REQUIRE_EQ(scripted.cursor, 6U);

    REQUIRE(prepare_random_identity());
    for (std::size_t i = 0; i < 4'096U; ++i) {
        const auto seq = random_initial_sequence();
        REQUIRE(seq.has_value());
        REQUIRE(*seq < SequenceNumber::mask);
    }
}

TEST(crypto_session_idle_sequence_skip_rotates_and_clears_anchor)
{
    using namespace robotweax::srt;

    const CryptoConfiguration cfg {
        .passphrase = "idle-sequence-skip-rotation-test",
        .mode = CryptoMode::aes_ctr,
        .enable_aes_gcm = false,
        .key_length = 16,
        .refresh_rate_packets = 16,
        .preannouncement_packets = 4,
    };

    // 1. Fresh initiator with no DATA prepared yet never rotates while idle.
    {
        CryptoSession sender {cfg};
        CryptoSession receiver {cfg};
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        REQUIRE_EQ(
            receiver.accept_key_material(sender.pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
        REQUIRE(!sender.idle_skip_rotation_threshold().has_value());
        REQUIRE_EQ(sender.note_idle_sequence_skip(100U), Error::none);
        REQUIRE(sender.pending_key_material().empty());
        REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::even);

        // Encrypt one DATA packet at position 0 (announcement_at = 16 - 4 = 12).
        REQUIRE_EQ(sender.prepare_data_packet(0U), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender.idle_skip_rotation_threshold(),
            std::optional<std::uint64_t> {11U});

        // Partial skip below pre-announcement window.
        REQUIRE_EQ(sender.note_idle_sequence_skip(6U), Error::none);
        REQUIRE(sender.pending_key_material().empty());
        REQUIRE_EQ(sender.idle_skip_rotation_threshold(),
            std::optional<std::uint64_t> {6U});
        REQUIRE_EQ(sender.refresh_overrun_positions(), 0U);

        // Skip to exact pre-announcement boundary (12): prepares KMREQ.
        REQUIRE_EQ(sender.note_idle_sequence_skip(12U), Error::none);
        REQUIRE(!sender.pending_key_material().empty());
        REQUIRE_EQ(sender.sender_state(), CryptoState::securing);
        REQUIRE_EQ(sender.idle_skip_rotation_threshold(),
            std::optional<std::uint64_t> {4U});

        // Peer confirms successor key.
        REQUIRE_EQ(
            receiver.accept_key_material(sender.pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
        REQUIRE_EQ(sender.sender_state(), CryptoState::secured);
        REQUIRE_EQ(sender.idle_skip_rotation_threshold(),
            std::optional<std::uint64_t> {4U});

        // Skip to refresh boundary (16): switches to fresh odd key, clears
        // anchor, counts zero encrypted overrun, and stops idle rotations.
        REQUIRE_EQ(sender.note_idle_sequence_skip(16U), Error::none);
        REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);
        REQUIRE_EQ(sender.refresh_overrun_positions(), 0U);
        REQUIRE(!sender.idle_skip_rotation_threshold().has_value());

        // Subsequent idle skips burn zero key material on the unused key.
        REQUIRE_EQ(sender.note_idle_sequence_skip(1'000U), Error::none);
        REQUIRE(sender.pending_key_material().empty());
        REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);

        // Next DATA at position 1000 re-anchors cleanly with zero double-count.
        REQUIRE_EQ(sender.prepare_data_packet(1'000U), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender.idle_skip_rotation_threshold(),
            std::optional<std::uint64_t> {11U});

        // Backward position and >= 2^31-1 skip fail closed.
        REQUIRE_EQ(sender.note_idle_sequence_skip(1'000U),
            Error::cryptographic_failure);
        REQUIRE_EQ(
            sender.note_idle_sequence_skip(1'001U + maximum_sequences_per_key),
            Error::cryptographic_failure);
    }

    // 2. Late KMRSP arriving past refresh_rate switches cleanly on next skip.
    {
        CryptoSession sender {cfg};
        CryptoSession receiver {cfg};
        REQUIRE_EQ(sender.start_initiator(), Error::none);
        REQUIRE_EQ(
            receiver.accept_key_material(sender.pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);

        REQUIRE_EQ(sender.prepare_data_packet(0U), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender.note_idle_sequence_skip(12U), Error::none);
        REQUIRE(!sender.pending_key_material().empty());

        // Cross refresh boundary before KMRSP arrives: threshold pauses while
        // poll() retries KMREQ, and zero overrun is counted for idle skips.
        REQUIRE_EQ(sender.note_idle_sequence_skip(16U), Error::none);
        REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::even);
        REQUIRE(!sender.idle_skip_rotation_threshold().has_value());
        REQUIRE_EQ(sender.refresh_overrun_positions(), 0U);

        // Late KMRSP arrives: threshold drops to 1 so next skip completes switch.
        REQUIRE_EQ(
            receiver.accept_key_material(sender.pending_key_material(), false),
            Error::none);
        REQUIRE_EQ(sender.acknowledge_key_material(
                       receiver.key_material_response(), false),
            Error::none);
        REQUIRE_EQ(sender.idle_skip_rotation_threshold(),
            std::optional<std::uint64_t> {1U});

        REQUIRE_EQ(sender.note_idle_sequence_skip(17U), Error::none);
        REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);
        REQUIRE(!sender.idle_skip_rotation_threshold().has_value());
        REQUIRE_EQ(sender.refresh_overrun_positions(), 0U);
    }

    // 3. Deferred directional key (listener side before first send) stays quiet.
    {
        CryptoSession caller {cfg};
        CryptoSession listener {cfg};
        REQUIRE_EQ(caller.start_initiator(), Error::none);
        REQUIRE_EQ(
            listener.accept_key_material(caller.pending_key_material(), true),
            Error::none);
        REQUIRE(listener.directional_key_pending());
        REQUIRE(!listener.idle_skip_rotation_threshold().has_value());
        REQUIRE_EQ(listener.note_idle_sequence_skip(100U), Error::none);
        REQUIRE(listener.directional_key_pending());
    }

    // 4. Unacknowledged optional encryption rotates locally without KMREQ.
    {
        CryptoSession sender {cfg};
        REQUIRE_EQ(sender.continue_without_peer_key(CryptoState::no_secret),
            Error::none);
        REQUIRE_EQ(sender.prepare_data_packet(0U), Error::none);
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
        REQUIRE_EQ(sender.idle_skip_rotation_threshold(),
            std::optional<std::uint64_t> {15U});
        REQUIRE_EQ(sender.note_idle_sequence_skip(16U), Error::none);
        REQUIRE_EQ(sender.active_sender_key(), EncryptionKey::odd);
        REQUIRE(sender.pending_key_material().empty());
        REQUIRE(!sender.idle_skip_rotation_threshold().has_value());
    }
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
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

TEST(crypto_session_peer_auth_kek_cap_and_cached_retries)
{
    namespace pa = peer_authentication;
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
    crypto_session_peer_auth_passwordless_enforces_refresh_and_passphrase_bounds)
{
    // Valid PASSWORDLESS configuration with empty passphrase.
    {
        CryptoSession valid(CryptoConfiguration {
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = 3,
            .preannouncement_packets = 1,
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
            .refresh_rate_packets = 16,
            .preannouncement_packets = 4,
            .peer_authentication_passwordless = true,
        });
        REQUIRE_EQ(CryptoSessionTestAccess::configuration_error(bad),
            Error::invalid_state);
    }
    // refresh_rate < 3 rejected even though passphrase is empty.
    {
        CryptoSession bad(CryptoConfiguration {
            .mode = CryptoMode::aes_gcm,
            .enable_aes_gcm = true,
            .key_length = 16,
            .refresh_rate_packets = 2,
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
            .refresh_rate_packets = 8,
            .preannouncement_packets = 4,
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
            .refresh_rate_packets = 16,
            .preannouncement_packets = 4,
            .peer_authentication_passwordless = true,
        });
        REQUIRE_EQ(CryptoSessionTestAccess::configuration_error(bad),
            Error::invalid_state);
    }
}
#endif
