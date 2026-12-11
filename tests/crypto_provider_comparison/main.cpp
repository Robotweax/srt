// SPDX-License-Identifier: MIT
#include "robotweax/srt/crypto_provider.hpp"
#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace robotweax::srt {
CryptoProvider& openssl_test_provider() noexcept;
}
using namespace robotweax::srt;
void require(bool value)
{
    if (!value) {
        throw std::runtime_error("Provider mismatch");
    }
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
namespace {
template <std::size_t N> std::array<std::byte, N> hex(std::string_view s)
{
    require(s.size() == 2 * N);
    std::array<std::byte, N> result {};
    const auto digit = [](char c) {
        return c <= '9' ? c - '0' : c - 'A' + 10;
    };
    for (std::size_t i = 0; i < N; ++i) {
        result[i] = std::byte((digit(s[2 * i]) << 4) | digit(s[2 * i + 1]));
    }
    return result;
}
std::span<const std::byte> text_bytes(std::string_view s)
{
    return {reinterpret_cast<const std::byte*>(s.data()), s.size()};
}
bool all_zero(std::span<const std::byte> bytes)
{
    return std::all_of(bytes.begin(), bytes.end(), [](std::byte b) {
        return b == std::byte {};
    });
}
void compare_p256_providers(CryptoProvider& native, CryptoProvider& oracle)
{
    for (const std::size_t size :
        {0U, 1U, 31U, 32U, 55U, 56U, 64U, 128U, 4097U}) {
        std::vector<std::byte> message(size);
        for (std::size_t i = 0; i < size; ++i) {
            message[i] = std::byte((i * 131U + 17U) & 0xffU);
        }
        std::array<std::byte, 32> digest_a {}, digest_b {};
        require(native.sha256(message, digest_a) == Error::none);
        require(oracle.sha256(message, digest_b) == Error::none);
        require(digest_a == digest_b);
    }

    // RFC 6979 A.2.5 and RFC 5903 section 8.1 public test vectors.
    const auto rfc6979_scalar = hex<32>(
        "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
    const auto rfc6979_pub = hex<64>(
        "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"
        "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299");
    const auto rfc6979_sig = hex<64>(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"
        "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");
    const auto rfc5903_i = hex<32>(
        "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433");
    const auto rfc5903_r = hex<32>(
        "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53");
    const auto rfc5903_secret = hex<32>(
        "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE");
    const auto order = hex<32>(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    const auto order_minus_one = hex<32>(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632550");
    std::array<std::byte, 32> scalar_one {};
    scalar_one.back() = std::byte {1};

    for (const auto& scalar :
        {scalar_one, order_minus_one, rfc6979_scalar, rfc5903_i, rfc5903_r}) {
        std::unique_ptr<P256Key> key_a, key_b;
        require(native.import_p256_key(scalar, key_a) == Error::none && key_a);
        require(oracle.import_p256_key(scalar, key_b) == Error::none && key_b);
        std::array<std::byte, 64> pub_a {}, pub_b {};
        require(key_a->public_key(pub_a) == Error::none);
        require(key_b->public_key(pub_b) == Error::none);
        require(pub_a == pub_b);
        require(native.validate_p256_public_key(pub_a) == Error::none);
        require(oracle.validate_p256_public_key(pub_a) == Error::none);
    }

    // RFC 5903 ECDH cross-provider agreement in both directions.
    std::unique_ptr<P256Key> native_i, oracle_i, native_r, oracle_r;
    require(native.import_p256_key(rfc5903_i, native_i) == Error::none);
    require(oracle.import_p256_key(rfc5903_i, oracle_i) == Error::none);
    require(native.import_p256_key(rfc5903_r, native_r) == Error::none);
    require(oracle.import_p256_key(rfc5903_r, oracle_r) == Error::none);
    std::array<std::byte, 64> ip {}, rp {};
    require(oracle_i->public_key(ip) == Error::none);
    require(oracle_r->public_key(rp) == Error::none);
    std::array<std::byte, 32> sec_a {}, sec_b {};
    require(native_i->agree(rp, sec_a) == Error::none);
    require(oracle_r->agree(ip, sec_b) == Error::none);
    require(sec_a == rfc5903_secret && sec_b == rfc5903_secret);
    require(native_r->agree(ip, sec_a) == Error::none);
    require(oracle_i->agree(rp, sec_b) == Error::none);
    require(sec_a == rfc5903_secret && sec_b == rfc5903_secret);

    // Cross-provider RFC 6979 verification (including high-S wire vector) and signing.
    require(native.verify_p256_sha256(
                rfc6979_pub, text_bytes("sample"), rfc6979_sig)
        == Error::none);
    require(oracle.verify_p256_sha256(
                rfc6979_pub, text_bytes("sample"), rfc6979_sig)
        == Error::none);
    std::unique_ptr<P256Key> native_6979, oracle_6979;
    require(native.import_p256_key(rfc6979_scalar, native_6979) == Error::none);
    require(oracle.import_p256_key(rfc6979_scalar, oracle_6979) == Error::none);
    for (const std::size_t size : {0U, 1U, 32U, 1316U}) {
        std::vector<std::byte> message(size, std::byte {0x3c});
        std::array<std::byte, 64> sig_native {}, sig_oracle {};
        require(native_6979->sign_sha256(message, sig_native) == Error::none);
        require(oracle_6979->sign_sha256(message, sig_oracle) == Error::none);
        require(oracle.verify_p256_sha256(rfc6979_pub, message, sig_native)
            == Error::none);
        require(native.verify_p256_sha256(rfc6979_pub, message, sig_native)
            == Error::none);
        require(native.verify_p256_sha256(rfc6979_pub, message, sig_oracle)
            == Error::none);
        require(oracle.verify_p256_sha256(rfc6979_pub, message, sig_oracle)
            == Error::none);
    }

    // Fresh key generation + cross-provider ECDH and ECDSA parity.
    for (unsigned i = 0; i < 8; ++i) {
        std::unique_ptr<P256Key> key_native, key_oracle;
        require(
            native.generate_p256_key(key_native) == Error::none && key_native);
        require(
            oracle.generate_p256_key(key_oracle) == Error::none && key_oracle);
        std::array<std::byte, 64> pub_native {}, pub_oracle {};
        require(key_native->public_key(pub_native) == Error::none);
        require(key_oracle->public_key(pub_oracle) == Error::none);
        require(oracle.validate_p256_public_key(pub_native) == Error::none);
        require(native.validate_p256_public_key(pub_oracle) == Error::none);
        require(key_native->agree(pub_oracle, sec_a) == Error::none);
        require(key_oracle->agree(pub_native, sec_b) == Error::none);
        require(sec_a == sec_b && !all_zero(sec_a));

        std::array<std::byte, 64> sig_native {}, sig_oracle {};
        const auto msg = text_bytes("cross-provider-p256-handshake-transcript");
        require(key_native->sign_sha256(msg, sig_native) == Error::none);
        require(key_oracle->sign_sha256(msg, sig_oracle) == Error::none);
        require(oracle.verify_p256_sha256(pub_native, msg, sig_native)
            == Error::none);
        require(native.verify_p256_sha256(pub_oracle, msg, sig_oracle)
            == Error::none);
    }

    // Failure parity: invalid scalars, invalid points, erasure, forged signatures.
    std::array<std::byte, 32> invalid_scalar {};
    for (unsigned i = 0; i < 3; ++i) {
        if (i == 1) {
            invalid_scalar = order;
        } else if (i == 2) {
            invalid_scalar.fill(std::byte {0xff});
        }
        std::unique_ptr<P256Key> ka, kb;
        require(native.import_p256_key(scalar_one, ka) == Error::none && ka);
        require(oracle.import_p256_key(scalar_one, kb) == Error::none && kb);
        const auto ea = native.import_p256_key(invalid_scalar, ka);
        const auto eb = oracle.import_p256_key(invalid_scalar, kb);
        require(ea == Error::invalid_key_material && ea == eb);
        require(!ka && !kb);
    }

    std::array<std::byte, 64> bad_point {};
    for (unsigned i = 0; i < 3; ++i) {
        if (i == 1) {
            bad_point = rfc6979_pub;
            bad_point[63] ^= std::byte {1};
        } else if (i == 2) {
            bad_point.fill(std::byte {0xff});
        }
        require(native.validate_p256_public_key(bad_point)
            == Error::invalid_key_material);
        require(oracle.validate_p256_public_key(bad_point)
            == Error::invalid_key_material);
        sec_a.fill(std::byte {0xa5});
        sec_b.fill(std::byte {0xa5});
        const auto ea = native_6979->agree(bad_point, sec_a);
        const auto eb = oracle_6979->agree(bad_point, sec_b);
        require(ea == Error::invalid_key_material && ea == eb);
        require(sec_a == sec_b && all_zero(sec_a));
        const auto va = native.verify_p256_sha256(
            bad_point, text_bytes("sample"), rfc6979_sig);
        const auto vb = oracle.verify_p256_sha256(
            bad_point, text_bytes("sample"), rfc6979_sig);
        require(va == Error::invalid_key_material && va == vb);
    }

    // Forged / tampered / out-of-range signatures must return authentication_failure.
    require(native.verify_p256_sha256(
                rfc6979_pub, text_bytes("tampered"), rfc6979_sig)
        == Error::authentication_failure);
    require(oracle.verify_p256_sha256(
                rfc6979_pub, text_bytes("tampered"), rfc6979_sig)
        == Error::authentication_failure);
    for (const std::size_t idx : {0U, 31U, 32U, 63U}) {
        auto bad_sig = rfc6979_sig;
        bad_sig[idx] ^= std::byte {1};
        require(native.verify_p256_sha256(
                    rfc6979_pub, text_bytes("sample"), bad_sig)
            == Error::authentication_failure);
        require(oracle.verify_p256_sha256(
                    rfc6979_pub, text_bytes("sample"), bad_sig)
            == Error::authentication_failure);
    }
    std::array<std::byte, 64> edge_sig {};
    require(
        native.verify_p256_sha256(rfc6979_pub, text_bytes("sample"), edge_sig)
        == Error::authentication_failure);
    require(
        oracle.verify_p256_sha256(rfc6979_pub, text_bytes("sample"), edge_sig)
        == Error::authentication_failure);
    edge_sig.fill(std::byte {0xff});
    require(
        native.verify_p256_sha256(rfc6979_pub, text_bytes("sample"), edge_sig)
        == Error::authentication_failure);
    require(
        oracle.verify_p256_sha256(rfc6979_pub, text_bytes("sample"), edge_sig)
        == Error::authentication_failure);
}
} // namespace
#endif
int main()
{
    try {
        auto& native = default_crypto_provider();
        auto& oracle = openssl_test_provider();
        for (const std::size_t key_size : {16U, 24U, 32U}) {
            std::vector<std::byte> key(key_size, std::byte {0x53});
            std::array<std::byte, 32> derived {}, expected {};
            require(native.pbkdf2_hmac_sha1(key, key, 2048, derived)
                == Error::none);
            require(oracle.pbkdf2_hmac_sha1(key, key, 2048, expected)
                == Error::none);
            require(derived == expected);
            for (const std::size_t input_size : {0U, 1U, 64U, 128U}) {
                std::vector<std::byte> message(input_size, std::byte {0x42});
                std::array<std::byte, 32> mac_a {}, mac_b {};
                require(native.hmac_sha256(key, message, mac_a) == Error::none);
                require(oracle.hmac_sha256(key, message, mac_b) == Error::none);
                require(mac_a == mac_b);
            }
            for (const std::size_t size : {16U, 24U, 32U, 48U, 64U}) {
                std::vector<std::byte> plain(size, std::byte {0x17});
                std::vector<std::byte> a(size + 8), b(size + 8),
                    recovered(size);
                std::size_t na = 0, nb = 0;
                require(native.wrap_key(key, plain, a, na) == Error::none);
                require(oracle.wrap_key(key, plain, b, nb) == Error::none);
                require(a == b && na == nb);
                require(
                    native.unwrap_key(key, b, recovered, na) == Error::none);
                require(recovered == plain && na == size);
                b[0] ^= std::byte {1};
                require(native.unwrap_key(key, b, recovered, na) != Error::none
                    && na == 0);
            }
            std::unique_ptr<PayloadCipher> ctr_a, ctr_b;
            std::unique_ptr<AuthenticatedPayloadCipher> gcm_a, gcm_b;
            require(native.make_aes_ctr_cipher(key, ctr_a) == Error::none);
            require(oracle.make_aes_ctr_cipher(key, ctr_b) == Error::none);
            require(native.make_aes_gcm_cipher(key, gcm_a) == Error::none);
            require(oracle.make_aes_gcm_cipher(key, gcm_b) == Error::none);
            // Compare failure semantics, including whether caller storage is
            // erased or preserved. Success vectors alone cannot establish this.
            for (int fault = 0; fault < 4; ++fault) {
                std::array<std::byte, 12> nonce {};
                std::array<std::byte, 16> tag {};
                std::array<std::byte, 17> input {};
                std::array<std::byte, 17> a, b;
                a.fill(std::byte {0x5a});
                b = a;
                const auto iv = std::span<const std::byte>(nonce).first(
                    fault == 0 ? 11 : 12);
                const auto auth_tag =
                    std::span<const std::byte>(tag).first(fault == 1 ? 15 : 16);
                auto out_a =
                    std::span<std::byte>(a).first(fault == 2 ? 16 : 17);
                auto out_b =
                    std::span<std::byte>(b).first(fault == 2 ? 16 : 17);
                const auto result =
                    gcm_a->open(iv, key, input, auth_tag, out_a);
                require(result != Error::none);
                require(result == gcm_b->open(iv, key, input, auth_tag, out_b));
                require(a == b);
            }
            {
                std::array<std::byte, 16> iv {};
                std::array<std::byte, 17> input {};
                std::array<std::byte, 16> a, b;
                a.fill(std::byte {0x5a});
                b = a;
                require(
                    ctr_a->transform(iv, input, a) == Error::buffer_too_small);
                require(
                    ctr_b->transform(iv, input, b) == Error::buffer_too_small);
                require(a == b);
            }
            for (const std::size_t size :
                {0U, 1U, 15U, 16U, 17U, 1023U, 1024U, 1025U, 1316U, 4097U}) {
                std::vector<std::byte> plain(size, std::byte {0x29}), a(size),
                    b(size);
                std::array<std::byte, 16> iv;
                iv.fill(std::byte {0xff}); // Cross the full counter rollover.
                require(ctr_a->transform(iv, plain, a) == Error::none);
                require(
                    ctr_b->transform(iv, plain, b) == Error::none && a == b);
                require(
                    ctr_a->transform(iv, a, a) == Error::none && a == plain);
                for (std::size_t offset = 1; offset < 8; ++offset) {
                    std::vector<std::byte> unaligned(
                        size + offset + 1, std::byte {0x6d});
                    auto payload = std::span(unaligned).subspan(offset, size);
                    std::copy(plain.begin(), plain.end(), payload.begin());
                    require(
                        ctr_a->transform(iv, payload, payload) == Error::none);
                    require(
                        std::equal(payload.begin(), payload.end(), b.begin()));
                    require(unaligned.front() == std::byte {0x6d}
                        && unaligned.back() == std::byte {0x6d});
                }
                std::array<std::byte, 12> nonce {};
                std::array<std::byte, 16> tag_a {}, tag_b {};
                require(
                    gcm_a->seal(nonce, key, plain, a, tag_a) == Error::none);
                require(
                    gcm_b->seal(nonce, key, plain, b, tag_b) == Error::none);
                require(a == b && tag_a == tag_b);
                require(gcm_a->open(nonce, key, a, tag_a, a) == Error::none
                    && a == plain);
                a = plain;
                require(gcm_a->seal(nonce, key, a, a, tag_a) == Error::none
                    && a == b);
                tag_b[0] ^= std::byte {1};
                require(gcm_a->open(nonce, key, b, tag_b, a)
                    == Error::authentication_failure);
                require(std::all_of(a.begin(), a.end(), [](std::byte v) {
                    return v == std::byte {};
                }));
            }
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        compare_p256_providers(native, oracle);
#endif
        std::cout << "BCrypt/OpenSSL comparisons passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
