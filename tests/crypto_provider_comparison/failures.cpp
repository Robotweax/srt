// SPDX-License-Identifier: MIT
// Interposition is confined to this executable, never the shipped library.
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <iostream>
#include <stdexcept>
#include <utility>

namespace fault {
enum class Call {
    none,
    algorithm,
    property,
    key,
    encrypt,
    decrypt,
    random,
    derive,
    create_hash,
    hash_data,
    finish_hash,
    destroy_hash,
    generate_key_pair,
    finalize_key_pair,
    import_key_pair,
    export_key,
    secret_agreement,
    derive_secret,
    destroy_secret,
    sign_hash,
    verify_signature,
    destroy,
    close
};
Call selected = Call::none;
unsigned remaining = 0;
int handles = 0;
void arm(Call call, unsigned occurrence = 1)
{
    selected = call;
    remaining = occurrence;
}
template <class Function, class... Args>
NTSTATUS invoke(Call call, Function function, Args... args)
{
    if (call == selected && remaining && --remaining == 0) {
        selected = Call::none;
        return static_cast<NTSTATUS>(0xC0000001L);
    }
    const auto status = function(args...);
    if (status >= 0) {
        if (call == Call::algorithm || call == Call::key
            || call == Call::create_hash || call == Call::generate_key_pair
            || call == Call::import_key_pair
            || call == Call::secret_agreement) {
            ++handles;
        }
        if (call == Call::destroy || call == Call::close
            || call == Call::destroy_hash || call == Call::destroy_secret) {
            --handles;
        }
    }
    return status;
}
}

// Object-like aliases also cover taking BCryptEncrypt/Decrypt function pointers.
template <class... Args> NTSTATUS test_encrypt(Args... args)
{
    return fault::invoke(fault::Call::encrypt, ::BCryptEncrypt, args...);
}
template <class... Args> NTSTATUS test_decrypt(Args... args)
{
    return fault::invoke(fault::Call::decrypt, ::BCryptDecrypt, args...);
}
// The provider selects encrypt/decrypt via a conditional function pointer, so
// those two wrappers need the exact non-template CNG signature.
NTSTATUS WINAPI injected_encrypt(BCRYPT_KEY_HANDLE key, PUCHAR input,
    ULONG size, VOID* padding, PUCHAR iv, ULONG iv_size, PUCHAR output,
    ULONG capacity, ULONG* written, ULONG flags)
{
    return test_encrypt(key, input, size, padding, iv, iv_size, output,
        capacity, written, flags);
}
NTSTATUS WINAPI injected_decrypt(BCRYPT_KEY_HANDLE key, PUCHAR input,
    ULONG size, VOID* padding, PUCHAR iv, ULONG iv_size, PUCHAR output,
    ULONG capacity, ULONG* written, ULONG flags)
{
    return test_decrypt(key, input, size, padding, iv, iv_size, output,
        capacity, written, flags);
}
#define BCryptEncrypt injected_encrypt
#define BCryptDecrypt injected_decrypt
#define BCryptOpenAlgorithmProvider(...)                                       \
    fault::invoke(                                                             \
        fault::Call::algorithm, ::BCryptOpenAlgorithmProvider, __VA_ARGS__)
#define BCryptSetProperty(...)                                                 \
    fault::invoke(fault::Call::property, ::BCryptSetProperty, __VA_ARGS__)
#define BCryptGenerateSymmetricKey(...)                                        \
    fault::invoke(fault::Call::key, ::BCryptGenerateSymmetricKey, __VA_ARGS__)
#define BCryptGenRandom(...)                                                   \
    fault::invoke(fault::Call::random, ::BCryptGenRandom, __VA_ARGS__)
#define BCryptDeriveKeyPBKDF2(...)                                             \
    fault::invoke(fault::Call::derive, ::BCryptDeriveKeyPBKDF2, __VA_ARGS__)
#define BCryptCreateHash(...)                                                  \
    fault::invoke(fault::Call::create_hash, ::BCryptCreateHash, __VA_ARGS__)
#define BCryptHashData(...)                                                    \
    fault::invoke(fault::Call::hash_data, ::BCryptHashData, __VA_ARGS__)
#define BCryptFinishHash(...)                                                  \
    fault::invoke(fault::Call::finish_hash, ::BCryptFinishHash, __VA_ARGS__)
#define BCryptDestroyHash(...)                                                 \
    fault::invoke(fault::Call::destroy_hash, ::BCryptDestroyHash, __VA_ARGS__)
#define BCryptGenerateKeyPair(...)                                             \
    fault::invoke(                                                             \
        fault::Call::generate_key_pair, ::BCryptGenerateKeyPair, __VA_ARGS__)
#define BCryptFinalizeKeyPair(...)                                             \
    fault::invoke(                                                             \
        fault::Call::finalize_key_pair, ::BCryptFinalizeKeyPair, __VA_ARGS__)
#define BCryptImportKeyPair(...)                                               \
    fault::invoke(                                                             \
        fault::Call::import_key_pair, ::BCryptImportKeyPair, __VA_ARGS__)
#define BCryptExportKey(...)                                                   \
    fault::invoke(fault::Call::export_key, ::BCryptExportKey, __VA_ARGS__)
#define BCryptSecretAgreement(...)                                             \
    fault::invoke(                                                             \
        fault::Call::secret_agreement, ::BCryptSecretAgreement, __VA_ARGS__)
#define BCryptDeriveKey(...)                                                   \
    fault::invoke(fault::Call::derive_secret, ::BCryptDeriveKey, __VA_ARGS__)
#define BCryptDestroySecret(...)                                               \
    fault::invoke(                                                             \
        fault::Call::destroy_secret, ::BCryptDestroySecret, __VA_ARGS__)
#define BCryptSignHash(...)                                                    \
    fault::invoke(fault::Call::sign_hash, ::BCryptSignHash, __VA_ARGS__)
#define BCryptVerifySignature(...)                                             \
    fault::invoke(                                                             \
        fault::Call::verify_signature, ::BCryptVerifySignature, __VA_ARGS__)
#define BCryptDestroyKey(...)                                                  \
    fault::invoke(fault::Call::destroy, ::BCryptDestroyKey, __VA_ARGS__)
#define BCryptCloseAlgorithmProvider(...)                                      \
    fault::invoke(                                                             \
        fault::Call::close, ::BCryptCloseAlgorithmProvider, __VA_ARGS__)
#include "../../src/crypto_bcrypt.cpp"

using namespace robotweax::srt;
void require(bool value)
{
    if (!value) {
        throw std::runtime_error("CNG failure contract violated");
    }
}
template <class T> bool zero(const T& output)
{
    return std::all_of(output.begin(), output.end(), [](std::byte b) {
        return b == std::byte {};
    });
}
int main()
{
    try {
        auto& provider = default_crypto_provider();
        std::array<std::byte, 16> key {}, iv {};
        for (auto call :
            {fault::Call::algorithm, fault::Call::property, fault::Call::key}) {
            for (bool gcm : {false, true}) {
                fault::arm(call);
                if (gcm) {
                    std::unique_ptr<AuthenticatedPayloadCipher> cipher;
                    require(provider.make_aes_gcm_cipher(key, cipher)
                            == Error::cryptographic_failure
                        && !cipher);
                } else {
                    std::unique_ptr<PayloadCipher> cipher;
                    require(provider.make_aes_ctr_cipher(key, cipher)
                            == Error::cryptographic_failure
                        && !cipher);
                }
                require(fault::remaining == 0 && fault::handles == 0);
            }
        }
        {
            std::unique_ptr<PayloadCipher> cipher;
            require(provider.make_aes_ctr_cipher(key, cipher) == Error::none);
            std::array<std::byte, 2048> input {}, output;
            output.fill(std::byte {0x5a});
            fault::arm(
                fault::Call::encrypt, 2); // Fail after a successful batch.
            require(cipher->transform(iv, input, output)
                == Error::cryptographic_failure);
            require(fault::remaining == 0 && zero(output));
            require(cipher->transform(iv, input, output) == Error::none);
            input.fill(std::byte {0x5a});
            fault::arm(fault::Call::encrypt, 2);
            require(cipher->transform(iv, input, input)
                == Error::cryptographic_failure);
            require(fault::remaining == 0 && zero(input));
            require(cipher->transform(iv, input, input) == Error::none);
        }
        {
            std::unique_ptr<AuthenticatedPayloadCipher> cipher;
            require(provider.make_aes_gcm_cipher(key, cipher) == Error::none);
            std::array<std::byte, 12> nonce {};
            std::array<std::byte, 16> input {}, output, tag;
            output.fill(std::byte {0x5a});
            tag.fill(std::byte {0x5a});
            fault::arm(fault::Call::encrypt);
            require(cipher->seal(nonce, key, input, output, tag)
                == Error::cryptographic_failure);
            require(zero(output) && zero(tag));
            require(
                cipher->seal(nonce, key, input, output, tag) == Error::none);
            input.fill(std::byte {0x5a});
            fault::arm(fault::Call::decrypt);
            require(cipher->open(nonce, key, output, tag, input)
                == Error::cryptographic_failure);
            require(zero(input));
            auto in_place = output;
            fault::arm(fault::Call::decrypt);
            require(cipher->open(nonce, key, in_place, tag, in_place)
                == Error::cryptographic_failure);
            require(zero(in_place));
        }
        std::array<std::byte, 24> wrapped {};
        std::size_t written = 99;
        fault::arm(fault::Call::encrypt, 2);
        require(provider.wrap_key(key, key, wrapped, written)
            == Error::cryptographic_failure);
        require(written == 0 && zero(wrapped));
        require(provider.wrap_key(key, key, wrapped, written) == Error::none);
        std::array<std::byte, 16> plain;
        plain.fill(std::byte {0x5a});
        fault::arm(fault::Call::decrypt, 2);
        require(provider.unwrap_key(key, wrapped, plain, written)
            == Error::cryptographic_failure);
        require(written == 0 && zero(plain));
        plain.fill(std::byte {0x5a});
        fault::arm(fault::Call::random);
        require(provider.random_bytes(plain) == Error::cryptographic_failure);
        require(zero(plain));
        plain.fill(std::byte {0x5a});
        fault::arm(fault::Call::derive);
        require(provider.pbkdf2_hmac_sha1(key, key, 2048, plain)
            == Error::cryptographic_failure);
        require(zero(plain));
        std::array<std::byte, 32> mac {};
        for (auto call : {fault::Call::algorithm, fault::Call::create_hash,
                 fault::Call::hash_data, fault::Call::finish_hash}) {
            mac.fill(std::byte {0x5a});
            fault::arm(call);
            require(provider.hmac_sha256(key, key, mac)
                == Error::cryptographic_failure);
            require(fault::remaining == 0 && fault::handles == 0 && zero(mac));
        }
        require(provider.hmac_sha256(key, key, mac) == Error::none);
        require(provider.hmac_sha256(key, {}, mac) == Error::none);
        require(fault::remaining == 0 && fault::handles == 0);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        {
            std::array<std::byte, 32> digest {};
            for (auto call : {fault::Call::algorithm, fault::Call::create_hash,
                     fault::Call::hash_data, fault::Call::finish_hash}) {
                digest.fill(std::byte {0x5a});
                fault::arm(call);
                require(provider.sha256(key, digest)
                    == Error::cryptographic_failure);
                require(fault::remaining == 0 && fault::handles == 0
                    && zero(digest));
            }
            require(provider.sha256(key, digest) == Error::none);
            require(provider.sha256({}, digest) == Error::none);
            require(fault::handles == 0);

            std::array<std::byte, 32> scalar_one {};
            scalar_one.back() = std::byte {1};
            std::array<std::byte, 64> generator {};
            require(p256_math::derive_public_key(scalar_one, generator));

            for (auto call :
                {fault::Call::algorithm, fault::Call::import_key_pair}) {
                fault::arm(call);
                require(provider.validate_p256_public_key(generator)
                    == Error::cryptographic_failure);
                require(fault::remaining == 0 && fault::handles == 0);
            }
            require(
                provider.validate_p256_public_key(generator) == Error::none);
            require(fault::handles == 0);

            for (const auto& step :
                std::array<std::pair<fault::Call, unsigned>, 4> {
                    {{fault::Call::algorithm, 1}, {fault::Call::algorithm, 2},
                        {fault::Call::import_key_pair, 1},
                        {fault::Call::import_key_pair, 2}}}) {
                std::unique_ptr<P256Key> p256;
                fault::arm(step.first, step.second);
                require(provider.import_p256_key(scalar_one, p256)
                        == Error::cryptographic_failure
                    && !p256);
                require(fault::remaining == 0 && fault::handles == 0);
            }

            for (const auto& step :
                std::array<std::pair<fault::Call, unsigned>, 6> {
                    {{fault::Call::algorithm, 1}, {fault::Call::algorithm, 2},
                        {fault::Call::generate_key_pair, 1},
                        {fault::Call::finalize_key_pair, 1},
                        {fault::Call::export_key, 1},
                        {fault::Call::import_key_pair, 1}}}) {
                std::unique_ptr<P256Key> p256;
                fault::arm(step.first, step.second);
                require(provider.generate_p256_key(p256)
                        == Error::cryptographic_failure
                    && !p256);
                require(fault::remaining == 0 && fault::handles == 0);
            }

            std::array<std::byte, 64> pub {}, sig {};
            {
                std::unique_ptr<P256Key> p256;
                require(
                    provider.generate_p256_key(p256) == Error::none && p256);
                const int baseline = fault::handles;
                require(baseline == 4);
                require(p256->public_key(pub) == Error::none);

                std::array<std::byte, 32> secret {};
                for (auto call : {fault::Call::import_key_pair,
                         fault::Call::secret_agreement,
                         fault::Call::derive_secret}) {
                    secret.fill(std::byte {0x5a});
                    fault::arm(call);
                    require(p256->agree(generator, secret)
                        == Error::cryptographic_failure);
                    require(fault::remaining == 0 && fault::handles == baseline
                        && zero(secret));
                }
                require(p256->agree(generator, secret) == Error::none);
                require(fault::handles == baseline);

                for (auto call : {fault::Call::algorithm,
                         fault::Call::create_hash, fault::Call::hash_data,
                         fault::Call::finish_hash, fault::Call::sign_hash}) {
                    sig.fill(std::byte {0x5a});
                    fault::arm(call);
                    require(p256->sign_sha256(key, sig)
                        == Error::cryptographic_failure);
                    require(fault::remaining == 0 && fault::handles == baseline
                        && zero(sig));
                }
                require(p256->sign_sha256(key, sig) == Error::none);
                require(fault::handles == baseline);
            }
            require(fault::handles == 0);

            for (const auto& step :
                std::array<std::pair<fault::Call, unsigned>, 7> {
                    {{fault::Call::algorithm, 1},
                        {fault::Call::import_key_pair, 1},
                        {fault::Call::algorithm, 2},
                        {fault::Call::create_hash, 1},
                        {fault::Call::hash_data, 1},
                        {fault::Call::finish_hash, 1},
                        {fault::Call::verify_signature, 1}}}) {
                fault::arm(step.first, step.second);
                require(provider.verify_p256_sha256(pub, key, sig)
                    == Error::cryptographic_failure);
                require(fault::remaining == 0 && fault::handles == 0);
            }
            require(provider.verify_p256_sha256(pub, key, sig) == Error::none);
            auto forged = sig;
            forged[0] ^= std::byte {1};
            require(provider.verify_p256_sha256(pub, key, forged)
                == Error::authentication_failure);
            require(fault::remaining == 0 && fault::handles == 0);
        }
#endif
        std::cout << "CNG injected failure checks passed\n";
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
