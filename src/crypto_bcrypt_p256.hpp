// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
// Private Windows CNG (BCrypt) P-256 provider implementation, included only
// from src/crypto_bcrypt.cpp when PEERAUTH is enabled.
#include "p256_math.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <span>
#include <utility>

namespace robotweax::srt::bcrypt_peer_auth {

inline bool ok(NTSTATUS status) noexcept
{
    return status >= 0;
}

inline void erase(std::span<std::byte> bytes) noexcept
{
    if (!bytes.empty()) {
        SecureZeroMemory(bytes.data(), bytes.size());
    }
}

struct ScopedErase {
    explicit ScopedErase(std::span<std::byte> bytes) noexcept
        : buffer(bytes)
    {
    }

    std::span<std::byte> buffer;
    ~ScopedErase() noexcept
    {
        erase(buffer);
    }
    ScopedErase(const ScopedErase&) = delete;
    ScopedErase& operator=(const ScopedErase&) = delete;
};

inline PUCHAR raw_bytes(std::span<const std::byte> bytes) noexcept
{
    return reinterpret_cast<PUCHAR>(const_cast<std::byte*>(bytes.data()));
}

inline bool fits(std::span<const std::byte> bytes) noexcept
{
    return bytes.size() <= static_cast<std::size_t>(INT_MAX);
}

class AlgHandle {
public:
    AlgHandle() noexcept = default;
    explicit AlgHandle(LPCWSTR name, ULONG flags = 0) noexcept
    {
        if (!ok(BCryptOpenAlgorithmProvider(&handle, name, nullptr, flags))) {
            handle = nullptr;
        }
    }
    ~AlgHandle() noexcept
    {
        reset();
    }
    AlgHandle(AlgHandle&& other) noexcept
        : handle(std::exchange(other.handle, nullptr))
    {
    }
    AlgHandle& operator=(AlgHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle = std::exchange(other.handle, nullptr);
        }
        return *this;
    }
    AlgHandle(const AlgHandle&) = delete;
    AlgHandle& operator=(const AlgHandle&) = delete;
    void reset() noexcept
    {
        if (handle) {
            BCryptCloseAlgorithmProvider(handle, 0);
            handle = nullptr;
        }
    }
    BCRYPT_ALG_HANDLE handle = nullptr;
};

class KeyHandle {
public:
    KeyHandle() noexcept = default;
    explicit KeyHandle(BCRYPT_KEY_HANDLE raw) noexcept
        : handle(raw)
    {
    }
    ~KeyHandle() noexcept
    {
        reset();
    }
    KeyHandle(KeyHandle&& other) noexcept
        : handle(std::exchange(other.handle, nullptr))
    {
    }
    KeyHandle& operator=(KeyHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle = std::exchange(other.handle, nullptr);
        }
        return *this;
    }
    KeyHandle(const KeyHandle&) = delete;
    KeyHandle& operator=(const KeyHandle&) = delete;
    void reset() noexcept
    {
        if (handle) {
            BCryptDestroyKey(handle);
            handle = nullptr;
        }
    }
    BCRYPT_KEY_HANDLE handle = nullptr;
};

class SecretHandle {
public:
    SecretHandle() noexcept = default;
    explicit SecretHandle(BCRYPT_SECRET_HANDLE raw) noexcept
        : handle(raw)
    {
    }
    ~SecretHandle() noexcept
    {
        if (handle) {
            BCryptDestroySecret(handle);
        }
    }
    SecretHandle(const SecretHandle&) = delete;
    SecretHandle& operator=(const SecretHandle&) = delete;
    BCRYPT_SECRET_HANDLE handle = nullptr;
};

inline Error sha256_digest(
    std::span<const std::byte> input, std::span<std::byte, 32> output) noexcept
{
    if (!fits(input)) {
        erase(output);
        return Error::cryptographic_failure;
    }
    AlgHandle algorithm(BCRYPT_SHA256_ALGORITHM);
    BCRYPT_HASH_HANDLE hash = nullptr;
    bool success = algorithm.handle
        && ok(BCryptCreateHash(
            algorithm.handle, &hash, nullptr, 0, nullptr, 0, 0));
    if (!success) {
        hash = nullptr;
    } else {
        success = (input.empty()
                      || ok(BCryptHashData(hash, raw_bytes(input),
                          static_cast<ULONG>(input.size()), 0)))
            && ok(BCryptFinishHash(hash, raw_bytes(output), 32U, 0));
    }
    if (hash) {
        BCryptDestroyHash(hash);
    }
    if (!success) {
        erase(output);
        return Error::cryptographic_failure;
    }
    return Error::none;
}

inline Error import_public_key(BCRYPT_ALG_HANDLE algorithm, ULONG magic,
    std::span<const std::byte, 64> point, KeyHandle& result) noexcept
{
    result.reset();
    if (!p256_math::is_valid_public_point(point)) {
        return Error::invalid_key_material;
    }
    if (!algorithm) {
        return Error::cryptographic_failure;
    }
    static_assert(sizeof(BCRYPT_ECCKEY_BLOB) == 8U);
    std::array<std::byte, sizeof(BCRYPT_ECCKEY_BLOB) + 64U> blob {};
    const BCRYPT_ECCKEY_BLOB header {magic, 32U};
    std::memcpy(blob.data(), &header, sizeof(header));
    std::copy(point.begin(), point.end(), blob.begin() + sizeof(header));

    BCRYPT_KEY_HANDLE raw = nullptr;
    const NTSTATUS status =
        BCryptImportKeyPair(algorithm, nullptr, BCRYPT_ECCPUBLIC_BLOB, &raw,
            raw_bytes(blob), static_cast<ULONG>(blob.size()), 0);
    if (!ok(status) || !raw) {
        if (raw) {
            BCryptDestroyKey(raw);
        }
        return status == static_cast<NTSTATUS>(0xC000000DL)
            ? Error::invalid_key_material
            : Error::cryptographic_failure;
    }
    result = KeyHandle(raw);
    return Error::none;
}

inline Error validate_public_key(std::span<const std::byte, 64> point) noexcept
{
    if (!p256_math::is_valid_public_point(point)) {
        return Error::invalid_key_material;
    }
    AlgHandle algorithm(BCRYPT_ECDH_P256_ALGORITHM);
    if (!algorithm.handle) {
        return Error::cryptographic_failure;
    }
    KeyHandle imported;
    return import_public_key(
        algorithm.handle, BCRYPT_ECDH_PUBLIC_P256_MAGIC, point, imported);
}

class PrivateKey final : public P256Key {
public:
    PrivateKey(AlgHandle ecdh_alg, KeyHandle ecdh_key, AlgHandle ecdsa_alg,
        KeyHandle ecdsa_key, std::span<const std::byte, 64> public_key) noexcept
        : ecdh_alg_(std::move(ecdh_alg))
        , ecdh_key_(std::move(ecdh_key))
        , ecdsa_alg_(std::move(ecdsa_alg))
        , ecdsa_key_(std::move(ecdsa_key))
    {
        std::copy(public_key.begin(), public_key.end(), public_key_.begin());
    }

    Error public_key(std::span<std::byte, 64> output) noexcept override
    {
        if (!ecdh_key_.handle || !ecdsa_key_.handle) {
            erase(output);
            return Error::cryptographic_failure;
        }
        std::copy(public_key_.begin(), public_key_.end(), output.begin());
        return Error::none;
    }

    Error agree(std::span<const std::byte, 64> peer,
        std::span<std::byte, 32> output) noexcept override
    {
        if (!ecdh_alg_.handle || !ecdh_key_.handle) {
            erase(output);
            return Error::cryptographic_failure;
        }
        KeyHandle peer_key;
        const Error import_error = import_public_key(
            ecdh_alg_.handle, BCRYPT_ECDH_PUBLIC_P256_MAGIC, peer, peer_key);
        if (import_error != Error::none) {
            erase(output);
            return import_error;
        }
        BCRYPT_SECRET_HANDLE raw_secret = nullptr;
        const NTSTATUS agreed = BCryptSecretAgreement(
            ecdh_key_.handle, peer_key.handle, &raw_secret, 0);
        if (!ok(agreed) || !raw_secret) {
            if (raw_secret) {
                BCryptDestroySecret(raw_secret);
            }
            erase(output);
            return Error::cryptographic_failure;
        }
        SecretHandle secret(raw_secret);

        std::array<std::byte, 32> little_endian {};
        ScopedErase wipe_secret {little_endian};
        ULONG written = 0;
        const NTSTATUS derived = BCryptDeriveKey(secret.handle,
            BCRYPT_KDF_RAW_SECRET, nullptr, raw_bytes(little_endian),
            static_cast<ULONG>(little_endian.size()), &written, 0);
        if (!ok(derived) || written != 32U) {
            erase(output);
            return Error::cryptographic_failure;
        }
        // Windows CNG BCRYPT_KDF_RAW_SECRET returns the ECDH X-coordinate in
        // little-endian byte order; convert to SEC 1 / RFC 5903 big-endian.
        std::reverse_copy(
            little_endian.begin(), little_endian.end(), output.begin());
        return Error::none;
    }

    Error sign_sha256(std::span<const std::byte> message,
        std::span<std::byte, 64> output) noexcept override
    {
        if (!ecdsa_alg_.handle || !ecdsa_key_.handle) {
            erase(output);
            return Error::cryptographic_failure;
        }
        std::array<std::byte, 32> digest {};
        ScopedErase wipe_digest {digest};
        const Error hash_error = sha256_digest(message, digest);
        if (hash_error != Error::none) {
            erase(output);
            return hash_error;
        }
        ULONG written = 0;
        const NTSTATUS signed_status = BCryptSignHash(ecdsa_key_.handle,
            nullptr, raw_bytes(digest), static_cast<ULONG>(digest.size()),
            raw_bytes(output), static_cast<ULONG>(output.size()), &written, 0);
        if (!ok(signed_status) || written != 64U
            || !p256_math::is_valid_scalar(output.first<32>())
            || !p256_math::is_valid_scalar(output.last<32>())) {
            erase(output);
            return Error::cryptographic_failure;
        }
        return Error::none;
    }

private:
    // Algorithm handles precede key handles so keys are destroyed first.
    AlgHandle ecdh_alg_;
    KeyHandle ecdh_key_;
    AlgHandle ecdsa_alg_;
    KeyHandle ecdsa_key_;
    std::array<std::byte, 64> public_key_ {};
};

inline Error import_private_key(std::span<const std::byte, 32> scalar,
    std::unique_ptr<P256Key>& output) noexcept
{
    output.reset();
    if (!p256_math::is_valid_scalar(scalar)) {
        return Error::invalid_key_material;
    }
    std::array<std::byte, 64> public_xy {};
    if (!p256_math::derive_public_key(scalar, public_xy)) {
        return Error::cryptographic_failure;
    }
    AlgHandle ecdh_alg(BCRYPT_ECDH_P256_ALGORITHM);
    if (!ecdh_alg.handle) {
        return Error::cryptographic_failure;
    }
    AlgHandle ecdsa_alg(BCRYPT_ECDSA_P256_ALGORITHM);
    if (!ecdsa_alg.handle) {
        return Error::cryptographic_failure;
    }
    static_assert(sizeof(BCRYPT_ECCKEY_BLOB) == 8U);
    std::array<std::byte, sizeof(BCRYPT_ECCKEY_BLOB) + 96U> blob {};
    ScopedErase wipe_blob {blob};

    BCRYPT_ECCKEY_BLOB header {BCRYPT_ECDH_PRIVATE_P256_MAGIC, 32U};
    std::memcpy(blob.data(), &header, sizeof(header));
    std::copy(
        public_xy.begin(), public_xy.end(), blob.begin() + sizeof(header));
    std::copy(
        scalar.begin(), scalar.end(), blob.begin() + sizeof(header) + 64U);

    BCRYPT_KEY_HANDLE raw_ecdh = nullptr;
    if (!ok(BCryptImportKeyPair(ecdh_alg.handle, nullptr,
            BCRYPT_ECCPRIVATE_BLOB, &raw_ecdh, raw_bytes(blob),
            static_cast<ULONG>(blob.size()), 0))
        || !raw_ecdh) {
        if (raw_ecdh) {
            BCryptDestroyKey(raw_ecdh);
        }
        return Error::cryptographic_failure;
    }
    KeyHandle ecdh_key(raw_ecdh);

    header.dwMagic = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
    std::memcpy(blob.data(), &header, sizeof(header));
    BCRYPT_KEY_HANDLE raw_ecdsa = nullptr;
    if (!ok(BCryptImportKeyPair(ecdsa_alg.handle, nullptr,
            BCRYPT_ECCPRIVATE_BLOB, &raw_ecdsa, raw_bytes(blob),
            static_cast<ULONG>(blob.size()), 0))
        || !raw_ecdsa) {
        if (raw_ecdsa) {
            BCryptDestroyKey(raw_ecdsa);
        }
        return Error::cryptographic_failure;
    }
    KeyHandle ecdsa_key(raw_ecdsa);

    output.reset(
        new (std::nothrow) PrivateKey(std::move(ecdh_alg), std::move(ecdh_key),
            std::move(ecdsa_alg), std::move(ecdsa_key), public_xy));
    return output ? Error::none : Error::cryptographic_failure;
}

inline Error generate_key(std::unique_ptr<P256Key>& output) noexcept
{
    output.reset();
    AlgHandle ecdh_alg(BCRYPT_ECDH_P256_ALGORITHM);
    if (!ecdh_alg.handle) {
        return Error::cryptographic_failure;
    }
    AlgHandle ecdsa_alg(BCRYPT_ECDSA_P256_ALGORITHM);
    if (!ecdsa_alg.handle) {
        return Error::cryptographic_failure;
    }
    BCRYPT_KEY_HANDLE raw_ecdh = nullptr;
    if (!ok(BCryptGenerateKeyPair(ecdh_alg.handle, &raw_ecdh, 256U, 0))
        || !raw_ecdh) {
        if (raw_ecdh) {
            BCryptDestroyKey(raw_ecdh);
        }
        return Error::cryptographic_failure;
    }
    KeyHandle ecdh_key(raw_ecdh);
    if (!ok(BCryptFinalizeKeyPair(ecdh_key.handle, 0))) {
        return Error::cryptographic_failure;
    }

    static_assert(sizeof(BCRYPT_ECCKEY_BLOB) == 8U);
    std::array<std::byte, sizeof(BCRYPT_ECCKEY_BLOB) + 96U> blob {};
    ScopedErase wipe_blob {blob};
    ULONG written = 0;
    if (!ok(BCryptExportKey(ecdh_key.handle, nullptr, BCRYPT_ECCPRIVATE_BLOB,
            raw_bytes(blob), static_cast<ULONG>(blob.size()), &written, 0))
        || written != blob.size()) {
        return Error::cryptographic_failure;
    }
    BCRYPT_ECCKEY_BLOB header {};
    std::memcpy(&header, blob.data(), sizeof(header));
    if (header.dwMagic != BCRYPT_ECDH_PRIVATE_P256_MAGIC
        || header.cbKey != 32U) {
        return Error::cryptographic_failure;
    }
    std::array<std::byte, 64> public_xy {};
    std::copy_n(blob.begin() + sizeof(header), 64U, public_xy.begin());
    if (!p256_math::is_valid_public_point(public_xy)) {
        return Error::cryptographic_failure;
    }

    header.dwMagic = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
    std::memcpy(blob.data(), &header, sizeof(header));
    BCRYPT_KEY_HANDLE raw_ecdsa = nullptr;
    if (!ok(BCryptImportKeyPair(ecdsa_alg.handle, nullptr,
            BCRYPT_ECCPRIVATE_BLOB, &raw_ecdsa, raw_bytes(blob),
            static_cast<ULONG>(blob.size()), 0))
        || !raw_ecdsa) {
        if (raw_ecdsa) {
            BCryptDestroyKey(raw_ecdsa);
        }
        return Error::cryptographic_failure;
    }
    KeyHandle ecdsa_key(raw_ecdsa);

    output.reset(
        new (std::nothrow) PrivateKey(std::move(ecdh_alg), std::move(ecdh_key),
            std::move(ecdsa_alg), std::move(ecdsa_key), public_xy));
    return output ? Error::none : Error::cryptographic_failure;
}

inline Error verify_sha256(std::span<const std::byte, 64> public_key,
    std::span<const std::byte> message,
    std::span<const std::byte, 64> signature) noexcept
{
    if (!p256_math::is_valid_public_point(public_key)) {
        return Error::invalid_key_material;
    }
    AlgHandle ecdsa_alg(BCRYPT_ECDSA_P256_ALGORITHM);
    if (!ecdsa_alg.handle) {
        return Error::cryptographic_failure;
    }
    KeyHandle key;
    const Error import_error = import_public_key(
        ecdsa_alg.handle, BCRYPT_ECDSA_PUBLIC_P256_MAGIC, public_key, key);
    if (import_error != Error::none) {
        return import_error;
    }
    if (!p256_math::is_valid_scalar(signature.first<32>())
        || !p256_math::is_valid_scalar(signature.last<32>())) {
        return Error::authentication_failure;
    }
    std::array<std::byte, 32> digest {};
    ScopedErase wipe_digest {digest};
    const Error hash_error = sha256_digest(message, digest);
    if (hash_error != Error::none) {
        return hash_error;
    }
    const NTSTATUS status = BCryptVerifySignature(key.handle, nullptr,
        raw_bytes(digest), static_cast<ULONG>(digest.size()),
        raw_bytes(signature), static_cast<ULONG>(signature.size()), 0);
    if (ok(status)) {
        return Error::none;
    }
    if (status == static_cast<NTSTATUS>(0xC000A000L)) {
        return Error::authentication_failure;
    }
    return Error::cryptographic_failure;
}

} // namespace robotweax::srt::bcrypt_peer_auth
#endif
