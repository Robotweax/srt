// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH

#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/error.hpp"

#include <array>
#include <cstddef>
#include <memory>
#include <mutex>
#include <span>

namespace robotweax::srt::compat {

// Immutable, thread-safe handle to local static peer-authentication
// credentials. Shared across accepted child setups without copying raw private
// key buffers. Asymmetric operations remain backed by the active CryptoProvider.
class PeerCredentials {
public:
    virtual ~PeerCredentials() = default;

    [[nodiscard]] virtual std::span<const std::byte>
    key_identifier() const noexcept = 0;

    [[nodiscard]] virtual std::span<const std::byte>
    public_key() const noexcept = 0;

    [[nodiscard]] virtual Error sign_p256_sha256(
        std::span<const std::byte> message,
        std::span<std::byte, 64> signature) const noexcept
    {
        (void)message;
        default_crypto_provider().secure_erase(signature);
        return Error::unsupported;
    }

    // Reserved for static KEM decapsulation suites.
    [[nodiscard]] virtual Error decapsulate_static(
        std::span<const std::byte> ciphertext,
        std::span<std::byte> shared_secret,
        std::size_t& bytes_written) const noexcept
    {
        (void)ciphertext;
        (void)shared_secret;
        bytes_written = 0U;
        return Error::unsupported;
    }
};

class MemoryP256PeerCredentials final : public PeerCredentials {
public:
    [[nodiscard]] static Error create(CryptoProvider& provider,
        std::span<const std::byte, 32> private_scalar,
        std::shared_ptr<const PeerCredentials>& output) noexcept
    {
        output.reset();
        std::unique_ptr<P256Key> key;
        Error error = provider.import_p256_key(private_scalar, key);
        if (error != Error::none || key == nullptr) {
            return error == Error::none ? Error::unsupported : error;
        }
        std::array<std::byte, 64> public_key {};
        error = key->public_key(public_key);
        if (error != Error::none) {
            provider.secure_erase(public_key);
            return error;
        }
        std::array<std::byte, 32> identifier {};
        error = provider.sha256(public_key, identifier);
        if (error != Error::none) {
            provider.secure_erase(public_key);
            provider.secure_erase(identifier);
            return error;
        }
        try {
            output = std::shared_ptr<const PeerCredentials>(
                new MemoryP256PeerCredentials(
                    std::move(key), public_key, identifier));
        } catch (...) {
            return Error::cryptographic_failure;
        }
        return Error::none;
    }

    [[nodiscard]] std::span<const std::byte>
    key_identifier() const noexcept override
    {
        return key_identifier_;
    }

    [[nodiscard]] std::span<const std::byte>
    public_key() const noexcept override
    {
        return public_key_;
    }

    [[nodiscard]] Error sign_p256_sha256(std::span<const std::byte> message,
        std::span<std::byte, 64> signature) const noexcept override
    {
        std::lock_guard lock(mutex_);
        if (key_ == nullptr) {
            return Error::invalid_state;
        }
        return key_->sign_sha256(message, signature);
    }

private:
    MemoryP256PeerCredentials(std::unique_ptr<P256Key> key,
        const std::array<std::byte, 64>& public_key,
        const std::array<std::byte, 32>& key_identifier) noexcept
        : key_(std::move(key))
        , public_key_(public_key)
        , key_identifier_(key_identifier)
    {
    }

    mutable std::mutex mutex_;
    std::unique_ptr<P256Key> key_;
    std::array<std::byte, 64> public_key_ {};
    std::array<std::byte, 32> key_identifier_ {};
};

} // namespace robotweax::srt::compat

#endif
