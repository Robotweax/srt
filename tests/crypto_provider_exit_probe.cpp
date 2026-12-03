// An application that returns from main() while one of its threads keeps
// using the default crypto provider. exit() runs the static destructors
// first; the provider must stay usable for that thread rather than abort
// with a call into a destroyed object.
#include "robotweax/srt/crypto_provider.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <thread>

#ifdef ROBOTWEAX_SRT_PROBE_OPENSSL
#include <openssl/crypto.h>
#endif

namespace {

std::atomic<bool> worker_ready {false};
std::atomic<bool> finalizer_active {false};
std::atomic<bool> finalizer_observed {false};

// Registered before the provider exists, so it runs after the provider's
// static teardown and waits until the worker completes a call during
// finalization.
void observe_finalizer()
{
    finalizer_active.store(true, std::memory_order_release);
    while (!finalizer_observed.load(std::memory_order_acquire))
        std::this_thread::yield();
}

void use_provider_forever()
{
    std::array<std::byte, 16> bytes {};
    worker_ready.store(true, std::memory_order_release);
    for (;;) {
        const bool in_finalizer =
            finalizer_active.load(std::memory_order_acquire);
        auto& provider = robotweax::srt::default_crypto_provider();
        const auto error = provider.random_bytes(bytes);
        provider.secure_erase(bytes);
#ifdef ROBOTWEAX_SRT_PROBE_MBEDTLS
        const bool expected = in_finalizer
            ? error == robotweax::srt::Error::cryptographic_failure
            : error == robotweax::srt::Error::none;
#else
        const bool expected = error == robotweax::srt::Error::none;
#endif
        if (in_finalizer && expected)
            finalizer_observed.store(true, std::memory_order_release);
        std::this_thread::yield();
    }
}

} // namespace

int main()
{
#ifdef ROBOTWEAX_SRT_PROBE_OPENSSL
    // OpenSSL frees its random generator in its own atexit cleanup, and calls
    // after that are unsupported (docs/api-compatibility.md). Turn that cleanup
    // off here so the probe measures the provider object alone.
    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, nullptr) != 1)
        return 10;
#endif
    if (std::atexit(observe_finalizer) != 0)
        return 11;
    std::array<std::byte, 16> bytes {};
    if (robotweax::srt::default_crypto_provider().random_bytes(bytes)
        != robotweax::srt::Error::none)
        return 12;
    std::thread {use_provider_forever}.detach();
    while (!worker_ready.load(std::memory_order_acquire))
        std::this_thread::yield();
    return 0;
}
