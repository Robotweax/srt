// An application that returns from main() while one of its threads keeps
// using the default crypto provider. exit() runs the static destructors
// first; the provider must stay usable for that thread rather than abort
// with a call into a destroyed object.
#include "robotweax/srt/crypto_provider.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <thread>

#ifdef ROBOTWEAX_SRT_PROBE_OPENSSL
#include <openssl/crypto.h>
#endif

namespace {

// Registered before the provider exists, so it runs after the provider's
// static teardown and keeps finalization open for many calls.
void slow_finalizer()
{
    std::this_thread::sleep_for(std::chrono::milliseconds {200});
}

void use_provider_forever()
{
    std::array<std::byte, 16> bytes {};
    for (;;) {
        auto& provider = robotweax::srt::default_crypto_provider();
        (void)provider.random_bytes(bytes);
        provider.secure_erase(bytes);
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
    if (std::atexit(slow_finalizer) != 0)
        return 11;
    std::array<std::byte, 16> bytes {};
    if (robotweax::srt::default_crypto_provider().random_bytes(bytes)
        != robotweax::srt::Error::none)
        return 12;
    std::thread {use_provider_forever}.detach();
    std::this_thread::sleep_for(std::chrono::milliseconds {20});
    return 0;
}
