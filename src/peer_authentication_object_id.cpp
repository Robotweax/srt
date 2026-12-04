// SPDX-License-Identifier: MIT
#include "peer_authentication_object_id.hpp"
#include "compat/process_state.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include <algorithm>
#include <atomic>
namespace robotweax::srt::peer_authentication {
namespace {
struct IdentitySpace {
    std::array<std::byte, 16> epoch {};
    std::atomic<std::uint64_t> next {1};
    bool valid = false;
    IdentitySpace() noexcept
    {
        valid = default_crypto_provider().random_bytes(epoch) == Error::none
            && std::any_of(epoch.begin(), epoch.end(), [](std::byte b) {
                   return b != std::byte {};
               });
    }
};
}
std::optional<ObjectId> new_object_id() noexcept
{
    if (!compat::stateful_process_available())
        return std::nullopt;
    static IdentitySpace space;
    if (!space.valid)
        return std::nullopt;
    auto next = space.next.load(std::memory_order_relaxed);
    while (next != UINT64_MAX) {
        if (space.next.compare_exchange_weak(
                next, next + 1, std::memory_order_relaxed))
            return ObjectId {space.epoch, next, 1};
    }
    return std::nullopt;
}
}
