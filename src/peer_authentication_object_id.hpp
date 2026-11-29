// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
namespace robotweax::srt::peer_authentication {
// Private process-local object label. Never identity, key independence or proof.
struct ObjectId {
    std::array<std::byte, 16> process {};
    std::uint64_t object = 0;
    std::uint64_t generation = 0;
    friend bool operator==(const ObjectId&, const ObjectId&) = default;
};
// Creation-time allocation only, never invoked by an owned snapshot read.
// Exhaustion/entropy/fork refusal is explicit; ordinary admission is unaffected.
[[nodiscard]] std::optional<ObjectId> new_object_id() noexcept;
}
