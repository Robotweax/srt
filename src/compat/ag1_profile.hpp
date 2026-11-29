// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <type_traits>

namespace robotweax::srt::compat::ag1 {
// Private groundwork only. No public option, wire advertisement or connect gate.
using KeyId = std::array<std::byte, 32>;
struct OwnerId {
    std::array<std::byte, 16> process {};
    std::uint64_t object = 0;
    std::uint64_t generation = 0;
    friend bool operator==(const OwnerId&, const OwnerId&) = default;
    bool valid() const noexcept
    {
        return object && generation
            && std::any_of(process.begin(), process.end(), [](std::byte b) {
                   return b != std::byte {};
               });
    }
};
enum class Role : std::uint8_t { caller = 1, listener = 2 };
enum class Profile : std::uint32_t { backup = 1, broadcast = 2 };
enum class Direction : std::uint32_t { contribution = 1, return_path = 2 };
enum class Mode : std::uint32_t {
    caller_listener = 1,
    rendezvous = 2,
    multicast = 3
};
enum class Purpose : std::uint32_t { create = 1, join = 2 };
enum class Status { accepted_private, unsupported, invalid_shape, stale_owner };
struct Header {
    std::uint32_t size = 0;
    std::uint16_t version = 1;
    Role role = Role::caller;
    std::uint8_t reserved = 0;
};
static_assert(sizeof(Header) == 8);
struct Common {
    std::uint32_t flags = 0;
    Profile profile = Profile::backup;
    Direction direction = Direction::contribution;
    Mode mode = Mode::caller_listener;
    std::uint8_t member_count = 2;
    std::uint8_t path_count = 2;
    std::uint16_t reserved = 0;
    std::uint32_t extensions = 0;
    std::array<std::byte, 32> context {};
    std::uint16_t stream_id_length = 0;
    std::array<std::byte, 512> stream_id {};
};
struct Slot {
    KeyId caller {};
    KeyId listener {};
};
struct CallerProfile {
    Header header {sizeof(CallerProfile), 1, Role::caller, 0};
    Common common;
    std::array<Slot, 2> slots {};
};
struct ListenerProfile {
    Header header {sizeof(ListenerProfile), 1, Role::listener, 0};
    Common common;
    OwnerId owner;
    KeyId expected_instance_listener {};
    Purpose purpose = Purpose::create;
    std::uint32_t pin_count = 0;
    std::array<std::array<std::byte, 64>, 16> pins {};
};
// Native v1 fixed-value layout. No packing/wire ABI; weak owner sidecars are
// separate C++ objects. Fail compilation rather than silently drift on another ABI.
static_assert(sizeof(Role) == 1 && sizeof(Profile) == 4
    && sizeof(Direction) == 4 && sizeof(Mode) == 4 && sizeof(Purpose) == 4);
static_assert(
    std::is_standard_layout_v<Header> && std::is_trivially_copyable_v<Header>);
static_assert(sizeof(Header) == 8 && alignof(Header) == 4);
static_assert(offsetof(Header, size) == 0);
static_assert(offsetof(Header, version) == 4);
static_assert(offsetof(Header, role) == 6);
static_assert(offsetof(Header, reserved) == 7);
static_assert(std::is_standard_layout_v<OwnerId>
    && std::is_trivially_copyable_v<OwnerId>);
static_assert(sizeof(OwnerId) == 32 && alignof(OwnerId) == 8);
static_assert(offsetof(OwnerId, process) == 0);
static_assert(offsetof(OwnerId, object) == 16);
static_assert(offsetof(OwnerId, generation) == 24);
static_assert(
    std::is_standard_layout_v<Common> && std::is_trivially_copyable_v<Common>);
static_assert(sizeof(Common) == 572 && alignof(Common) == 4);
static_assert(offsetof(Common, flags) == 0);
static_assert(offsetof(Common, profile) == 4);
static_assert(offsetof(Common, direction) == 8);
static_assert(offsetof(Common, mode) == 12);
static_assert(offsetof(Common, member_count) == 16);
static_assert(offsetof(Common, path_count) == 17);
static_assert(offsetof(Common, reserved) == 18);
static_assert(offsetof(Common, extensions) == 20);
static_assert(offsetof(Common, context) == 24);
static_assert(offsetof(Common, stream_id_length) == 56);
static_assert(offsetof(Common, stream_id) == 58);
static_assert(
    std::is_standard_layout_v<Slot> && std::is_trivially_copyable_v<Slot>);
static_assert(sizeof(Slot) == 64 && alignof(Slot) == 1);
static_assert(offsetof(Slot, caller) == 0);
static_assert(offsetof(Slot, listener) == 32);
static_assert(std::is_standard_layout_v<CallerProfile>
    && std::is_trivially_copyable_v<CallerProfile>);
static_assert(sizeof(CallerProfile) == 708 && alignof(CallerProfile) == 4);
static_assert(offsetof(CallerProfile, header) == 0);
static_assert(offsetof(CallerProfile, common) == 8);
static_assert(offsetof(CallerProfile, slots) == 580);
static_assert(std::is_standard_layout_v<ListenerProfile>
    && std::is_trivially_copyable_v<ListenerProfile>);
static_assert(sizeof(ListenerProfile) == 1680 && alignof(ListenerProfile) == 8);
static_assert(offsetof(ListenerProfile, header) == 0);
static_assert(offsetof(ListenerProfile, common) == 8);
static_assert(offsetof(ListenerProfile, owner) == 584);
static_assert(offsetof(ListenerProfile, expected_instance_listener) == 616);
static_assert(offsetof(ListenerProfile, purpose) == 648);
static_assert(offsetof(ListenerProfile, pin_count) == 652);
static_assert(offsetof(ListenerProfile, pins) == 656);
template <class T> struct Validation {
    Status status;
    std::optional<T> owned;
};
inline bool valid_common(const Common& c) noexcept
{
    return c.flags == 0 && c.reserved == 0 && c.extensions == 0
        && c.profile == Profile::backup
        && c.direction == Direction::contribution
        && c.mode == Mode::caller_listener && c.member_count == 2
        && c.path_count == 2 && c.stream_id_length > 0
        && c.stream_id_length <= c.stream_id.size()
        && std::all_of(c.stream_id.begin() + c.stream_id_length,
            c.stream_id.end(), [](std::byte b) {
                return b == std::byte {};
            });
}
inline bool valid_header(Header h, Role role, std::size_t size) noexcept
{
    return h.size == size && h.version == 1 && h.role == role
        && h.reserved == 0;
}
inline Validation<CallerProfile> validate(const CallerProfile& p) noexcept
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)p;
    return {Status::unsupported, std::nullopt};
#else
    if (!valid_header(p.header, Role::caller, sizeof(p))
        || !valid_common(p.common) || p.slots[0].caller != p.slots[1].caller
        || p.slots[0].listener != p.slots[1].listener)
        return {Status::invalid_shape, std::nullopt};
    return {Status::accepted_private, p};
#endif
}
// trusted_owner is supplied by the library's listener registration owner, never
// read back from the untrusted descriptor or derived from a numeric SRTSOCKET.
// Registration/generation minting is a separate owner integration, not this parser.
inline Validation<ListenerProfile> validate(
    const ListenerProfile& p, const OwnerId& trusted_owner) noexcept
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)p;
    (void)trusted_owner;
    return {Status::unsupported, std::nullopt};
#else
    if (!valid_header(p.header, Role::listener, sizeof(p))
        || !valid_common(p.common)
        || (p.purpose != Purpose::create && p.purpose != Purpose::join)
        || p.pin_count == 0 || p.pin_count > p.pins.size()
        || (p.purpose == Purpose::join && p.pin_count != 1))
        return {Status::invalid_shape, std::nullopt};
    if (!trusted_owner.valid() || p.owner != trusted_owner)
        return {Status::stale_owner, std::nullopt};
    // Refuse hidden trailing pins. No truncation and no policy/key-state inference.
    for (std::size_t i = p.pin_count; i < p.pins.size(); ++i)
        if (std::any_of(p.pins[i].begin(), p.pins[i].end(), [](std::byte b) {
                return b != std::byte {};
            }))
            return {Status::invalid_shape, std::nullopt};
    return {Status::accepted_private, p};
#endif
}
// G1 cannot grant AG1 admission, even after successful private shape validation.
// Observer refusal is fail-closed, never a switch to an unobserved/ordinary group.
inline constexpr bool may_start_authenticated_group(
    bool observer_reserved) noexcept
{
    (void)observer_reserved;
    return false;
}
} // namespace robotweax::srt::compat::ag1
