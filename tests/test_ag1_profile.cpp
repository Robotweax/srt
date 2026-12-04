// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_profile.hpp"
#include "srt/srt.h"
using namespace robotweax::srt::compat::ag1;
namespace {
CallerProfile caller()
{
    CallerProfile c;
    c.common.stream_id_length = 1;
    c.common.stream_id[0] = std::byte {1};
    c.slots[0].caller[0] = c.slots[1].caller[0] = std::byte {1};
    c.slots[0].listener[0] = c.slots[1].listener[0] = std::byte {2};
    return c;
}
OwnerId owner()
{ // Fixture identity only; production minting is a separate task.
    OwnerId o;
    o.process[0] = std::byte {1};
    o.object = 7;
    o.generation = 2;
    return o;
}
ListenerProfile listener()
{
    ListenerProfile p;
    p.common = caller().common;
    p.owner = owner();
    p.pin_count = 2;
    p.pins[0][0] = std::byte {3};
    p.pins[1][0] = std::byte {4};
    return p;
}
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
void refused(const CallerProfile& c, const ListenerProfile& l)
{
    auto a = validate(c);
    auto b = validate(l, owner());
    REQUIRE_EQ(a.status, Status::invalid_shape);
    REQUIRE(!a.owned);
    REQUIRE_EQ(b.status, Status::invalid_shape);
    REQUIRE(!b.owned);
}
#endif
}
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
TEST(g1_T01a_wrong_version_refuses_both_shapes)
{
    auto c = caller();
    auto l = listener();
    c.header.version = l.header.version = 2;
    refused(c, l);
}
TEST(g1_T01b_wrong_size_refuses_both_shapes)
{
    auto c = caller();
    auto l = listener();
    --c.header.size;
    --l.header.size;
    refused(c, l);
}
TEST(g1_T01c_unknown_flags_refuse_both_shapes)
{
    auto c = caller();
    auto l = listener();
    c.common.flags = l.common.flags = 1;
    refused(c, l);
}
TEST(g1_T01d_reserved_refuses_both_shapes)
{
    auto c = caller();
    auto l = listener();
    c.header.reserved = l.header.reserved = 1;
    refused(c, l);
    c = caller();
    l = listener();
    c.common.reserved = l.common.reserved = 1;
    refused(c, l);
}
TEST(g1_T02a_configuration_is_an_owned_private_copy)
{
    auto c = caller();
    auto l = listener();
    auto a = validate(c);
    auto b = validate(l, owner());
    REQUIRE_EQ(a.status, Status::accepted_private);
    REQUIRE(a.owned);
    REQUIRE_EQ(b.status, Status::accepted_private);
    REQUIRE(b.owned);
    REQUIRE_EQ(a.owned->slots[0].caller, c.slots[0].caller);
    REQUIRE_EQ(b.owned->pin_count, 2U);
    REQUIRE_EQ(b.owned->owner, owner());
    REQUIRE(!may_start_authenticated_group(true));
}
TEST(g1_T02b_input_mutation_cannot_change_snapshot)
{
    auto c = caller();
    auto l = listener();
    auto a = validate(c);
    auto b = validate(l, owner());
    c.common.context.fill(std::byte {9});
    l.pins[0].fill(std::byte {9});
    REQUIRE_EQ(a.owned->common.context[0], std::byte {});
    REQUIRE_EQ(b.owned->pins[0][0], std::byte {3});
}
TEST(g1_T03a_broadcast_refused)
{
    auto c = caller();
    auto l = listener();
    c.common.profile = l.common.profile = Profile::broadcast;
    refused(c, l);
}
TEST(g1_T03b_rendezvous_refused)
{
    auto c = caller();
    auto l = listener();
    c.common.mode = l.common.mode = Mode::rendezvous;
    refused(c, l);
}
TEST(g1_T03c_multicast_refused)
{
    auto c = caller();
    auto l = listener();
    c.common.mode = l.common.mode = Mode::multicast;
    refused(c, l);
}
TEST(g1_T03d_return_direction_refused)
{
    auto c = caller();
    auto l = listener();
    c.common.direction = l.common.direction = Direction::return_path;
    refused(c, l);
}
TEST(g1_T03e_third_member_refused)
{
    auto c = caller();
    auto l = listener();
    c.common.member_count = l.common.member_count = 3;
    refused(c, l);
}
TEST(g1_T03f_dynamic_path_refused)
{
    auto c = caller();
    auto l = listener();
    c.common.path_count = l.common.path_count = 3;
    refused(c, l);
}
TEST(g1_T03g_optional_extension_refused)
{
    auto c = caller();
    auto l = listener();
    c.common.extensions = l.common.extensions = 1;
    refused(c, l);
}
TEST(g1_T04a_caller_pair_and_listener_create_shape)
{
    auto c = caller();
    c.slots[1].caller[0] = std::byte {8};
    REQUIRE(!validate(c).owned);
    auto l =
        listener(); // listener has a set, not a guessed fixed remote identity
    REQUIRE(validate(l, owner()).owned);
    l.pin_count = 0;
    REQUIRE_EQ(validate(l, owner()).status, Status::invalid_shape);
    l.pin_count = 17;
    REQUIRE_EQ(validate(l, owner()).status, Status::invalid_shape);
    l = listener();
    l.pin_count = 16;
    REQUIRE(validate(l, owner()).owned); // shape only, no point validation
    l = listener();
    l.header.role = Role::caller;
    REQUIRE(!validate(l, owner()).owned);
}
TEST(g1_T04b_listener_pair_join_shape_and_owner_generation)
{
    auto c = caller();
    c.slots[1].listener[0] = std::byte {8};
    REQUIRE(!validate(c).owned);
    auto l = listener();
    l.purpose = Purpose::join;
    REQUIRE_EQ(validate(l, owner()).status,
        Status::invalid_shape); // JOIN exactly one pin
    l.pin_count = 1;
    l.pins[1] = {};
    REQUIRE(validate(l, owner()).owned);
    ++l.owner.generation;
    REQUIRE_EQ(validate(l, owner()).status, Status::stale_owner);
    l.owner = owner();
    l.owner.object = 0;
    REQUIRE_EQ(validate(l, owner()).status, Status::stale_owner);
    l.owner = owner();
    REQUIRE_EQ(validate(l, {}).status, Status::stale_owner);
}
TEST(g1_profile_observer_refusal_never_enables_group)
{
    REQUIRE(!may_start_authenticated_group(false));
    REQUIRE(!may_start_authenticated_group(true));
}
#else
TEST(g1_disabled_private_profile_requests_are_unsupported)
{
    REQUIRE_EQ(validate(caller()).status, Status::unsupported);
    REQUIRE_EQ(validate(listener(), owner()).status, Status::unsupported);
    REQUIRE(!may_start_authenticated_group(false));
    REQUIRE(!may_start_authenticated_group(true));
}
#endif

#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
TEST(g1_T11a_disabled_public_auth_configuration_refuses_without_mutation)
{
    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        ~Cleanup()
        {
            (void)srt_cleanup();
        }
    } cleanup;
    const auto socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    struct Close {
        SRTSOCKET s;
        ~Close()
        {
            (void)srt_close(s);
        }
    } close {socket};
    const auto initial = srt_getsockstate(socket);
    std::array<std::byte, 64> bytes {};
    bytes[31] = std::byte {2};
    const int enabled = 1;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &enabled,
                   sizeof(enabled)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(
        srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_KEY, bytes.data(), 32),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(srt_setsockflag(
                   socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED, bytes.data(), 64),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    int policy = 91, size = sizeof(policy);
    REQUIRE_EQ(
        srt_getsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &policy, &size),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    REQUIRE_EQ(policy, 91);
    REQUIRE_EQ(srt_getsockstate(socket), initial);
    auto c = caller();
    auto l = listener();
    auto rc = validate(c);
    auto rl = validate(l, owner());
    REQUIRE_EQ(rc.status, Status::unsupported);
    REQUIRE(!rc.owned);
    REQUIRE_EQ(rl.status, Status::unsupported);
    REQUIRE(!rl.owned);
    REQUIRE(!may_start_authenticated_group(true));
}
#endif
