// SPDX-License-Identifier: MIT
#pragma once
#include "compat/ag1_profile.hpp"
#include "compat/error_state.hpp"
#include "srt/srt.h"
#include <memory>
namespace robotweax::srt::compat {
struct SocketRecord;
}
namespace robotweax::srt::compat::ag1 {
class ListenerObserver;
// Sidecar references to existing options owners, never copied scalar custody.
// The caller must retain live owners; this configuration does not prolong them.
using CredentialOwners = std::array<std::weak_ptr<SocketRecord>, 2>;
struct CallerConfiguration {
    CallerProfile profile;
    CredentialOwners credentials;
    SRTSOCKET group = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    std::uint64_t generation = 0;
};
enum class ConfigureStatus {
    accepted,
    unsupported,
    invalid_profile,
    invalid_owner,
    invalid_group,
    exhausted,
    allocation_failed,
    invalid_listener
};
struct ConfigurationResult {
    ConfigureStatus status;
    std::shared_ptr<const CallerConfiguration> configuration;
};
struct ListenerConfiguration {
    ListenerProfile profile;
    std::weak_ptr<SocketRecord> listener;
    std::weak_ptr<ListenerObserver> registration;
    std::uint64_t generation = 0;
};
struct ListenerConfigurationResult {
    ConfigureStatus status;
    std::shared_ptr<const ListenerConfiguration> configuration;
};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
// Explicit registration must already exist. No automatic observer/pool allocation.
[[nodiscard]] ListenerConfigurationResult configure_listener(
    SRTSOCKET listener, const ListenerProfile&);
// Configuration liveness only. Not a proof, policy check or admission permission.
[[nodiscard]] bool listener_configuration_current(
    const std::shared_ptr<const ListenerConfiguration>&);

[[nodiscard]] ConfigurationResult configure_caller(
    SRTSOCKET group, const CallerProfile&, const CredentialOwners&);
// Explicit authenticated entry, never an automatic retry as ordinary Group.
// G1 always refuses; the enabled path reaches the shared public connect guard.
[[nodiscard]] int connect_caller(SRTSOCKET group,
    const std::shared_ptr<const CallerConfiguration>& expected,
    SRT_SOCKGROUPCONFIG* endpoints, int count);
#else
inline ListenerConfigurationResult configure_listener(
    SRTSOCKET, const ListenerProfile&)
{
    return {ConfigureStatus::unsupported, {}};
}
inline bool listener_configuration_current(
    const std::shared_ptr<const ListenerConfiguration>&)
{
    return false;
}
inline ConfigurationResult configure_caller(
    SRTSOCKET, const CallerProfile&, const CredentialOwners&)
{
    return {ConfigureStatus::unsupported, {}};
}
inline int connect_caller(SRTSOCKET,
    const std::shared_ptr<const CallerConfiguration>&, SRT_SOCKGROUPCONFIG*,
    int)
{
    set_last_error(SRT_EINVOP);
    return SRT_ERROR;
}
#endif
}
