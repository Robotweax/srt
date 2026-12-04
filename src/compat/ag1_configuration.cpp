// SPDX-License-Identifier: MIT
#include "compat/ag1_configuration.hpp"
#include "compat/ag1_observer.hpp"
#include "compat/group_registry.hpp"
#include "compat/socket_registry.hpp"
#include "compat/process_state.hpp"
#include <limits>
namespace robotweax::srt::compat::ag1 {
namespace {
bool valid_owners(const CredentialOwners& owners)
{
    // Never hold B/option locks while taking X or releasing an options owner.
    for (const auto& weak : owners) {
        const auto owner = weak.lock();
        if (!owner)
            return false;
        std::lock_guard lock(owner->mutex);
        if (owner->state == SRTS_CLOSING || owner->state == SRTS_CLOSED
            || owner->state == SRTS_BROKEN
            || !owner->native_options.peer_authentication_required()
            || !owner->native_options.peer_authentication_configured())
            return false;
    }
    return true;
}
}
ConfigurationResult configure_caller(SRTSOCKET group,
    const CallerProfile& profile, const CredentialOwners& owners)
{
    lks::no_locks();
    if (!stateful_process_available())
        return {ConfigureStatus::invalid_group, {}};
    const auto checked = validate(profile);
    if (!checked.owned)
        return {ConfigureStatus::invalid_profile, {}};
    if (!valid_owners(owners))
        return {ConfigureStatus::invalid_owner, {}};
    const auto record = GroupRegistry::instance().find(group);
    if (!record)
        return {ConfigureStatus::invalid_group, {}};
    std::shared_ptr<CallerConfiguration> candidate;
    try {
        candidate = std::make_shared<CallerConfiguration>();
    } catch (const std::bad_alloc&) {
        return {ConfigureStatus::allocation_failed, {}};
    }
    candidate->profile = *checked.owned;
    candidate->credentials = owners;
    candidate->group = group;
    // Declare old ownership before guards so its final release is outside them.
    std::shared_ptr<const CallerConfiguration> old;
    std::lock_guard options(record->option_mutex);
    std::lock_guard metadata(record->mutex);
    if (record->closed || record->type != SRT_GTYPE_BACKUP
        || !record->members.empty())
        return {ConfigureStatus::invalid_group, {}};
    if (record->ag1_configuration_generation
        == std::numeric_limits<std::uint64_t>::max())
        return {ConfigureStatus::exhausted, {}};
    candidate->group_generation = record->generation;
    candidate->generation = ++record->ag1_configuration_generation;
    old = std::move(record->ag1_configuration);
    record->ag1_configuration = candidate;
    return {ConfigureStatus::accepted, std::move(candidate)};
}
int connect_caller(SRTSOCKET group,
    const std::shared_ptr<const CallerConfiguration>& expected,
    SRT_SOCKGROUPCONFIG* endpoints, int count)
{
    lks::no_locks();
    if (!stateful_process_available() || !expected || expected->group != group
        || !valid_owners(expected->credentials)) {
        set_last_error(SRT_EINVOP);
        return SRT_ERROR;
    }
    const auto record = GroupRegistry::instance().find(group);
    if (!record) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || record->generation != expected->group_generation
            || record->ag1_configuration != expected) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
    }
    // Replacement cannot remove the refusal marker. Close makes this handle
    // invalid; registry handles are never reissued. No unconfigured fallback.
    return srt_connect_group(group, endpoints, count);
}
ListenerConfigurationResult configure_listener(
    SRTSOCKET listener, const ListenerProfile& profile)
{
    lks::no_locks();
    if (!stateful_process_available())
        return {ConfigureStatus::invalid_listener, {}};
    const auto record = SocketRegistry::instance().find(listener);
    if (!record)
        return {ConfigureStatus::invalid_listener, {}};
    std::shared_ptr<ListenerConfiguration> candidate;
    try {
        candidate = std::make_shared<ListenerConfiguration>();
    } catch (const std::bad_alloc&) {
        return {ConfigureStatus::allocation_failed, {}};
    }
    candidate->listener = record;
    std::shared_ptr<const ListenerConfiguration> old;
    std::lock_guard lock(record->mutex);
    if (record->state != SRTS_LISTENING
        || !record->native_options.peer_authentication_required()
        || !record->native_options.peer_authentication_configured())
        return {ConfigureStatus::invalid_listener, {}};
    const auto& registration = record->ag1_observer;
    if (!registration || registration->closed())
        return {ConfigureStatus::invalid_owner, {}};
    const auto checked = validate(profile, registration->id());
    if (!checked.owned)
        return {checked.status == Status::stale_owner
                ? ConfigureStatus::invalid_owner
                : ConfigureStatus::invalid_profile,
            {}};
    if (record->ag1_configuration_generation
        == std::numeric_limits<std::uint64_t>::max())
        return {ConfigureStatus::exhausted, {}};
    candidate->profile = *checked.owned;
    candidate->registration = registration;
    candidate->generation = ++record->ag1_configuration_generation;
    old = std::move(record->ag1_configuration);
    record->ag1_configuration = candidate;
    return {ConfigureStatus::accepted, std::move(candidate)};
}
bool listener_configuration_current(
    const std::shared_ptr<const ListenerConfiguration>& expected)
{
    lks::no_locks();
    if (!stateful_process_available() || !expected)
        return false;
    const auto record = expected->listener.lock();
    const auto registration = expected->registration.lock();
    if (!record || !registration)
        return false;
    std::lock_guard lock(record->mutex);
    return record->state == SRTS_LISTENING
        && record->ag1_configuration == expected
        && record->ag1_configuration_generation == expected->generation
        && record->ag1_observer == registration && !registration->closed()
        && expected->profile.owner == registration->id();
}

}
