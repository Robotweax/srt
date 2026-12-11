#include "srt/srt.h"

#include "compat/error_state.hpp"
#include "compat/connection.hpp"
#include "compat/group_config.hpp"
#include "compat/group_registry.hpp"
#include "compat/process_state.hpp"
#include "compat/readiness.hpp"
#include "compat/socket_registry.hpp"
#include "compat/socket_io.hpp"

#include <cstddef>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <limits>
#include <new>
#include <utility>
#include <vector>

namespace {

constexpr std::uint16_t maximum_group_weight = 32'767U;

[[nodiscard]] int next_group_token() noexcept
{
    static std::atomic<std::uint32_t> token{0U};
    return static_cast<int>((token.fetch_add(
        1U, std::memory_order_relaxed) + 1U)
        & 0x7fff'ffffU);
}

[[nodiscard]] bool source_address_present(
    const sockaddr_storage& storage) noexcept
{
    if (storage.ss_family == AF_INET) {
        const auto& address = reinterpret_cast<
            const sockaddr_in&>(storage);
        return address.sin_port != 0
            || address.sin_addr.s_addr != htonl(INADDR_ANY);
    }
    if (storage.ss_family == AF_INET6) {
        const auto& address = reinterpret_cast<
            const sockaddr_in6&>(storage);
        return address.sin6_port != 0
            || address.sin6_scope_id != 0
            || std::memcmp(&address.sin6_addr, &in6addr_any,
                sizeof(in6addr_any)) != 0;
    }
    return false;
}

[[nodiscard]] int storage_size(int family) noexcept
{
    return family == AF_INET
        ? static_cast<int>(sizeof(sockaddr_in))
        : family == AF_INET6
            ? static_cast<int>(sizeof(sockaddr_in6))
            : 0;
}

[[nodiscard]] bool stateful_api_available() noexcept
{
    if (!robotweax::srt::compat::stateful_process_available()) {
        robotweax::srt::compat::set_last_error(SRT_EINVOP);
        return false;
    }
    return true;
}

[[nodiscard]] std::size_t address_size(
    const sockaddr* address, int supplied_size) noexcept
{
    if (address == nullptr
        || supplied_size < static_cast<int>(sizeof(sockaddr))) {
        return 0;
    }
    std::size_t required = 0;
    switch (address->sa_family) {
    case AF_INET:
        required = sizeof(sockaddr_in);
        break;
    case AF_INET6:
        required = sizeof(sockaddr_in6);
        break;
    default:
        return 0;
    }
    if (static_cast<std::size_t>(supplied_size) < required
        || required > sizeof(sockaddr_storage)) {
        return 0;
    }
    return required;
}

} // namespace

extern "C" {

SRTSOCKET srt_accept_bond(
    const SRTSOCKET listeners[], int listener_count,
    int64_t timeout_milliseconds)
{
    if (!stateful_api_available()) {
        return SRT_INVALID_SOCK;
    }
    return robotweax::srt::compat::accept_bond_sockets(
        listeners, listener_count, timeout_milliseconds);
}

SRTSOCKET srt_create_group(SRT_GROUP_TYPE type)
{
    if (!stateful_api_available()) {
        return SRT_INVALID_SOCK;
    }
    if (!robotweax::srt::compat::creatable_group_type(type)) {
        robotweax::srt::compat::set_last_error(SRT_EINVPARAM);
        return SRT_INVALID_SOCK;
    }
    const SRTSOCKET group =
        robotweax::srt::compat::runtime_create_group(type);
    if (group == SRT_INVALID_SOCK) {
        robotweax::srt::compat::set_last_error(
            robotweax::srt::compat::runtime_creation_blocked_by_cleanup()
                ? SRT_EINVOP
                : SRT_ENOBUF);
    }
    return group;
}

SRTSOCKET srt_groupof(SRTSOCKET socket)
{
    if (!stateful_api_available()) {
        return SRT_INVALID_SOCK;
    }
    const auto record =
        robotweax::srt::compat::SocketRegistry::instance().find(socket);
    if (record == nullptr) {
        robotweax::srt::compat::set_last_error(SRT_EINVPARAM);
        return SRT_INVALID_SOCK;
    }

    SRTSOCKET group_id = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    {
        std::lock_guard lock(record->mutex);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        const auto& prepared = record->live_ag1_prepared;
        if (prepared && prepared->published_generation() != 0)
            return prepared->reservation().listener_group_socket;
#endif
        group_id = record->group_id;
        group_generation = record->group_generation;
    }
    const auto group =
        robotweax::srt::compat::GroupRegistry::instance().find(group_id);
    if (group != nullptr) {
        std::lock_guard lock(group->mutex);
        if (!group->closed && group->generation == group_generation) {
            return group_id;
        }
    }

    robotweax::srt::compat::set_last_error(SRT_EINVPARAM);
    return SRT_INVALID_SOCK;
}

int srt_group_data(
    SRTSOCKET group, SRT_SOCKGROUPDATA* output, size_t* inout_size)
{
    if (!stateful_api_available()) {
        return SRT_ERROR;
    }
    return robotweax::srt::compat::GroupRegistry::instance().data(
        group, output, inout_size);
}

int robotweax_srt_group_path_data_v1(SRTSOCKET group,
    ROBOTWEAX_SRT_GROUP_PATHDATA_V1* output, size_t* inout_size)
{
    if (!stateful_api_available())
        return SRT_ERROR;
    return robotweax::srt::compat::GroupRegistry::instance().path_data(
        group, output, inout_size);
}

SRT_SOCKOPT_CONFIG* srt_create_config(void)
{
    try {
        auto* config = new (std::nothrow) SRT_SocketOptionObject;
        if (config == nullptr) {
            robotweax::srt::compat::set_last_error(SRT_ENOBUF);
        }
        return config;
    } catch (...) {
        robotweax::srt::compat::set_last_error(SRT_ENOBUF);
        return nullptr;
    }
}

void srt_delete_config(SRT_SOCKOPT_CONFIG* config)
{
    delete config;
}

int srt_config_add(
    SRT_SOCKOPT_CONFIG* config, SRT_SOCKOPT option,
    const void* contents, int length)
{
    if (config == nullptr
        || !config->storage.add(option, contents, length)) {
        robotweax::srt::compat::set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    return 0;
}

SRT_SOCKGROUPCONFIG srt_prepare_endpoint(
    const sockaddr* source, const sockaddr* destination, int name_length)
{
    SRT_SOCKGROUPCONFIG endpoint{};
    endpoint.id = SRT_INVALID_SOCK;
    endpoint.errorcode = SRT_EINVPARAM;
    endpoint.token = -1;

    const std::size_t destination_size =
        address_size(destination, name_length);
    if (destination_size == 0) {
        return endpoint;
    }

    if (source != nullptr) {
        const std::size_t source_size = address_size(source, name_length);
        if (source_size == 0
            || source->sa_family != destination->sa_family) {
            return endpoint;
        }
        std::memcpy(&endpoint.srcaddr, source, source_size);
    } else {
        endpoint.srcaddr.ss_family = destination->sa_family;
    }
    std::memcpy(&endpoint.peeraddr, destination, destination_size);
    endpoint.errorcode = SRT_SUCCESS;
    return endpoint;
}

static int connect_group_impl(SRTSOCKET group, SRT_SOCKGROUPCONFIG endpoints[],
    UDPSOCKET native_sockets[], int endpoint_count)
{
    using namespace robotweax::srt::compat;
    if (!stateful_api_available()) {
        return SRT_ERROR;
    }
    if (endpoint_count <= 0 || endpoints == nullptr) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    if (!is_group_handle(group)) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }

    const auto group_record = GroupRegistry::instance().find(group);
    if (group_record == nullptr) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    // Serialize the complete configuration snapshot and member enrollment
    // with POST updates. Members connect asynchronously; release this lock
    // before the group-level wait for a usable path.
    std::unique_lock option_lock(group_record->option_mutex);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    {
        std::lock_guard metadata(group_record->mutex);
        // A valid private G1 configuration is not connection authorization.
        // Refuse before endpoint processing, socket adoption or member creation.
        if (group_record->ag1_configuration) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
    }
#endif
    GroupRegistry::ConnectDescription description;
    if (!GroupRegistry::instance().describe_connect(
            group, description)) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    // A dispatch receiver has exactly one control link: one endpoint, and
    // none already enrolled. Bonding semantics (several members, weights,
    // replacement members) do not apply to it.
    if (group_category_of(description.type) == GroupCategory::dispatch) {
        bool occupied = false;
        {
            std::lock_guard lock(group_record->mutex);
            occupied = !group_record->members.empty()
                || (group_record->dispatch != nullptr
                    && group_record->dispatch->sender);
        }
        if (endpoint_count != 1 || occupied || endpoints[0].weight != 0U) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
    }
    // Reject repeated descriptor values before any ownership transfer. Copy
    // only on the explicit adoption path; the address-only API is unchanged.
    if (native_sockets != nullptr) {
        try {
            std::vector<UDPSOCKET> ordered(
                native_sockets, native_sockets + endpoint_count);
            std::sort(ordered.begin(), ordered.end());
            if (std::adjacent_find(ordered.begin(), ordered.end())
                != ordered.end()) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
        } catch (...) {
            set_last_error(SRT_ENOBUF);
            return SRT_ERROR;
        }
    }
    for (int index = 0; index < endpoint_count; ++index) {
        auto& endpoint = endpoints[index];
        endpoint.id = SRT_INVALID_SOCK;
        endpoint.errorcode = SRT_SUCCESS;
        if (storage_size(endpoint.peeraddr.ss_family) == 0
            || endpoint.srcaddr.ss_family != endpoint.peeraddr.ss_family
            || endpoint.weight > maximum_group_weight
            || (native_sockets != nullptr
                && (native_sockets[index] == static_cast<UDPSOCKET>(-1)
                    || source_address_present(endpoint.srcaddr)))) {
            endpoint.errorcode = SRT_EINVPARAM;
            set_last_error(SRT_EINVPARAM);
            return SRT_ERROR;
        }
    }

    std::vector<SRTSOCKET> spawned;
    // Members that failed setup. Closing one stops its channel, which must
    // not run under the group option lock, so they close after its release.
    std::vector<SRTSOCKET> failed;
    try {
        spawned.reserve(static_cast<std::size_t>(endpoint_count));
        failed.reserve(static_cast<std::size_t>(endpoint_count));
    } catch (...) {
        set_last_error(SRT_ENOBUF);
        return SRT_ERROR;
    }
    int maximum_timeout_milliseconds = 0;
    SRTSOCKET result = SRT_INVALID_SOCK;
    for (int index = 0; index < endpoint_count; ++index) {
        auto& endpoint = endpoints[index];
        const SRTSOCKET socket = runtime_create_socket();
        const auto record = SocketRegistry::instance().find(socket);
        if (socket == SRT_INVALID_SOCK || record == nullptr) {
            endpoint.errorcode = SRT_ENOBUF;
            continue;
        }

        bool configured = true;
        // Copy the complete validated group configuration before applying
        // endpoint overrides. Neither snapshot contains runtime ownership.
        record->native_options = description.member_native_options;
        record->public_options = description.member_public_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        record->hybrid_startup_options = description.hybrid_startup_options;
#endif
        if (configured && endpoint.config != nullptr) {
            const auto config = endpoint.config->storage.snapshot();
            for (std::size_t option_index = 0;
                 option_index < config.size; ++option_index) {
                const auto& option = config.options[option_index];
                if (option.option == SRTO_GROUPMINSTABLETIMEO) {
                    if (description.type != SRT_GTYPE_BACKUP) {
                        endpoint.errorcode = SRT_EINVPARAM;
                        configured = false;
                        break;
                    }
                    std::memcpy(
                        &record->group_minimum_stability_timeout_milliseconds,
                        option.bytes.data(), sizeof(std::int32_t));
                    continue;
                }
                if (set_socket_option(*record, option.option,
                        option.bytes.data(), option.size)
                    == SRT_ERROR) {
                    endpoint.errorcode = last_error().code;
                    configured = false;
                    break;
                }
            }
        }
        if (configured
            && record->native_options.experimental_acp1()
                != description.member_native_options.experimental_acp1()) {
            endpoint.errorcode = SRT_EINVPARAM;
            configured = false;
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (configured
            && (record->native_options.peer_authentication_required()
                    != description.member_native_options
                        .peer_authentication_required()
                || record->native_options.peer_authentication_mode()
                    != description.member_native_options
                        .peer_authentication_mode()
                || record->native_options
                    .peer_authentication_compat_no_acp1())) {
            endpoint.errorcode = SRT_EINVPARAM;
            configured = false;
        }
#endif
        if (configured
            && (record->public_options.path_identifier_required
                != record->public_options.path_identifier.valid())) {
            endpoint.errorcode = SRT_EINVPARAM;
            configured = false;
        }
        if (!configured) {
            failed.push_back(socket);
            continue;
        }
        if (native_sockets != nullptr) {
            if (bind_acquired_socket(record.get(), native_sockets[index])
                == SRT_ERROR) {
                endpoint.errorcode = last_error().code;
                failed.push_back(socket);
                continue;
            }
            // Adoption is the ownership boundary, even if enrollment or
            // connection setup subsequently fails and closes this member.
            native_sockets[index] = static_cast<UDPSOCKET>(-1);
        } else if (source_address_present(endpoint.srcaddr)
            && bind_socket(record.get(),
                   reinterpret_cast<const sockaddr*>(&endpoint.srcaddr),
                   storage_size(endpoint.srcaddr.ss_family))
                == SRT_ERROR) {
            endpoint.errorcode = last_error().code;
            failed.push_back(socket);
            continue;
        }

        if (endpoint.token == -1) {
            endpoint.token = next_group_token();
        }
        std::uint64_t group_generation = 0;
        std::uint64_t member_generation = 0;
        if (!GroupRegistry::instance().add_member(group, socket,
                endpoint.peeraddr, endpoint.weight, endpoint.token,
                group_generation, member_generation, nullptr,
                record->public_options.path_identifier, true,
                description.starts_backup_replay
                    ? std::optional<std::uint64_t> {description
                              .initial_group_position}
                    : std::nullopt)) {
            endpoint.errorcode = SRT_EINVSOCK;
            failed.push_back(socket);
            continue;
        }
        {
            std::lock_guard lock(record->mutex);
            record->public_options.send_synchronous = false;
            record->public_options.receive_synchronous = false;
            record->connection_initial_sequence =
                description.initial_sequence;
            record->peer_connection_initial_sequence =
                description.initial_sequence;
            if (description.starts_backup_replay) {
                record->backup_replay_join_sequence =
                    ::robotweax::srt::SequenceNumber {
                        description.initial_sequence};
                record->backup_join_group_position =
                    description.initial_group_position;
            }
            record->group_id = group;
            record->group_generation = group_generation;
            record->member_generation = member_generation;
            record->group_type = description.type;
            record->group_weight = endpoint.weight;
            record->connect_callback = description.connect_callback;
            record->connect_callback_opaque =
                description.connect_callback_opaque;
            record->connect_callback_token = endpoint.token;
            maximum_timeout_milliseconds = std::max(
                maximum_timeout_milliseconds,
                record->public_options
                    .connection_timeout_milliseconds);
        }
        endpoint.id = socket;
        spawned.push_back(socket);
        if (connect_socket(record,
                reinterpret_cast<const sockaddr*>(
                    &endpoint.peeraddr),
                storage_size(endpoint.peeraddr.ss_family))
            == SRT_ERROR) {
            endpoint.errorcode = last_error().code;
            endpoint.id = SRT_INVALID_SOCK;
            GroupRegistry::instance().remove_member(
                group, group_generation, socket,
                member_generation);
            {
                std::lock_guard lock(record->mutex);
                record->group_id = SRT_INVALID_SOCK;
                record->group_generation = 0U;
                record->member_generation = 0U;
                record->group_type = SRT_GTYPE_UNDEFINED;
                record->group_weight = 0U;
            }
            failed.push_back(socket);
            continue;
        }
        GroupRegistry::instance().mark_opened(
            group, group_generation);
        result = socket;
    }

    option_lock.unlock();
    for (const SRTSOCKET socket : failed)
        SocketRegistry::instance().close(socket);
    if (result == SRT_INVALID_SOCK) {
        if (endpoint_count > 0 && endpoints[0].errorcode == SRT_ESECFAIL) {
            bool all_secfail = true;
            for (int index = 0; index < endpoint_count; ++index) {
                if (endpoints[index].errorcode != SRT_ESECFAIL) {
                    all_secfail = false;
                    break;
                }
            }
            set_last_error(all_secfail ? SRT_ESECFAIL : SRT_ECONNSETUP);
        } else {
            set_last_error(SRT_ECONNSETUP);
        }
        return SRT_ERROR;
    }
    if (!description.block_until_connected) {
        return result;
    }

    const auto deadline = ReadinessSignal::Clock::now()
        + std::chrono::milliseconds{
            std::max(maximum_timeout_milliseconds, 1)};
    std::optional<ReadinessObserver> observer;
    std::optional<ReadinessWatch> group_watch;
    for (;;) {
        const std::uint64_t observed =
            observer.has_value() ? observer->arm_wait() : 0U;
        bool pending = false;
        if (GroupRegistry::instance().state(group)
            == SRTS_CLOSED) {
            set_last_error(SRT_ESCLOSED);
            return SRT_ERROR;
        }
        for (const SRTSOCKET socket : spawned) {
            const SRT_SOCKSTATUS state =
                SocketRegistry::instance().state(socket);
            if (state == SRTS_CONNECTED) {
                return socket;
            }
            pending = pending || state == SRTS_CONNECTING
                || state == SRTS_OPENED || state == SRTS_INIT;
        }
        if (!pending) {
            set_last_error(SRT_ECONNSETUP);
            return SRT_ERROR;
        }
        if (ReadinessSignal::Clock::now() >= deadline) {
            set_last_error(SRT_ENOSERVER);
            return SRT_ERROR;
        }
        if (!observer.has_value()) {
            observer.emplace();
            if (auto record = GroupRegistry::instance().find(group);
                record != nullptr && record->readiness_source != nullptr) {
                group_watch.emplace(*observer, group, false);
                (void)group_watch->bind(record->readiness_source);
            }
            continue;
        }
        observer->wait_until(observed, deadline);
    }
}

int srt_connect_group(
    SRTSOCKET group, SRT_SOCKGROUPCONFIG endpoints[], int endpoint_count)
{
    return connect_group_impl(group, endpoints, nullptr, endpoint_count);
}

int robotweax_srt_connect_group_acquire(SRTSOCKET group,
    SRT_SOCKGROUPCONFIG endpoints[], UDPSOCKET native_sockets[],
    int endpoint_count)
{
    if (!stateful_api_available())
        return SRT_ERROR;
    if (native_sockets == nullptr) {
        robotweax::srt::compat::set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    return connect_group_impl(group, endpoints, native_sockets, endpoint_count);
}

} // extern "C"
