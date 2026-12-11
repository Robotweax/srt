#include "compat/group_receive_retention.hpp"
#include "compat/group_registry.hpp"
#include "compat/process_owned.hpp"
#include "compat/random_identity.hpp"
#include "compat/group_send_coordinator.hpp"
#include "compat/message_io.hpp"
#include "compat/runtime_scheduler_service.hpp"

#include "compat/error_state.hpp"
#include "compat/readiness.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "robotweax/srt/sequence.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <new>
#include <span>

namespace robotweax::srt::compat {
namespace {

[[nodiscard]] SRT_SOCKSTATUS aggregate_state(
    const GroupRecord& group) noexcept
{
    if (group.closed) {
        return SRTS_CLOSED;
    }

    SRT_SOCKSTATUS pending = SRTS_NONEXIST;
    for (const auto& member : group.members) {
        if (member.public_data.sockstate == SRTS_CONNECTED) {
            return SRTS_CONNECTED;
        }
        if (pending == SRTS_NONEXIST
            && member.public_data.sockstate != SRTS_BROKEN
            && member.public_data.sockstate != SRTS_CLOSING
            && member.public_data.sockstate != SRTS_CLOSED
            && member.public_data.sockstate != SRTS_NONEXIST) {
            pending = member.public_data.sockstate;
        }
    }
    if (pending == SRTS_NONEXIST && group.category == GroupCategory::dispatch
        && group.dispatch != nullptr && group.dispatch->sender
        && group.opened) {
        // A dispatch sender keeps transmitting between receivers: "join at
        // any time" requires the group to outlive its last member. This is
        // the defining difference from bonding, where no member means no
        // peer.
        return SRTS_CONNECTED;
    }
    // This is the observable v1.5.7 result for a newly created empty group.
    return pending == SRTS_NONEXIST ? SRTS_BROKEN : pending;
}

[[nodiscard]] SRT_MEMBERSTATUS group_member_status(
    SRT_SOCKSTATUS state) noexcept
{
    switch (state) {
    case SRTS_CONNECTED:
        return SRT_GST_IDLE;
    case SRTS_BROKEN:
    case SRTS_CLOSING:
    case SRTS_CLOSED:
    case SRTS_NONEXIST:
        return SRT_GST_BROKEN;
    default:
        return SRT_GST_PENDING;
    }
}

[[nodiscard]] constexpr bool terminal_member_state(
    SRT_SOCKSTATUS state) noexcept
{
    return state == SRTS_BROKEN || state == SRTS_CLOSING
        || state == SRTS_CLOSED || state == SRTS_NONEXIST;
}

// Callers hold group.mutex. Erasure keeps insertion order; successful append
// tracks whether generation wrap invalidated the binary-search invariant.
[[nodiscard]] auto find_member(
    GroupRecord& group, SRTSOCKET socket, std::uint64_t generation) noexcept
{
    if (!group.member_generations_ordered) {
        return std::find_if(group.members.begin(), group.members.end(),
            [socket, generation](const auto& member) {
                return member.generation == generation
                    && member.public_data.id == socket;
            });
    }
    const auto member =
        std::lower_bound(group.members.begin(), group.members.end(), generation,
            [](const auto& candidate, std::uint64_t sought) {
                return candidate.generation < sought;
            });
    return member != group.members.end() && member->generation == generation
            && member->public_data.id == socket
        ? member
        : group.members.end();
}

// Refresh outside the group lock: state publication takes the socket lock
// first, then updates the generation-checked group snapshot.
void refresh_member_states(const std::shared_ptr<GroupRecord>& record) noexcept
{
    std::array<SRTSOCKET, 16> inline_sockets {};
    std::vector<SRTSOCKET> overflow;
    std::span<const SRTSOCKET> sockets;
    try {
        {
            std::lock_guard lock(record->mutex);
            if (record->members.size() <= inline_sockets.size()) {
                std::transform(record->members.begin(), record->members.end(),
                    inline_sockets.begin(), [](const auto& member) {
                        return member.public_data.id;
                    });
                sockets =
                    std::span {inline_sockets}.first(record->members.size());
            } else {
                overflow.reserve(record->members.size());
                for (const auto& member : record->members) {
                    overflow.push_back(member.public_data.id);
                }
                sockets = overflow;
            }
        }
        for (const auto socket : sockets) {
            (void)SocketRegistry::instance().state(socket);
        }
    } catch (const std::bad_alloc&) {
        // Keep the last published snapshot if allocation is unavailable.
    }
    GroupRegistry::refresh_coordinated_members(record);
}

void advance_version(std::uint64_t& version) noexcept
{
    ++version;
    if (version == 0U) {
        version = 1U;
    }
}

} // namespace

bool is_group_handle(SRTSOCKET handle) noexcept
{
    return handle >= 0 && (handle & SRTGROUP_MASK) != 0;
}

GroupRegistry& GroupRegistry::instance() noexcept
{
    return ProcessOwned<GroupRegistry>::get();
}

namespace {

// Group handles carry SRTGROUP_MASK on top of a permuted base. The permutation
// never repeats a base; the lookup only guards the registry invariant.
[[nodiscard]] SRTSOCKET next_group_handle(
    const std::unordered_map<SRTSOCKET, std::shared_ptr<GroupRecord>>& groups,
    std::uint32_t& index) noexcept
{
    for (;;) {
        const SRTSOCKET base = next_registry_handle(HandleSpace::group, index);
        if (base == SRT_INVALID_SOCK) {
            return SRT_INVALID_SOCK;
        }
        const SRTSOCKET candidate = base | SRTGROUP_MASK;
        if (groups.find(candidate) == groups.end()) {
            return candidate;
        }
    }
}

} // namespace

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
int32_t GroupRegistry::reserve_live_member(SRTSOCKET listener,
    ag1::PreparedMember::Snapshot snapshot, const SRT_SOCKGROUPDATA& row,
    std::uint32_t initial_sequence, std::uint32_t receive_capacity_packets,
    const PublicSocketOptions& options,
    ag1::PreparedMember::Clock::time_point expiry,
    ag1::PreparedMember::RetireSocket retire,
    std::shared_ptr<ag1::PreparedMember>& member) noexcept
{
    if (snapshot.slot > 1
        || (snapshot.operation != 1 && snapshot.operation != 2))
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    std::lock_guard lock(mutex_);
    if (clearing_)
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;

    const auto matches_channel = [&](const auto& entry) {
        const auto& group = entry.second;
        return group.listener == listener
            && group.binding.caller_group_id == snapshot.caller_group_id
            && group.binding.listener_group_id == snapshot.listener_group_id
            && std::ranges::equal(group.binding.context, snapshot.context);
    };
    const auto group = std::ranges::find_if(live_groups_, matches_channel);
    if (snapshot.operation == 2) {
        if (group == live_groups_.end() || group->second.closing
            || group->second.retiring_incumbent_slot
            || !std::ranges::equal(
                group->second.binding.incarnation, snapshot.incarnation)
            || !std::ranges::equal(group->second.binding.verified_key_id,
                snapshot.verified_key_id))
            return ROBOTWEAX_SRT_PRIVATE_AG1_STALE;
        auto& receive = *group->second.receive;
        std::lock_guard group_lock(receive.mutex);
        auto& slot = receive.live_ag1_slots[snapshot.slot];
        if (slot.member
            || receive.live_generations_locked()[1 - snapshot.slot] == 0)
            return ROBOTWEAX_SRT_PRIVATE_AG1_STALE;
        const std::int32_t maximum_join_sequence_distance =
            static_cast<std::int32_t>(std::clamp<std::uint32_t>(
                receive.live_ag1_receive_capacity_packets, 1U, 0x3fff'ffffU));
        const std::int32_t sequence_distance =
            SequenceNumber {initial_sequence}.distance_from(
                SequenceNumber {receive.next_receive_sequence});
        if (sequence_distance < -maximum_join_sequence_distance
            || sequence_distance > maximum_join_sequence_distance)
            return ROBOTWEAX_SRT_PRIVATE_AG1_STALE;
        snapshot.listener_group_socket = receive.handle;
        snapshot.group_generation = receive.generation;
        member = ag1::PreparedMember::prepare(snapshot, expiry, retire);
        if (!member)
            return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
        slot = {.member = member, .row = row};
        return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
    }

    if (group != live_groups_.end())
        return ROBOTWEAX_SRT_PRIVATE_AG1_STALE;
    snapshot.listener_group_socket =
        next_group_handle(groups_, next_group_index_);
    if (snapshot.listener_group_socket == SRT_INVALID_SOCK
        || next_generation_ == 0)
        return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
    snapshot.group_generation = next_generation_++;
    auto prepared = ag1::PreparedMember::prepare(snapshot, expiry, retire);
    if (!prepared)
        return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
    try {
        auto receive = std::make_shared<GroupRecord>();
        receive->live_ag1_receive = true;
        receive->live_ag1_receive_capacity_packets = std::clamp<std::uint32_t>(
            receive_capacity_packets, 1U, 0x3fff'ffffU);
        receive->type = SRT_GTYPE_BACKUP;
        receive->handle = snapshot.listener_group_socket;
        receive->generation = snapshot.group_generation;
        receive->initial_sequence = initial_sequence;
        receive->next_send_sequence = initial_sequence;
        receive->atomic_next_send_sequence.store(
            initial_sequence, std::memory_order_release);
        receive->next_receive_sequence = initial_sequence;
        receive->receive_sequence_initialized = true;
        receive->opened = true;
        receive->receive_synchronous = options.receive_synchronous;
        receive->receive_timeout_milliseconds =
            options.receive_timeout_milliseconds;
        receive->live_ag1_slots[snapshot.slot] = {
            .member = prepared, .row = row};
        receive->statistics.activated = true;
        receive->statistics.start_microseconds =
            group_statistics_now_microseconds();
        receive->statistics.interval_start_microseconds =
            receive->statistics.start_microseconds;
        live_groups_.emplace(snapshot.listener_group_socket,
            LiveGroup {.listener = listener,
                .receive = std::move(receive),
                .binding = snapshot});
    } catch (...) {
        return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
    }
    member = std::move(prepared);
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

std::shared_ptr<GroupRecord> GroupRegistry::find_live_receive_group(
    SRTSOCKET group) noexcept
{
    std::shared_ptr<GroupRecord> receive;
    {
        std::lock_guard lock(mutex_);
        const auto found = live_groups_.find(group);
        if (found == live_groups_.end())
            return {};
        receive = found->second.receive;
    }
    std::lock_guard lock(receive->mutex);
    const auto visible = receive->live_generations_locked();
    return !receive->closed && (visible[0] || visible[1]) ? receive : nullptr;
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
bool GroupRegistry::align_pending_live_member_for_testing(
    const ag1::PreparedMember::Snapshot& snapshot, std::uint32_t wire_sequence,
    std::uint32_t& applied_sequence, bool& seeded) noexcept
{
    std::lock_guard lock(mutex_);
    const auto found = live_groups_.find(snapshot.listener_group_socket);
    if (found == live_groups_.end())
        return false;
    auto& receive = *found->second.receive;
    std::lock_guard group_lock(receive.mutex);
    seeded = !receive.receive_sequence_initialized;
    if (seeded) {
        receive.next_receive_sequence = wire_sequence;
        receive.receive_sequence_initialized = true;
    }
    applied_sequence = receive.next_receive_sequence;
    return true;
}
#endif

std::shared_ptr<ReadinessSource> GroupRegistry::staged_live_readiness(
    const ag1::PreparedMember::Snapshot& snapshot) noexcept
{
    std::lock_guard lock(mutex_);
    const auto found = live_groups_.find(snapshot.listener_group_socket);
    if (found == live_groups_.end())
        return {};
    const auto& receive = *found->second.receive;
    std::lock_guard group_lock(receive.mutex);
    const auto& member = receive.live_ag1_slots[snapshot.slot].member;
    if (!member || receive.generation != snapshot.group_generation
        || member->reservation().member_generation
            != snapshot.member_generation)
        return {};
    return receive.readiness_source;
}

std::optional<GroupRegistry::LiveGroupView> GroupRegistry::live_group_view(
    SRTSOCKET group) noexcept
{
    const auto receive = find_live_receive_group(group);
    if (!receive)
        return std::nullopt;
    std::lock_guard lock(receive->mutex);
    const auto generations = receive->live_generations_locked();
    LiveGroupView view;
    for (std::size_t index = 0; index < generations.size(); ++index) {
        if (generations[index])
            view.members[view.size++] = receive->live_ag1_slots[index].row;
    }
    if (view.size == 0 || receive->closed)
        return std::nullopt;
    view.send_sequence = receive->next_send_sequence;
    view.receive_sequence = receive->next_receive_sequence;
    return view;
}

void GroupRegistry::remove_live_member(
    const ag1::PreparedMember::Snapshot& snapshot) noexcept
{
    if (snapshot.slot > 1)
        return;
    std::unique_lock lock(mutex_);
    auto found = live_groups_.find(snapshot.listener_group_socket);
    if (found == live_groups_.end())
        return;
    const auto receive = found->second.receive;
    std::unique_lock group_lock(receive->mutex);
    auto& slots = receive->live_ag1_slots;
    const auto retiring = slots[snapshot.slot].member;
    if (!retiring || receive->generation != snapshot.group_generation
        || retiring->reservation().member_generation
            != snapshot.member_generation)
        return;
    const auto& sibling = slots[1 - snapshot.slot].member;
    std::shared_ptr<ag1::PreparedMember> joining;
    if (retiring->published_generation() != 0 && sibling
        && sibling->published_generation() == 0) {
        // Keep the incumbent visible until the joining handle is resolved.
        found->second.retiring_incumbent_slot = snapshot.slot;
        joining = sibling;
        group_lock.unlock();
        lock.unlock();
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (before_join_cancel_for_testing_)
            before_join_cancel_for_testing_(before_join_cancel_context_);
#endif
        (void)joining->cancel();
        lock.lock();
        found = live_groups_.find(snapshot.listener_group_socket);
        if (found != live_groups_.end() && found->second.receive == receive)
            group_lock.lock();
    }

    bool was_published = false;
    // Another removal may have advanced this slot while we cancelled its
    // sibling. Only commit the removal for the original group and owner.
    if (group_lock.owns_lock() && slots[snapshot.slot].member == retiring) {
        was_published = retiring->published_generation() != 0;
        found->second.was_published |= was_published;
        slots[snapshot.slot] = {};
        if (found->second.retiring_incumbent_slot == snapshot.slot)
            found->second.retiring_incumbent_slot.reset();
        if (!slots[0].member && !slots[1].member) {
            receive->closed = true;
            // A private unpublished handle must leave no observable tombstone.
            if (found->second.was_published)
                closed_handles_.remember(receive->handle);
            live_groups_.erase(found);
        }
    }
    if (group_lock.owns_lock())
        group_lock.unlock();
    lock.unlock();
    if (was_published)
        ReadinessSignal::notify(*receive->readiness_source);
    if (joining)
        joining->retire_socket();
}

bool GroupRegistry::close_live_group(SRTSOCKET group) noexcept
{
    std::array<std::shared_ptr<ag1::PreparedMember>, 2> members;
    {
        std::lock_guard lock(mutex_);
        const auto found = live_groups_.find(group);
        if (found == live_groups_.end())
            return false;
        auto& record = found->second;
        const auto& receive = *record.receive;
        std::lock_guard group_lock(receive.mutex);
        const auto generations = receive.live_generations_locked();
        if (record.closing || (!generations[0] && !generations[1]))
            return true;
        record.closing = true;
        for (std::size_t index = 0; index < members.size(); ++index)
            members[index] = receive.live_ag1_slots[index].member;
    }
    for (const auto& member : members) {
        if (member)
            (void)member->cancel();
    }
    for (const auto& member : members) {
        if (member)
            SocketRegistry::instance().close_failed(
                member->reservation().member_socket);
    }
    return true;
}

template <typename Row, typename Convert>
int copy_live_group_rows(const GroupRegistry::LiveGroupView& view, Row* output,
    std::size_t& count, Convert convert) noexcept
{
    const auto capacity = count;
    count = view.size;
    if (!output)
        return 0;
    if (capacity < count) {
        set_last_error(SRT_ELARGEMSG);
        return SRT_ERROR;
    }
    std::transform(
        view.members.begin(), view.members.begin() + count, output, convert);
    return static_cast<int>(count);
}
#endif

SRTSOCKET GroupRegistry::create(SRT_GROUP_TYPE type) noexcept
{
    if (!creatable_group_type(type)) {
        return SRT_INVALID_SOCK;
    }

    try {
        auto record = std::make_shared<GroupRecord>();
        record->category = group_category_of(type);
        if (record->category == GroupCategory::dispatch) {
            record->dispatch = std::make_unique<DispatchGroupState>();
        }
        (void)record->member_native_options.set(
            SocketOption::maximum_payload_size, SRT_LIVE_DEF_PLSIZE);
        std::lock_guard lock(mutex_);
        if (clearing_ || process_state_retiring()) {
            return SRT_INVALID_SOCK;
        }

        const auto initial_sequence = random_initial_sequence();
        if (!initial_sequence) {
            return SRT_INVALID_SOCK;
        }
        const SRTSOCKET candidate =
            next_group_handle(groups_, next_group_index_);
        if (candidate == SRT_INVALID_SOCK) {
            return SRT_INVALID_SOCK;
        }
        record->handle = candidate;
        record->type = type;
        record->generation = next_generation_++;
        record->initial_sequence = *initial_sequence;
        record->next_send_sequence = record->initial_sequence;
        record->atomic_next_send_sequence.store(
            record->initial_sequence, std::memory_order_release);
        record->replay_acknowledged_sequence = record->initial_sequence;
        record->next_receive_sequence = record->initial_sequence;
        if (next_generation_ == 0) {
            next_generation_ = 1;
        }
        groups_.emplace(candidate, std::move(record));
        return candidate;
    } catch (const std::bad_alloc&) {
        return SRT_INVALID_SOCK;
    } catch (...) {
        return SRT_INVALID_SOCK;
    }
}

std::uint64_t group_statistics_now_microseconds() noexcept
{
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

ROBOTWEAX_SRT_GROUP_SEND_STATE_V1 group_send_state_snapshot(
    const GroupRecord& group, std::uint64_t now_microseconds) noexcept
{
    ROBOTWEAX_SRT_GROUP_SEND_STATE_V1 result {};
    result.struct_size = sizeof(result);
    result.abi_version = ROBOTWEAX_SRT_GROUP_SEND_STATE_VERSION;
    result.state = group.active_send_member == SRT_INVALID_SOCK
        ? ROBOTWEAX_SRT_GROUP_SEND_UNSELECTED
        : ROBOTWEAX_SRT_GROUP_SEND_SELECTED;
    result.active_member = group.active_send_member;
    result.probe_member = group.probe_send_member;
    result.group_generation = group.generation;
    result.active_generation = group.active_send_generation;
    result.probe_generation = group.probe_send_generation;
    result.authority_revision = group.send_authority_revision;
    const auto age = [now_microseconds](std::uint64_t since) {
        return now_microseconds >= since ? now_microseconds - since : 0;
    };
    result.active_age_microseconds =
        group.active_send_member == SRT_INVALID_SOCK
        ? ROBOTWEAX_SRT_GROUP_SEND_AGE_UNAVAILABLE
        : age(group.active_send_observed_since_microseconds);
    result.probe_age_microseconds = group.probe_send_member == SRT_INVALID_SOCK
        ? ROBOTWEAX_SRT_GROUP_SEND_AGE_UNAVAILABLE
        : age(group.probe_send_observed_since_microseconds);
    return result;
}

// Callers hold group.mutex.
void GroupRegistry::note_group_sent(
    GroupRecord& group, std::uint64_t payload_bytes) noexcept
{
    group.statistics.total.sent_unique.add(1U, payload_bytes);
    group.statistics.interval.sent_unique.add(1U, payload_bytes);
}

void GroupRegistry::note_group_received(GroupRecord& group,
    std::uint64_t packets, std::uint64_t payload_bytes) noexcept
{
    group.statistics.total.received_unique.add(packets, payload_bytes);
    group.statistics.interval.received_unique.add(packets, payload_bytes);
    if (packets != 0U) {
        const auto sample = payload_bytes / packets;
        if (!group.statistics.received_payload_sample) {
            group.statistics.average_received_payload_bytes = sample;
            group.statistics.received_payload_sample = true;
        } else {
            group.statistics.average_received_payload_bytes =
                (3U * group.statistics.average_received_payload_bytes + sample)
                / 4U;
        }
    }
}

void GroupRegistry::note_group_dropped(
    GroupRecord& group, std::uint64_t packets) noexcept
{
    const std::uint64_t average = group.statistics.received_payload_sample
        ? group.statistics.average_received_payload_bytes
        : static_cast<std::uint64_t>(SRT_LIVE_DEF_PLSIZE);
    group.statistics.total.receiver_dropped.add(packets, packets * average);
    group.statistics.interval.receiver_dropped.add(packets, packets * average);
}

namespace {

// Folds the part of `total` not yet in `folded` into both group counters.
void fold_retransmitted(GroupStatistics& statistics, PacketByteCounter& folded,
    const PacketByteCounter& total) noexcept
{
    if (total.packets <= folded.packets) {
        return;
    }
    const std::uint64_t packets = total.packets - folded.packets;
    const std::uint64_t bytes = total.payload_bytes >= folded.payload_bytes
        ? total.payload_bytes - folded.payload_bytes
        : 0U;
    statistics.total.sent_retransmitted.add(packets, bytes);
    statistics.interval.sent_retransmitted.add(packets, bytes);
    folded = total;
}

} // namespace

void GroupRegistry::note_member_retransmitted(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation, const PacketByteCounter& total) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    std::lock_guard lock(record->mutex);
    if (record->closed || record->generation != group_generation) {
        return;
    }
    const auto member = find_member(*record, socket, member_generation);
    if (member != record->members.end()) {
        fold_retransmitted(
            record->statistics, member->retransmitted_folded, total);
    }
}

void GroupRegistry::note_retired_member_retransmitted(
    RetiredGroupMemberStatistics& retirement,
    const PacketByteCounter& total) noexcept
{
    auto owned = std::exchange(retirement, {});
    const auto record = find(owned.group);
    if (record == nullptr)
        return;
    std::lock_guard lock(record->mutex);
    if (record->closed || record->generation != owned.group_generation)
        return;
    fold_retransmitted(record->statistics, owned.folded, total);
}

int GroupRegistry::trace_statistics(
    SRTSOCKET group, SRT_TRACEBSTATS& output, bool clear_interval) noexcept
{
    const auto record = find_receive_group(group);
    if (record == nullptr) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    // Read member counters without the group lock: a member runtime takes
    // its own locks, and no member operation may run under GroupRecord::mutex.
    std::vector<std::pair<SRTSOCKET, std::uint64_t>> members;
    try {
        std::lock_guard lock(record->mutex);
        members.reserve(record->members.size());
        for (const auto& member : record->members)
            members.emplace_back(member.public_data.id, member.generation);
    } catch (...) {
        set_last_error(SRT_ENOBUF);
        return SRT_ERROR;
    }
    for (const auto& [handle, member_generation] : members) {
        const auto socket = SocketRegistry::instance().find(handle);
        if (socket == nullptr) {
            continue;
        }
        std::shared_ptr<ConnectionRuntime> runtime;
        std::uint64_t group_generation = 0;
        {
            std::lock_guard lock(socket->mutex);
            runtime = socket->runtime;
            group_generation = socket->group_generation;
        }
        if (runtime != nullptr) {
            note_member_retransmitted(group, group_generation, handle,
                member_generation,
                runtime->statistics(false, false).total.sent_retransmitted);
        }
    }
    RuntimeStatisticsSnapshot snapshot;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed) {
            set_last_error(SRT_EINVSOCK);
            return SRT_ERROR;
        }
        if (!record->statistics.activated) {
            set_last_error(SRT_ENOCONN);
            return SRT_ERROR;
        }
        const auto now = group_statistics_now_microseconds();
        auto& statistics = record->statistics;
        snapshot.timestamp_milliseconds =
            (now - statistics.start_microseconds) / 1'000U;
        snapshot.interval_microseconds =
            now - statistics.interval_start_microseconds;
        snapshot.total = statistics.total;
        snapshot.interval = statistics.interval;
        if (clear_interval) {
            statistics.interval = {};
            statistics.interval_start_microseconds = now;
        }
    }
    populate_trace_statistics(snapshot, output);
    return 0;
}

std::shared_ptr<GroupRecord> GroupRegistry::find(SRTSOCKET group) noexcept
{
    if (!is_group_handle(group)) {
        return nullptr;
    }
    std::lock_guard lock(mutex_);
    const auto entry = groups_.find(group);
    return entry == groups_.end() ? nullptr : entry->second;
}

std::shared_ptr<GroupRecord> GroupRegistry::find_receive_group(
    SRTSOCKET group) noexcept
{
    auto record = find(group);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (!record && is_group_handle(group))
        record = find_live_receive_group(group);
#endif
    return record;
}

SRT_SOCKSTATUS GroupRegistry::state(SRTSOCKET group) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (find_live_receive_group(group))
        return SRTS_CONNECTED;
#endif
    std::shared_ptr<GroupRecord> record;
    {
        std::lock_guard lock(mutex_);
        const auto entry = groups_.find(group);
        if (entry == groups_.end()) {
            return closed_handles_.contains(group) ? SRTS_CLOSED
                                                   : SRTS_NONEXIST;
        }
        record = entry->second;
    }
    refresh_member_states(record);
    std::shared_ptr<GroupSendCoordinator> coordinator;
    {
        std::lock_guard lock(record->mutex);
        if (record->dispatch)
            coordinator = record->dispatch->coordinator;
    }
    if (coordinator) {
        const auto state = coordinator->snapshot();
        if (state.closed)
            return SRTS_CLOSED;
        if (state.failed)
            return SRTS_BROKEN;
    }
    std::lock_guard lock(record->mutex);
    return aggregate_state(*record);
}

int GroupRegistry::data(
    SRTSOCKET group, SRT_SOCKGROUPDATA* output,
    std::size_t* inout_size) noexcept
{
    if (inout_size == nullptr || !is_group_handle(group)) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (const auto view = live_group_view(group)) {
        return copy_live_group_rows(
            *view, output, *inout_size, [](const SRT_SOCKGROUPDATA& row) {
                return row;
            });
    }
#endif
    const auto record = find(group);
    if (record == nullptr) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }

    refresh_member_states(record);
    std::lock_guard lock(record->mutex);
    if (record->closed) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    const std::size_t capacity = *inout_size;
    std::size_t visible_count = 0;
    for (const auto& member : record->members) {
        if (!member.deferred_pending)
            ++visible_count;
    }
    *inout_size = visible_count;
    if (output == nullptr) {
        return 0;
    }
    if (capacity < visible_count) {
        set_last_error(SRT_ELARGEMSG);
        return SRT_ERROR;
    }
    std::size_t written = 0;
    for (const auto& member : record->members) {
        if (!member.deferred_pending) {
            output[written++] = member.public_data;
        }
    }
    return static_cast<int>(written);
}

int GroupRegistry::path_data(SRTSOCKET group,
    ROBOTWEAX_SRT_GROUP_PATHDATA_V1* output, std::size_t* inout_size) noexcept
{
    if (inout_size == nullptr || !is_group_handle(group)) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (const auto view = live_group_view(group)) {
        return copy_live_group_rows(
            *view, output, *inout_size, [](const SRT_SOCKGROUPDATA& row) {
                ROBOTWEAX_SRT_GROUP_PATHDATA_V1 path {};
                path.member_id = row.id;
                return path;
            });
    }
#endif
    const auto record = find(group);
    if (record == nullptr) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    std::lock_guard lock(record->mutex);
    if (record->closed) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    const auto capacity = *inout_size;
    std::size_t visible_count = 0;
    for (const auto& member : record->members) {
        if (!member.deferred_pending)
            ++visible_count;
    }
    *inout_size = visible_count;
    if (output == nullptr)
        return 0;
    if (capacity < visible_count) {
        set_last_error(SRT_ELARGEMSG);
        return SRT_ERROR;
    }
    std::size_t written = 0;
    for (const auto& member : record->members) {
        if (!member.deferred_pending) {
            output[written++] = member.path_data;
        }
    }
    return static_cast<int>(written);
}

bool GroupRegistry::describe_connect(
    SRTSOCKET group, ConnectDescription& output) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return false;
    }
    std::unique_lock lock(record->mutex);
    using Path = std::pair<SRTSOCKET, std::uint64_t>;
    const auto active_path = [&] {
        return Path {
            record->active_send_member, record->active_send_generation};
    };
    const auto probe_path = [&] {
        return Path {record->probe_send_member, record->probe_send_generation};
    };
    const Path active = active_path();
    const Path probe = probe_path();
    std::optional<ValidatedPeerAck> active_ack;
    std::optional<ValidatedPeerAck> probe_ack;
    if (!record->closed && record->type == SRT_GTYPE_BACKUP
        && record->replay_first_sequence && active.first != SRT_INVALID_SOCK) {
        const auto group_generation = record->generation;
        lock.unlock();
        const auto member_ack =
            [&](Path path) -> std::optional<ValidatedPeerAck> {
            const auto socket = SocketRegistry::instance().find(path.first);
            if (!socket)
                return std::nullopt;
            std::shared_ptr<ConnectionRuntime> runtime;
            {
                std::lock_guard socket_lock(socket->mutex);
                if (socket->group_id != group
                    || socket->group_generation != group_generation
                    || socket->member_generation != path.second)
                    return std::nullopt;
                runtime = socket->runtime;
            }
            return runtime ? std::optional {runtime->response_health().peer_ack}
                           : std::nullopt;
        };
        active_ack = member_ack(active);
        if (probe.first != SRT_INVALID_SOCK)
            probe_ack = member_ack(probe);
        lock.lock();
    }
    if (record->closed) {
        return false;
    }
    output.type = record->type;
    output.generation = record->generation;
    // A member added after payload transmission must join at the group's
    // current logical sequence, not replay the creation-time ISN. For Backup
    // groups with buffered unacknowledged replay history, join at the oldest
    // replayable unacknowledged sequence so a cold replacement can recover
    // in-flight packets still within the latency window.
    output.initial_sequence = record->next_send_sequence;
    output.initial_group_position = record->next_send_position;
    output.starts_backup_replay = false;
    if (record->type == SRT_GTYPE_BACKUP
        && record->replay_first_sequence.has_value()) {
        const SequenceNumber first {*record->replay_first_sequence};
        auto acknowledged = record->backup_replay_boundary();
        // Sample without the group mutex. Use the same common ACK boundary
        // as the send path once the authority and probe identities revalidate.
        if (active_ack && active_path() == active && probe_path() == probe
            && (probe.first == SRT_INVALID_SOCK || probe_ack)) {
            auto progress = active_ack->progress_from(acknowledged);
            if (probe_ack)
                progress =
                    std::min(progress, probe_ack->progress_from(acknowledged));
            if (progress > 0)
                acknowledged =
                    acknowledged.advanced(static_cast<std::uint32_t>(progress));
        }
        const SequenceNumber next {record->next_send_sequence};
        const SequenceNumber replay_start =
            first.distance_from(acknowledged) >= 0 ? first : acknowledged;
        const std::int32_t replay_lag = next.distance_from(replay_start);
        if (replay_lag > 0) {
            output.initial_sequence = replay_start.value();
            output.initial_group_position =
                static_cast<std::uint64_t>(replay_lag)
                    <= record->next_send_position
                ? record->next_send_position
                    - static_cast<std::uint64_t>(replay_lag)
                : 0U;
            output.starts_backup_replay = true;
        }
    }
    output.connect_callback = record->connect_callback;
    output.connect_callback_opaque = record->connect_callback_opaque;
    output.block_until_connected =
        !record->opened && record->receive_synchronous;
    output.ip_time_to_live = record->ip_time_to_live;
    output.ip_type_of_service = record->ip_type_of_service;
    output.ip_type_of_service_explicit = record->ip_type_of_service_explicit;
    output.drift_tracer = record->drift_tracer;
    output.minimum_input_bandwidth_bytes_per_second =
        record->minimum_input_bandwidth_bytes_per_second;
    output.minimum_peer_srt_version = record->minimum_peer_srt_version;
    output.peer_idle_timeout_milliseconds =
        record->peer_idle_timeout_milliseconds;
    output.member_native_options = record->member_native_options;
    output.member_public_options = record->member_public_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    output.hybrid_startup_options = record->hybrid_startup_options;
#endif
    return true;
}

int GroupRegistry::set_connect_callback(
    SRTSOCKET group, srt_connect_callback_fn* callback, void* opaque) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    std::lock_guard lock(record->mutex);
    if (record->closed) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    record->connect_callback = callback;
    record->connect_callback_opaque =
        callback == nullptr ? nullptr : opaque;
    return 0;
}

int GroupRegistry::get_io_option(
    SRTSOCKET group, SRT_SOCKOPT option, void* value, int* value_size) noexcept
{
    if (value == nullptr || value_size == nullptr || *value_size < 0) {
        set_last_error(SRT_EINVPARAM);
        return SRT_ERROR;
    }
    const auto record = find(group);
    if (record == nullptr) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    if (option == SRTO_ROBOTWEAX_NPD_POLICY
        || option == SRTO_ROBOTWEAX_NPD_STATS
        || option == SRTO_ROBOTWEAX_DONTFRAG
        || option == SRTO_ROBOTWEAX_PMTU_STATS) {
        set_last_error(SRT_EINVOP);
        return SRT_ERROR;
    }
    if (option == SRTO_STATE) {
        bool coordinated = false;
        {
            std::lock_guard lock(record->mutex);
            if (record->closed) {
                set_last_error(SRT_EINVSOCK);
                return SRT_ERROR;
            }
            coordinated = record->dispatch && record->dispatch->coordinator;
        }
        if (coordinated) {
            if (*value_size < static_cast<int>(sizeof(std::int32_t))) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            const auto current = static_cast<std::int32_t>(state(group));
            std::memcpy(value, &current, sizeof(current));
            *value_size = sizeof(current);
            return 0;
        }
    }
    if (option == SRTO_ROBOTWEAX_ACP1_ACTIVE) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        std::vector<SRTSOCKET> handles;
        bool required = false;
        {
            std::lock_guard lock(record->mutex);
            if (record->closed) {
                set_last_error(SRT_EINVSOCK);
                return SRT_ERROR;
            }
            required = record->member_native_options.experimental_acp1()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                || record->member_native_options
                       .peer_authentication_acp1_controls()
                || record->group_bound_peer_auth
#endif
                ;
            try {
                for (const auto& member : record->members)
                    handles.push_back(member.public_data.id);
            } catch (...) {
                set_last_error(SRT_ENOBUF);
                return SRT_ERROR;
            }
        }
        bool active = false;
        for (const auto handle : handles) {
            const auto member = SocketRegistry::instance().find(handle);
            if (!member)
                continue;
            {
                std::lock_guard lock(member->mutex);
                if (member->state != SRTS_CONNECTED)
                    continue;
            }
            bool protected_member = false;
            int size = sizeof(protected_member);
            if (get_socket_option(
                    handle, *member, option, &protected_member, &size)
                    == SRT_ERROR
                || !protected_member) {
                required = false;
                break;
            }
            active = true;
        }
        active = active && required;
        if (*value_size < static_cast<int>(sizeof(active))) {
            set_last_error(SRT_EINVPARAM);
            return SRT_ERROR;
        }
        std::memcpy(value, &active, sizeof(active));
        *value_size = sizeof(active);
        return 0;
#else
        set_last_error(SRT_EINVOP);
        return SRT_ERROR;
#endif
    }
    if (option == SRTO_ROBOTWEAX_PEERAUTH_PEER) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        std::array<std::byte, 64> peer_key {};
        bool known = false;
        {
            std::lock_guard lock(record->mutex);
            if (record->closed) {
                set_last_error(SRT_EINVSOCK);
                return SRT_ERROR;
            }
            known = record->peer_auth_peer_known && record->opened;
            if (known)
                peer_key = record->peer_auth_peer;
        }
        if (!known) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        if (*value_size < static_cast<int>(peer_key.size())) {
            set_last_error(SRT_EINVPARAM);
            return SRT_ERROR;
        }
        std::memcpy(value, peer_key.data(), peer_key.size());
        *value_size = static_cast<int>(peer_key.size());
        return 0;
#else
        set_last_error(SRT_EINVOP);
        return SRT_ERROR;
#endif
    }
    if (option == SRTO_STATE)
        refresh_member_states(record);
    SocketRecord configured {SocketRecord::Purpose::option_template};
    SRTSOCKET first_member_handle = SRT_INVALID_SOCK;
    const bool group_owned = option == SRTO_SNDSYN || option == SRTO_RCVSYN
        || option == SRTO_SNDTIMEO || option == SRTO_RCVTIMEO
        || option == SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED
        || option == SRTO_ROBOTWEAX_STANDBYRTT_POLICY
        || option == SRTO_ROBOTWEAX_PATHID_REQUIRED
        || option == SRTO_ROBOTWEAX_PATHID_POLICY
        || option == SRTO_ROBOTWEAX_ACP1_REQUIRED
        || option == SRTO_ROBOTWEAX_PEERAUTH_POLICY
        || option == SRTO_ROBOTWEAX_PEERAUTH_TRUSTED
        || option == SRTO_ROBOTWEAX_PEERAUTH_MODE
        || option == SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1
        || option == SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT;
    if (option == SRTO_ROBOTWEAX_MCAST_STATS) {
        ROBOTWEAX_SRT_MCAST_STATS_V1 stats {};
        SRTSOCKET receiver_member = SRT_INVALID_SOCK;
        {
            std::lock_guard lock(record->mutex);
            if (record->closed) {
                set_last_error(SRT_EINVSOCK);
                return SRT_ERROR;
            }
            if (record->dispatch == nullptr) {
                set_last_error(SRT_EINVOP);
                return SRT_ERROR;
            }
            if (value == nullptr
                || *value_size < static_cast<int>(sizeof(stats))) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            stats.abi_version = ROBOTWEAX_SRT_MCAST_STATS_VERSION;
            for (const auto& member : record->members) {
                if (member.public_data.sockstate == SRTS_CONNECTED) {
                    ++stats.member_count;
                }
            }
            if (record->dispatch->sender
                && record->dispatch->transmit != nullptr) {
                const auto& transmit = *record->dispatch->transmit;
                stats.mcast_pkt_sent = transmit.multicast_packets();
                stats.mcast_byte_sent = transmit.multicast_bytes();
                stats.mcast_pkt_rexmit = transmit.multicast_repeats();
                stats.unicast_rexmit_skipped = transmit.skipped_repeats();
            } else if (record->dispatch->receive_channel != nullptr) {
                const auto& channel = *record->dispatch->receive_channel;
                stats.mcast_pkt_filtered = channel.unrouted_datagrams();
                stats.mcast_pkt_received =
                    channel.routed_datagrams() + channel.unrouted_datagrams();
                if (!record->members.empty()) {
                    receiver_member = record->members.front().public_data.id;
                }
            }
        }
        // Source-address and pre-decoding drops live on the member runtime;
        // its socket mutex is taken after the group mutex is released, since
        // attach_runtime orders socket before group.
        if (receiver_member != SRT_INVALID_SOCK) {
            const auto member =
                SocketRegistry::instance().find(receiver_member);
            if (member != nullptr) {
                std::lock_guard member_lock(member->mutex);
                if (member->runtime != nullptr) {
                    stats.mcast_pkt_filtered +=
                        member->runtime->foreign_peer_packets()
                        + member->runtime->rejected_multicast_packets();
                }
            }
        }
        std::memcpy(value, &stats, sizeof(stats));
        *value_size = static_cast<int>(sizeof(stats));
        return 0;
    }
    {
        std::lock_guard lock(record->mutex);
        if (record->closed) {
            set_last_error(SRT_EINVSOCK);
            return SRT_ERROR;
        }
        if (option == SRTO_ROBOTWEAX_PEER_IDENTITY
            || option == SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT
            || option == SRTO_ROBOTWEAX_PEER_HANDSHAKE
            || option == SRTO_ROBOTWEAX_PATHID || option == SRTO_BINDTODEVICE
            || option == SRTO_EVENT || option == SRTO_SNDDATA
            || option == SRTO_RCVDATA) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        if (option == SRTO_STATE || option == SRTO_GROUPMINSTABLETIMEO
            || option == SRTO_GROUPTYPE
            || option == SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD) {
            if (option == SRTO_GROUPMINSTABLETIMEO
                && record->type != SRT_GTYPE_BACKUP) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            if (option == SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD
                && (record->dispatch == nullptr || !record->dispatch->sender)) {
                set_last_error(SRT_EINVOP);
                return SRT_ERROR;
            }
            const std::int32_t result = option == SRTO_STATE
                ? static_cast<std::int32_t>(aggregate_state(*record))
                : option == SRTO_GROUPTYPE
                ? static_cast<std::int32_t>(record->type)
                : option == SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD
                ? static_cast<std::int32_t>(record->dispatch->repeat_threshold)
                : record->minimum_stability_timeout_milliseconds;
            if (*value_size < static_cast<int>(sizeof(result))) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            std::memcpy(value, &result, sizeof(result));
            *value_size = sizeof(result);
            return 0;
        }
        configured.public_options = record->member_public_options;
        configured.native_options = record->member_native_options;
        configured.public_options.send_synchronous = record->send_synchronous;
        configured.public_options.receive_synchronous =
            record->receive_synchronous;
        configured.public_options.send_timeout_milliseconds =
            record->send_timeout_milliseconds;
        configured.public_options.receive_timeout_milliseconds =
            record->receive_timeout_milliseconds;
        if (!group_owned) {
            for (const auto& member : record->members) {
                if (member.public_data.sockstate != SRTS_CLOSED
                    && member.public_data.sockstate != SRTS_NONEXIST) {
                    first_member_handle = member.public_data.id;
                    break;
                }
            }
        }
    }
    const auto first_member =
        SocketRegistry::instance().find(first_member_handle);
    return first_member != nullptr
        ? get_socket_option(group, *first_member, option, value, value_size)
        : get_socket_option(group, configured, option, value, value_size);
}

int GroupRegistry::set_io_option(SRTSOCKET group, SRT_SOCKOPT option,
    const void* value, int value_size) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        set_last_error(SRT_EINVSOCK);
        return SRT_ERROR;
    }
    if (option == SRTO_ROBOTWEAX_NPD_STATS
        || option == SRTO_ROBOTWEAX_NPD_POLICY
        || option == SRTO_ROBOTWEAX_DONTFRAG
        || option == SRTO_ROBOTWEAX_PMTU_STATS
        || option == SRTO_ROBOTWEAX_ACP1_ACTIVE
        || option == SRTO_ROBOTWEAX_PATHID
        || option == SRTO_ROBOTWEAX_PEER_IDENTITY
        || option == SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT) {
        set_last_error(SRT_EINVOP);
        return SRT_ERROR;
    }
    std::lock_guard option_lock(record->option_mutex);
    SocketRecord configured {SocketRecord::Purpose::option_template};
    std::vector<std::pair<SRTSOCKET, std::shared_ptr<SocketRecord>>> members;
    const bool group_owned = option == SRTO_SNDSYN || option == SRTO_RCVSYN
        || option == SRTO_SNDTIMEO || option == SRTO_RCVTIMEO
        || option == SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED
        || option == SRTO_ROBOTWEAX_STANDBYRTT_POLICY
        || option == SRTO_ROBOTWEAX_PATHID_REQUIRED
        || option == SRTO_ROBOTWEAX_PATHID_POLICY
        || option == SRTO_ROBOTWEAX_ACP1_REQUIRED
        || option == SRTO_ROBOTWEAX_PEERAUTH_POLICY
        || option == SRTO_ROBOTWEAX_PEERAUTH_KEY
        || option == SRTO_ROBOTWEAX_PEERAUTH_TRUSTED
        || option == SRTO_ROBOTWEAX_PEERAUTH_MODE
        || option == SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1
        || option == SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed) {
            set_last_error(SRT_EINVSOCK);
            return SRT_ERROR;
        }
        if ((option == SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED
                || option == SRTO_ROBOTWEAX_STANDBYRTT_POLICY)
            && record->type != SRT_GTYPE_BACKUP) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        if (option == SRTO_ROBOTWEAX_ACP1_REQUIRED
            && record->type == ROBOTWEAX_SRT_GTYPE_MULTICAST && value != nullptr
            && value_size > 0
            && std::any_of(static_cast<const unsigned char*>(value),
                static_cast<const unsigned char*>(value) + value_size,
                [](unsigned char byte) {
                    return byte != 0U;
                })) {
            // ACP1 v5 binds bonding membership, not the dispatch group,
            // source or sequence that a multicast member learns at setup.
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        if ((option == SRTO_ROBOTWEAX_ACP1_REQUIRED
                || option == SRTO_ROBOTWEAX_PATHID_REQUIRED
                || option == SRTO_ROBOTWEAX_PATHID_POLICY
                || option == SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED
                || option == SRTO_ROBOTWEAX_STANDBYRTT_POLICY
                || option == SRTO_ROBOTWEAX_PEERAUTH_POLICY
                || option == SRTO_ROBOTWEAX_PEERAUTH_KEY
                || option == SRTO_ROBOTWEAX_PEERAUTH_TRUSTED
                || option == SRTO_ROBOTWEAX_PEERAUTH_MODE
                || option == SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1
                || option == SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT)
            && record->opened) {
            set_last_error(SRT_ECONNSOCK);
            return SRT_ERROR;
        }
        if (option == SRTO_GROUPMINSTABLETIMEO) {
            std::int32_t parsed = 0;
            if (value == nullptr
                || value_size != static_cast<int>(sizeof(parsed))) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            std::memcpy(&parsed, value, sizeof(parsed));
            if (record->type != SRT_GTYPE_BACKUP || parsed < 60
                || parsed > 5'000) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            if (record->opened) {
                set_last_error(SRT_ECONNSOCK);
                return SRT_ERROR;
            }
            record->minimum_stability_timeout_milliseconds = parsed;
            return 0;
        }
        if (option == SRTO_ROBOTWEAX_MCAST_STATS) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        if (option == SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD) {
            // POST option of a dispatch sender; takes effect on the next
            // repeat decision. Receivers and bonding groups have no use for it.
            std::int32_t parsed = 0;
            if (value == nullptr
                || value_size != static_cast<int>(sizeof(parsed))) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            std::memcpy(&parsed, value, sizeof(parsed));
            if (record->dispatch == nullptr || !record->dispatch->sender) {
                set_last_error(SRT_EINVOP);
                return SRT_ERROR;
            }
            if (record->dispatch->coordinator && parsed != 0) {
                set_last_error(SRT_EINVOP);
                return SRT_ERROR;
            }
            if (parsed < 0 || parsed > 16) {
                set_last_error(SRT_EINVPARAM);
                return SRT_ERROR;
            }
            record->dispatch->repeat_threshold =
                static_cast<std::uint32_t>(parsed);
            return 0;
        }
        if (option == SRTO_ROBOTWEAX_MCAST_SOURCE
            || option == SRTO_ROBOTWEAX_MCAST_COORDINATED
            || (option == SRTO_ROBOTWEAX_MCAST_INDEPENDENT
                && record->type != ROBOTWEAX_SRT_GTYPE_MULTICAST)) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        if (record->dispatch && record->dispatch->coordinator && !group_owned) {
            set_last_error(SRT_ECONNSOCK);
            return SRT_ERROR;
        }
        if (option == SRTO_BINDTODEVICE || option == SRTO_CONGESTION
            || option == SRTO_GROUPCONNECT
            || (option == SRTO_RENDEZVOUS
                && (!record->member_native_options.experimental_acp1()
                    || record->type == ROBOTWEAX_SRT_GTYPE_MULTICAST))
            || option == SRTO_GROUPTYPE) {
            set_last_error(SRT_EINVOP);
            return SRT_ERROR;
        }
        configured.public_options = record->member_public_options;
        configured.native_options = record->member_native_options;
        configured.state = record->opened ? SRTS_CONNECTED : SRTS_INIT;
        // The socket setter needs the group for group-specific option rules.
        if (option == SRTO_PACKETFILTER || option == SRTO_RENDEZVOUS
            || option == SRTO_PAYLOADSIZE
            || option == SRTO_ROBOTWEAX_PEERAUTH_POLICY
            || option == SRTO_ROBOTWEAX_PEERAUTH_KEY
            || option == SRTO_ROBOTWEAX_PEERAUTH_TRUSTED
            || option == SRTO_ROBOTWEAX_PEERAUTH_MODE
            || option == SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1
            || option == SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT
            || option == SRTO_ROBOTWEAX_FECPOLICY
            || option == SRTO_ROBOTWEAX_TAILPROBE
            || option == SRTO_ROBOTWEAX_PATHID_REQUIRED
            || option == SRTO_ROBOTWEAX_PATHID_POLICY
            || option == SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED
            || option == SRTO_ROBOTWEAX_STANDBYRTT_POLICY) {
            configured.group_id = group;
            configured.group_type = record->type;
        }
        // Use the ordinary socket rules for validation and PRE/POST stages.
        if (set_socket_option(configured, option, value, value_size)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        if (configured.native_options.transmission_type()
                != TransmissionType::live
            || configured.native_options.get(SocketOption::tsbpd_mode).value
                == 0) {
            set_last_error(SRT_EINVPARAM);
            return SRT_ERROR;
        }
        try {
            if (!group_owned) {
                members.reserve(record->members.size());
                for (const auto& member : record->members) {
                    members.emplace_back(member.public_data.id, nullptr);
                }
            }
        } catch (...) {
            set_last_error(SRT_ENOBUF);
            return SRT_ERROR;
        }
    }
    for (auto& [handle, member] : members) {
        member = SocketRegistry::instance().find(handle);
    }
    // Preflight every extant member before changing any member or template.
    // A concurrently closed member may still fail during commit; report that
    // error rather than claiming all links accepted the update.
    for (const auto& [handle, member] : members) {
        if (member == nullptr)
            continue;
        SocketRecord candidate {SocketRecord::Purpose::option_template};
        {
            std::lock_guard member_lock(member->mutex);
            candidate.public_options = member->public_options;
            candidate.native_options = member->native_options;
            candidate.state = member->state;
            if (option == SRTO_PAYLOADSIZE)
                candidate.group_id = member->group_id;
        }
        if (set_socket_option(candidate, option, value, value_size)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
    }
    for (const auto& [handle, member] : members) {
        if (member == nullptr)
            continue;
        if (set_socket_option(*member, option, value, value_size)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
    }
    bool repeat_limit_configured = false;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed) {
            set_last_error(SRT_EINVSOCK);
            return SRT_ERROR;
        }
        record->member_public_options = configured.public_options;
        record->member_native_options = configured.native_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        record->group_bound_peer_auth =
            record->member_native_options.peer_authentication_required();
#endif
        const auto& options = record->member_public_options;
        if (record->dispatch != nullptr && record->dispatch->sender
            && record->dispatch->transmit != nullptr
            && !record->dispatch->coordinator) {
            // A changed group SRTO_MAXBW moves the aggregate unicast repeat
            // limit with it; an identical value keeps the accumulated credit.
            record->dispatch->transmit->configure_unicast_repeat_limit(
                options.maximum_bandwidth_bytes_per_second,
                DispatchTransmitState::unicast_repeat_clock());
            repeat_limit_configured = true;
        }
        record->send_synchronous = options.send_synchronous;
        record->receive_synchronous = options.receive_synchronous;
        record->send_timeout_milliseconds = options.send_timeout_milliseconds;
        record->receive_timeout_milliseconds =
            options.receive_timeout_milliseconds;
        record->drift_tracer = options.drift_tracer;
        record->minimum_input_bandwidth_bytes_per_second =
            options.minimum_input_bandwidth_bytes_per_second;
        record->minimum_peer_srt_version = options.minimum_peer_srt_version;
        record->peer_idle_timeout_milliseconds =
            options.peer_idle_timeout_milliseconds;
        record->ip_time_to_live = options.ip_time_to_live;
        record->ip_type_of_service = options.ip_type_of_service;
        record->ip_type_of_service_explicit =
            options.ip_type_of_service_explicit;
    }
    if (repeat_limit_configured) {
        // A member waiting on the previous limit must compute a new wait.
        for (const auto& [handle, member] : members) {
            if (member == nullptr)
                continue;
            std::shared_ptr<DatagramChannel> channel;
            {
                std::lock_guard member_lock(member->mutex);
                channel = member->channel;
            }
            if (channel != nullptr)
                channel->notify_send_work();
        }
    }
    ReadinessSignal::notify(*record->readiness_source);
    return 0;
}

bool GroupRegistry::note_receive_activity(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return false;
    }
    std::lock_guard lock(record->mutex);
    if (record->closed || record->generation != group_generation) {
        return false;
    }
    const auto member = find_member(*record, socket, member_generation);
    if (member == record->members.end()) {
        return false;
    }
    member->received_data = true;
    if (member->public_data.sockstate == SRTS_CONNECTED
        && !member->coordinator_detached
        && member->public_data.memberstate != SRT_GST_RUNNING) {
        member->public_data.memberstate = SRT_GST_RUNNING;
        advance_version(record->snapshot_version);
    }
    return member->public_data.sockstate == SRTS_CONNECTED;
}

void GroupRegistry::note_io_result(GroupRecord& record,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation, SRT_MEMBERSTATUS state,
    int result) noexcept
{
    std::lock_guard lock(record.mutex);
    if (record.closed || record.generation != group_generation) {
        return;
    }
    const auto member = find_member(record, socket, member_generation);
    if (member == record.members.end()) {
        return;
    }
    if (state == SRT_GST_IDLE && member->received_data
        && member->public_data.sockstate == SRTS_CONNECTED) {
        state = SRT_GST_RUNNING;
    }
    if (member->public_data.memberstate != state
        || member->public_data.result != result) {
        member->public_data.memberstate = state;
        member->public_data.result = result;
        advance_version(record.snapshot_version);
    }
}

void GroupRegistry::note_io_result(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation, SRT_MEMBERSTATUS state,
    int result) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    note_io_result(
        *record, group_generation, socket, member_generation, state, result);
}

bool GroupRegistry::has_existing_mirror(
    SRTSOCKET listener, SRTSOCKET peer_group, SRT_GROUP_TYPE type) noexcept
{
    if (listener < 0 || is_group_handle(listener)
        || !is_group_handle(peer_group)
        || (type != SRT_GTYPE_BROADCAST && type != SRT_GTYPE_BACKUP))
        return false;
    std::lock_guard registry_lock(mutex_);
    if (clearing_)
        return false;
    const auto bonded = listener_bond_scopes_.find(listener);
    const auto scope =
        bonded != listener_bond_scopes_.end() ? bonded->second : 0U;
    for (const auto& [handle, record] : groups_) {
        (void)handle;
        std::lock_guard record_lock(record->mutex);
        if (!record->closed && record->opened
            && record->category == GroupCategory::bonding
            && record->type == type && record->peer_group == peer_group
            && !record->members.empty()
            && ((scope != 0U && record->mirror_bond_scope == scope)
                || (scope == 0U && record->mirror_bond_scope == 0U
                    && record->mirror_listener == listener)))
            return true;
    }
    return false;
}

bool GroupRegistry::prepare_mirror(SRTSOCKET listener, SRTSOCKET peer_group,
    SRT_GROUP_TYPE type, std::uint32_t initial_sequence,
    MirrorDescription& output, std::uint64_t admission_domain,
    std::optional<MirrorExtensions> extensions) noexcept
{
    output = {};
    if (listener < 0 || is_group_handle(listener)
        || !is_group_handle(peer_group)
        || initial_sequence > SequenceNumber::mask
        || (type != SRT_GTYPE_BROADCAST && type != SRT_GTYPE_BACKUP)) {
        return false;
    }

    PublicSocketOptions listener_public_options;
    SocketOptions listener_native_options;
    std::uint64_t bond_scope = 0U;
    bool listener_send_synchronous = true;
    bool listener_receive_synchronous = true;
    std::int32_t listener_send_timeout_milliseconds = -1;
    std::int32_t listener_receive_timeout_milliseconds = -1;
    bool listener_drift_tracer = true;
    std::int64_t listener_minimum_input_bandwidth = 0;
    std::int32_t listener_minimum_peer_version = 0x0001'0000;
    const auto listener_record =
        SocketRegistry::instance().find(listener);
    if (listener_record == nullptr) {
        return false;
    }
    {
        std::lock_guard lock(listener_record->mutex);
        listener_public_options = listener_record->public_options;
        listener_native_options = listener_record->native_options;
        listener_send_synchronous =
            listener_record->public_options.send_synchronous;
        listener_receive_synchronous =
            listener_record->public_options.receive_synchronous;
        listener_send_timeout_milliseconds =
            listener_record->public_options.send_timeout_milliseconds;
        listener_receive_timeout_milliseconds =
            listener_record->public_options.receive_timeout_milliseconds;
        listener_drift_tracer =
            listener_record->public_options.drift_tracer;
        listener_minimum_input_bandwidth = listener_record->public_options
            .minimum_input_bandwidth_bytes_per_second;
        listener_minimum_peer_version = listener_record->public_options
            .minimum_peer_srt_version;
    }
    if (extensions.has_value()) {
        // Without a negotiated result the listener setting is already strict.
        listener_public_options.path_identifier_required =
            extensions->path_identifier;
        listener_public_options.path_identifier_if_offered = false;
        listener_public_options.standby_rtt_required = extensions->standby_rtt;
        listener_public_options.standby_rtt_if_offered = false;
    }

    try {
        std::lock_guard registry_lock(mutex_);
        if (clearing_) {
            return false;
        }
        if (const auto bonded = listener_bond_scopes_.find(listener);
            bonded != listener_bond_scopes_.end()) {
            // Only this registry transaction publishes an admission scope.
            // Socket fields can be ahead of or behind mirror migration.
            bond_scope = bonded->second;
        }
        for (const auto& entry : groups_) {
            const auto& record = entry.second;
            std::lock_guard record_lock(record->mutex);
            if (!record->closed
                && ((bond_scope != 0U
                        && record->mirror_bond_scope == bond_scope)
                    || (bond_scope == 0U
                        && record->mirror_bond_scope == 0U
                        && record->mirror_listener == listener))
                && record->peer_group == peer_group) {
                // A peer-controlled group ID may not cross application
                // authorization domains or authenticated principals on the
                // same listener or bond.
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                const bool peer_auth_group_bound =
                    extensions.has_value() && extensions->peer_auth_group_bound;
                if (record->group_bound_peer_auth != peer_auth_group_bound)
                    return false;
                if (peer_auth_group_bound
                    && (!record->peer_auth_key_id_bound
                        || !std::equal(record->peer_auth_key_id.begin(),
                            record->peer_auth_key_id.end(),
                            extensions->peer_auth_key_id.begin())))
                    return false;
#endif
                if (record->member_native_options.experimental_acp1()
                        != listener_native_options.experimental_acp1()
                    || record->admission_domain != admission_domain
                    || record->member_public_options.path_identifier_required
                        != listener_public_options.path_identifier_required
                    || record->member_public_options.standby_rtt_required
                        != listener_public_options.standby_rtt_required)
                    return false;
                // The handshake carries the sender's next packet sequence.
                // The mirror cursor advances when the application receives,
                // so unread packets put it behind that handshake sequence.
                // A delayed handshake can also arrive after the mirror has
                // consumed packets beyond its starting sequence. Keep both
                // directions within an unambiguous wrap-aware window.
                constexpr std::int32_t maximum_join_lag =
                    static_cast<std::int32_t>(SequenceNumber::half_range / 2U);
                const auto offset =
                    SequenceNumber {initial_sequence}.distance_from(
                        SequenceNumber {record->next_receive_sequence});
                if (record->type != type || offset <= -maximum_join_lag) {
                    return false;
                }
#ifdef ENABLE_MAXREXMITBW
                output.maximum_retransmission_bandwidth_bytes_per_second =
                    record->member_public_options
                        .maximum_retransmission_bandwidth_bytes_per_second;
#endif
                output.group = record->handle;
                output.generation = record->generation;
                output.drift_tracer = record->drift_tracer;
                output.minimum_input_bandwidth_bytes_per_second =
                    record->minimum_input_bandwidth_bytes_per_second;
                output.minimum_peer_srt_version =
                    record->minimum_peer_srt_version;
                return true;
            }
        }

        const SRTSOCKET candidate =
            next_group_handle(groups_, next_group_index_);
        if (candidate == SRT_INVALID_SOCK) {
            return false;
        }
        auto prepared = std::make_shared<GroupRecord>();
        prepared->handle = candidate;
        prepared->type = type;
        prepared->generation = next_generation_++;
        prepared->initial_sequence = initial_sequence;
        prepared->next_send_sequence = initial_sequence;
        prepared->atomic_next_send_sequence.store(
            initial_sequence, std::memory_order_release);
        prepared->replay_acknowledged_sequence = initial_sequence;
        prepared->next_receive_sequence = initial_sequence;
        prepared->peer_group = peer_group;
        // A mirror is created for exactly one peer group.
        prepared->peer_group_confirmed = true;
        prepared->mirror_listener = listener;
        prepared->mirror_bond_scope = bond_scope;
        prepared->admission_domain = admission_domain;
        prepared->member_public_options = listener_public_options;
        prepared->member_native_options = listener_native_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        prepared->member_native_options.forget_peer_authentication_key();
        (void)prepared->member_native_options.set_passphrase({});
        if (extensions.has_value() && extensions->peer_auth_group_bound) {
            prepared->group_bound_peer_auth = true;
            prepared->peer_auth_key_id_bound = true;
            prepared->peer_auth_key_id = extensions->peer_auth_key_id;
        }
#endif
        prepared->peer_idle_timeout_milliseconds =
            listener_public_options.peer_idle_timeout_milliseconds;
        prepared->ip_time_to_live = listener_public_options.ip_time_to_live;
        prepared->ip_type_of_service =
            listener_public_options.ip_type_of_service;
        prepared->ip_type_of_service_explicit =
            listener_public_options.ip_type_of_service_explicit;
        prepared->send_synchronous = listener_send_synchronous;
        prepared->receive_synchronous = listener_receive_synchronous;
        prepared->send_timeout_milliseconds =
            listener_send_timeout_milliseconds;
        prepared->receive_timeout_milliseconds =
            listener_receive_timeout_milliseconds;
        prepared->drift_tracer = listener_drift_tracer;
        prepared->minimum_input_bandwidth_bytes_per_second =
            listener_minimum_input_bandwidth;
        prepared->minimum_peer_srt_version = listener_minimum_peer_version;
        if (next_generation_ == 0U) {
            next_generation_ = 1U;
        }
#ifdef ENABLE_MAXREXMITBW
        output.maximum_retransmission_bandwidth_bytes_per_second =
            listener_public_options
                .maximum_retransmission_bandwidth_bytes_per_second;
#endif
        output.group = candidate;
        output.generation = prepared->generation;
        output.created = true;
        output.drift_tracer = prepared->drift_tracer;
        output.minimum_input_bandwidth_bytes_per_second =
            prepared->minimum_input_bandwidth_bytes_per_second;
        output.minimum_peer_srt_version = prepared->minimum_peer_srt_version;
        groups_.emplace(candidate, std::move(prepared));
        return true;
    } catch (...) {
        return false;
    }
}

bool GroupRegistry::prepare_dispatch(SRTSOCKET listener,
    std::string_view admission_key, std::uint64_t admission_domain,
    std::uint32_t initial_sequence, DispatchDescription& output) noexcept
{
    output = {};
    if (listener < 0 || is_group_handle(listener) || admission_key.empty()
        || admission_key.size() > 512U || admission_domain == 0U
        || initial_sequence > SequenceNumber::mask) {
        return false;
    }
    const auto listener_record = SocketRegistry::instance().find(listener);
    if (listener_record == nullptr) {
        return false;
    }
    PublicSocketOptions listener_public_options;
    SocketOptions listener_native_options;
    std::shared_ptr<DatagramChannel> transmit_channel;
    {
        std::lock_guard lock(listener_record->mutex);
        listener_public_options = listener_record->public_options;
        listener_native_options = listener_record->native_options;
        transmit_channel = listener_record->multicast_transmit_channel;
        if (listener_public_options.multicast_independent)
            listener_public_options.multicast_source =
                listener_record->multicast_transmit_source;
    }
    if (!listener_public_options.multicast_group_set
        || !listener_public_options.multicast_group.is_multicast()
        || (listener_public_options.multicast_independent
            && transmit_channel == nullptr)) {
        return false;
    }
    // Fail closed on what is not implemented: packet-filter FEC would run
    // per member while only one member transmits.
    if (listener_native_options.packet_filter_configuration().enabled) {
        return false;
    }
    auto scheduler = listener_public_options.multicast_coordinated
        ? acquire_runtime_scheduler()
        : std::shared_ptr<RuntimeScheduler> {};
    if (listener_public_options.multicast_coordinated && !scheduler)
        return false;
    const auto announce = [&](const GroupRecord& record) {
        MulticastDispatch announcement {
            .group_id = static_cast<std::uint32_t>(record.handle),
            .multicast_group = record.dispatch->multicast_group,
            .has_interface_hint =
                record.dispatch->multicast_interface != IpEndpoint {}
                && record.dispatch->multicast_interface.family
                    == record.dispatch->multicast_group.family,
            .interface_hint = record.dispatch->multicast_interface,
            .initial_sequence = record.next_send_sequence,
            // Members already share the group timestamp origin, so the
            // multicast copy and this connection agree without a delta.
            .timestamp_origin_delta_microseconds = 0,
            .time_to_live = static_cast<std::uint8_t>(
                record.dispatch->multicast_time_to_live),
        };
        if (!announcement.has_interface_hint) {
            announcement.interface_hint =
                IpEndpoint {.family = announcement.multicast_group.family};
        }
        return announcement;
    };

    try {
        std::unique_lock registry_lock(mutex_);
        if (clearing_) {
            return false;
        }
        std::uint64_t bond_scope = 0U;
        if (const auto bonded = listener_bond_scopes_.find(listener);
            bonded != listener_bond_scopes_.end()) {
            bond_scope = bonded->second;
        }
        for (const auto& entry : groups_) {
            const auto& record = entry.second;
            std::unique_lock record_lock(record->mutex);
            if (record->closed || record->category != GroupCategory::dispatch
                || record->dispatch == nullptr || !record->dispatch->sender
                || record->dispatch->admission_key != admission_key) {
                continue;
            }
            const bool same_scope =
                (bond_scope != 0U && record->mirror_bond_scope == bond_scope)
                || (bond_scope == 0U && record->mirror_bond_scope == 0U
                    && record->mirror_listener == listener);
            if (!same_scope) {
                continue;
            }
            // One key, one trust domain: a different domain on the same
            // listener is a configuration error, not a second group.
            if (record->member_public_options.multicast_coordinated
                != listener_public_options.multicast_coordinated)
                return false;
            if (record->member_public_options.multicast_independent
                    != listener_public_options.multicast_independent
                || (listener_public_options.multicast_independent
                    && record->dispatch->transmit_channel != transmit_channel))
                return false;
            if (record->admission_domain != admission_domain) {
                return false;
            }
            output.group = record->handle;
            output.generation = record->generation;
            output.announcement = announce(*record);
            output.drift_tracer = record->drift_tracer;
            output.minimum_input_bandwidth_bytes_per_second =
                record->minimum_input_bandwidth_bytes_per_second;
            output.minimum_peer_srt_version = record->minimum_peer_srt_version;
            output.key_schedule = record->dispatch->key_schedule;
            const auto coordinator = record->dispatch->coordinator;
            record_lock.unlock();
            registry_lock.unlock();
            if (coordinator) {
                const auto state = coordinator->snapshot();
                if (state.closed || state.failed
                    || state.source_mode
                        != GroupSendCoordinator::SourceMode::multicast)
                    return false;
                output.announcement.initial_sequence =
                    state.next_sequence.value();
            }
            return true;
        }

        const SRTSOCKET candidate =
            next_group_handle(groups_, next_group_index_);
        if (candidate == SRT_INVALID_SOCK) {
            return false;
        }
        auto prepared = std::make_shared<GroupRecord>();
        prepared->category = GroupCategory::dispatch;
        prepared->dispatch = std::make_unique<DispatchGroupState>();
        prepared->dispatch->sender = true;
        prepared->dispatch->transmit_channel = transmit_channel;
        prepared->dispatch->transmit =
            std::make_shared<DispatchTransmitState>();
        if (!listener_public_options.multicast_coordinated) {
            // The coordinated profile has its own aggregate DATA budget.
            prepared->dispatch->transmit->configure_unicast_repeat_limit(
                listener_public_options.maximum_bandwidth_bytes_per_second,
                DispatchTransmitState::unicast_repeat_clock());
        }
        prepared->dispatch->admission_key = std::string(admission_key);
        prepared->dispatch->multicast_group =
            listener_public_options.multicast_group;
        prepared->dispatch->multicast_interface =
            listener_public_options.multicast_interface_set
            ? listener_public_options.multicast_interface
            : IpEndpoint {};
        prepared->dispatch->multicast_time_to_live =
            listener_public_options.multicast_time_to_live;
        if (listener_native_options.experimental_acp1()) {
            return false;
        }
        if (listener_native_options.encryption_enabled()) {
            // One schedule for the sender's lifetime; members attach it to
            // their own sessions and announce its generations themselves.
            const CryptoConfiguration crypto =
                listener_native_options.crypto_configuration();
            prepared->dispatch->key_schedule =
                std::make_shared<SharedTransmitKeySchedule>(
                    SharedTransmitKeySchedule::Configuration {
                        .key_length = crypto.key_length,
                        .mode = crypto.mode == CryptoMode::automatic
                            ? CryptoMode::aes_ctr
                            : crypto.mode,
                        .refresh_rate_packets = crypto.refresh_rate_packets,
                        .preannouncement_packets =
                            crypto.preannouncement_packets,
                        .origin = SequenceNumber {initial_sequence},
                    });
            if (prepared->dispatch->key_schedule->initialize() != Error::none) {
                return false;
            }
        }
        prepared->handle = candidate;
        prepared->type = ROBOTWEAX_SRT_GTYPE_MULTICAST;
        prepared->generation = next_generation_++;
        prepared->initial_sequence = initial_sequence;
        prepared->next_send_sequence = initial_sequence;
        prepared->atomic_next_send_sequence.store(
            initial_sequence, std::memory_order_release);
        prepared->replay_acknowledged_sequence = initial_sequence;
        prepared->next_receive_sequence = initial_sequence;
        prepared->mirror_listener = listener;
        prepared->mirror_bond_scope = bond_scope;
        prepared->admission_domain = admission_domain;
        prepared->member_public_options = listener_public_options;
        prepared->member_native_options = listener_native_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        prepared->member_native_options.forget_peer_authentication_key();
        (void)prepared->member_native_options.set_passphrase({});
#endif
        prepared->peer_idle_timeout_milliseconds =
            listener_public_options.peer_idle_timeout_milliseconds;
        prepared->ip_time_to_live = listener_public_options.ip_time_to_live;
        prepared->ip_type_of_service =
            listener_public_options.ip_type_of_service;
        prepared->ip_type_of_service_explicit =
            listener_public_options.ip_type_of_service_explicit;
        prepared->send_synchronous = listener_public_options.send_synchronous;
        prepared->receive_synchronous =
            listener_public_options.receive_synchronous;
        prepared->send_timeout_milliseconds =
            listener_public_options.send_timeout_milliseconds;
        prepared->receive_timeout_milliseconds =
            listener_public_options.receive_timeout_milliseconds;
        prepared->drift_tracer = listener_public_options.drift_tracer;
        prepared->minimum_input_bandwidth_bytes_per_second =
            listener_public_options.minimum_input_bandwidth_bytes_per_second;
        prepared->minimum_peer_srt_version =
            listener_public_options.minimum_peer_srt_version;
        if (next_generation_ == 0U) {
            next_generation_ = 1U;
        }
        if (listener_public_options.multicast_coordinated) {
            // The source is already bound and scheduler already running.
            // Construction reserves bounded idle services only: no runtime
            // guards, native setup, callbacks or datagram I/O occur here.
            prepared->timestamp_origin = std::chrono::steady_clock::now();
            prepared->dispatch->coordinator = GroupSendCoordinator::create(
                {.source = {.channel = transmit_channel,
                     .destination = prepared->dispatch->multicast_group,
                     .group_id = static_cast<std::uint32_t>(candidate),
                     .generation = prepared->generation,
                     .initial_sequence = SequenceNumber {initial_sequence},
                     .capacity = 64,
                     .maximum_transmission_unit =
                         listener_native_options.maximum_segment_size(),
                     .wire_bytes_per_second =
                         static_cast<std::uint64_t>(listener_public_options
                                 .maximum_bandwidth_bytes_per_second),
                     .affinity = static_cast<std::uint64_t>(candidate),
                     .transmit_statistics = prepared->dispatch->transmit},
                    .timestamp_origin = *prepared->timestamp_origin,
                    .key_schedule = prepared->dispatch->key_schedule,
                    .member_capacity = GroupSendCoordinator::maximum_members,
                    .admission_busy_grace = std::chrono::milliseconds {50},
                    .readiness = prepared->readiness_source},
                scheduler);
            if (!prepared->dispatch->coordinator)
                return false;
        }
        output.group = candidate;
        output.generation = prepared->generation;
        output.created = true;
        output.announcement = announce(*prepared);
        output.drift_tracer = prepared->drift_tracer;
        output.minimum_input_bandwidth_bytes_per_second =
            prepared->minimum_input_bandwidth_bytes_per_second;
        output.minimum_peer_srt_version = prepared->minimum_peer_srt_version;
        output.key_schedule = prepared->dispatch->key_schedule;
        groups_.emplace(candidate, std::move(prepared));
        return true;
    } catch (...) {
        return false;
    }
}

bool GroupRegistry::activate_coordinated_member(SRTSOCKET group,
    std::uint64_t generation, SRTSOCKET socket, std::uint64_t member_generation,
    const std::shared_ptr<ConnectionRuntime>& runtime) noexcept
{
    const auto record = find(group);
    if (!record)
        return false;
    std::shared_ptr<GroupSendCoordinator> coordinator;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || record->generation != generation)
            return false;
        if (record->dispatch)
            coordinator = record->dispatch->coordinator;
    }
    if (!coordinator)
        return true;
    const auto joined = coordinator->add_member(runtime);
    if (!joined)
        return false;
    bool published = false;
    {
        std::lock_guard lock(record->mutex);
        if (!record->closed && record->generation == generation) {
            const auto member = find_member(*record, socket, member_generation);
            if (member != record->members.end()) {
                member->coordinator_member = joined->id;
                member->coordinator_status_revision = joined->status_revision;
                published = true;
            }
        }
    }
    if (!published)
        coordinator->remove_member(joined->id);
    return published;
}

void GroupRegistry::refresh_coordinated_members(
    const std::shared_ptr<GroupRecord>& record) noexcept
{
    std::shared_ptr<GroupSendCoordinator> coordinator;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || !record->dispatch)
            return;
        coordinator = record->dispatch->coordinator;
    }
    if (!coordinator)
        return;
    std::array<GroupSendCoordinator::Member,
        GroupSendCoordinator::maximum_members>
        rows;
    const auto count = coordinator->members(rows);
    // Taken after the rows: a source failure is permanent, so a detachment
    // it caused is never seen without it.
    const bool source_failed = coordinator->snapshot().source_failure
        != GroupMulticastEmitter::Failure::none;
    struct Disconnect {
        SRTSOCKET socket = SRT_INVALID_SOCK;
        std::uint64_t generation = 0;
    };
    std::array<Disconnect, GroupSendCoordinator::maximum_members> disconnects;
    std::size_t disconnect_count = 0;
    SRTSOCKET group = SRT_INVALID_SOCK;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || record->dispatch->coordinator != coordinator)
            return;
        group = record->handle;
        for (auto& member : record->members) {
            if (!member.coordinator_member)
                continue;
            for (std::size_t i = 0; i < count; ++i) {
                if (rows[i].id != member.coordinator_member
                    || rows[i].status_revision
                        <= member.coordinator_status_revision)
                    continue;
                using Detachment = GroupSendCoordinator::Detachment;
                const auto reason = rows[i].detachment;
                member.coordinator_status_revision = rows[i].status_revision;
                member.coordinator_detached = reason != Detachment::none;
                if (member.coordinator_detached) {
                    member.public_data.memberstate = SRT_GST_BROKEN;
                    member.public_data.result = SRT_ECONNLOST;
                    // A detached member gets no further originals, key
                    // announcements or repair retention. Its peer must not
                    // be left connected to a stream that starves it. A
                    // closed or replaced runtime has already left. After a
                    // hard source error the sessions stay for inspection
                    // and the internal recovery to unicast.
                    if (reason != Detachment::closed
                        && reason != Detachment::stale
                        && !(reason == Detachment::source_not_submitted
                            && source_failed)
                        && member.public_data.sockstate == SRTS_CONNECTED
                        && disconnect_count < disconnects.size())
                        disconnects[disconnect_count++] = {
                            member.public_data.id, member.generation};
                } else if (member.public_data.sockstate == SRTS_CONNECTED) {
                    member.public_data.memberstate = SRT_GST_RUNNING;
                    member.public_data.result = 0;
                }
                advance_version(record->snapshot_version);
                advance_version(record->update_version);
                break;
            }
        }
    }
    // Outside the group lock: the socket lock orders before it, and the
    // runtime is entered with no registry, group or coordinator lock held.
    for (std::size_t i = 0; i < disconnect_count; ++i) {
        const auto socket =
            SocketRegistry::instance().find(disconnects[i].socket);
        if (socket == nullptr)
            continue;
        std::shared_ptr<ConnectionRuntime> runtime;
        {
            std::lock_guard lock(socket->mutex);
            if (socket->state == SRTS_CONNECTED && socket->group_id == group
                && socket->member_generation == disconnects[i].generation)
                runtime = socket->runtime;
        }
        if (runtime == nullptr)
            continue;
        runtime->disconnect_peer();
        // Publish SRTS_BROKEN on the member socket and its group row now.
        (void)SocketRegistry::instance().state(disconnects[i].socket);
    }
}

bool GroupRegistry::bond_listeners(
    const std::vector<SRTSOCKET>& listeners, std::uint64_t scope) noexcept
{
    if (scope == 0U) {
        return false;
    }
    try {
        std::lock_guard registry_lock(mutex_);
        if (clearing_) {
            return false;
        }
        listener_bond_scopes_.reserve(
            listener_bond_scopes_.size() + listeners.size());
        for (const SRTSOCKET listener : listeners) {
            listener_bond_scopes_.insert_or_assign(listener, scope);
        }
        const auto bonded = [&listeners](SRTSOCKET listener) {
            return std::find(listeners.begin(), listeners.end(), listener)
                != listeners.end();
        };
        // Bond membership only grows, and a listener belongs to at most one
        // bond, so a mirror moves at most once from scope 0 into `scope`.
        std::vector<std::shared_ptr<GroupRecord>> unscoped;
        std::vector<SRTSOCKET> scoped_peers;
        for (const auto& entry : groups_) {
            const auto& record = entry.second;
            std::lock_guard record_lock(record->mutex);
            if (record->closed || record->mirror_listener == SRT_INVALID_SOCK)
                continue;
            if (record->mirror_bond_scope == scope) {
                scoped_peers.push_back(record->peer_group);
            } else if (record->mirror_bond_scope == 0U
                && bonded(record->mirror_listener)) {
                unscoped.push_back(record);
            }
        }
        for (const auto& record : unscoped) {
            std::lock_guard record_lock(record->mutex);
            if (record->closed || record->mirror_bond_scope != 0U)
                continue;
            // Two listeners may each have admitted a mirror for the same
            // peer group before the bond. Keep the first in the bond; the
            // other stays bound to its own listener rather than making the
            // bond's peer-group lookup ambiguous.
            if (std::find(scoped_peers.begin(), scoped_peers.end(),
                    record->peer_group)
                != scoped_peers.end())
                continue;
            record->mirror_bond_scope = scope;
            scoped_peers.push_back(record->peer_group);
        }
        return true;
    } catch (...) {
        return false;
    }
}

void GroupRegistry::forget_listener(SRTSOCKET listener) noexcept
{
    std::lock_guard registry_lock(mutex_);
    listener_bond_scopes_.erase(listener);
}

void GroupRegistry::release_empty_mirror(
    SRTSOCKET group, std::uint64_t generation) noexcept
{
    std::shared_ptr<GroupRecord> retired;
    {
        std::lock_guard registry_lock(mutex_);
        const auto entry = groups_.find(group);
        if (entry == groups_.end()) {
            return;
        }
        const auto record = entry->second;
        std::lock_guard record_lock(record->mutex);
        if (record->generation != generation
            || record->mirror_listener == SRT_INVALID_SOCK || record->opened
            || !record->members.empty()) {
            return;
        }
        record->closed = true;
        retired = record;
        groups_.erase(entry);
    }
    if (retired != nullptr) {
        std::shared_ptr<GroupSendCoordinator> coordinator;
        std::shared_ptr<DatagramChannel> transmit_channel;
        {
            std::lock_guard record_lock(retired->mutex);
            (void)retired->member_native_options.set_passphrase({});
            retired->member_native_options = {};
            if (retired->dispatch != nullptr) {
                coordinator = std::move(retired->dispatch->coordinator);
                transmit_channel =
                    std::move(retired->dispatch->transmit_channel);
            }
        }
        if (coordinator != nullptr) {
            coordinator->close();
        }
    }
}

bool GroupRegistry::add_member(SRTSOCKET group, SRTSOCKET socket,
    const sockaddr_storage& peer, std::uint16_t weight, int token,
    std::uint64_t& group_generation, std::uint64_t& member_generation,
    bool* first_member, const PathIdentifier& identifier, bool local_offer,
    std::optional<std::uint64_t> backup_join_group_position,
    bool deferred_pending) noexcept
{
    if (first_member != nullptr) {
        *first_member = false;
    }
    const auto record = find(group);
    if (record == nullptr) {
        return false;
    }
    try {
        std::lock_guard lock(record->mutex);
        if (record->closed) {
            return false;
        }
        // Pending rows reserve capacity before transport attachment. Keep the
        // check and insertion under the same lock, including for later joins
        // which do not consume listener accept backlog capacity.
        if (record->members.size() >= ROBOTWEAX_SRT_MAX_GROUP_MEMBERS)
            return false;
        if (record->member_public_options.multicast_coordinated
            && record->members.size() >= GroupSendCoordinator::maximum_members)
            return false;
        const bool was_empty = record->members.empty();
        const bool was_terminal =
            record->opened && aggregate_state(*record) == SRTS_BROKEN;
        GroupMemberSnapshot member;
        member.generation = record->next_member_generation++;
        if (record->next_member_generation == 0U) {
            record->next_member_generation = 1U;
        }
        member.public_data.id = socket;
        member.public_data.peeraddr = peer;
        member.public_data.sockstate = SRTS_CONNECTING;
        member.public_data.weight = weight;
        member.public_data.memberstate = SRT_GST_PENDING;
        member.public_data.result = SRT_SUCCESS;
        member.public_data.token = token;
        member.backup_join_group_position = backup_join_group_position;
        member.deferred_pending = deferred_pending;
        member.path_data.member_id = socket;
        if (identifier.valid()) {
            member.path_data.identifier_length = identifier.size;
            member.path_data.flags =
                local_offer ? ROBOTWEAX_SRT_PATHID_LOCAL_OFFER : 0U;
            std::memcpy(member.path_data.identifier, identifier.bytes.data(),
                identifier.size);
        }
        const bool remains_ordered = was_empty
            || (record->member_generations_ordered
                && record->members.back().generation < member.generation);
        record->members.push_back(member);
        record->member_generations_ordered = remains_ordered;
        if (was_terminal) {
            // A pending replacement clears the group's terminal OUT/ERR
            // level even if it fails before the next epoll state sample.
            record->readiness_source->note_not_ready(
                SRT_EPOLL_OUT | SRT_EPOLL_ERR);
        }
        ++record->snapshot_version;
        group_generation = record->generation;
        member_generation = member.generation;
        if (first_member != nullptr) {
            *first_member = was_empty && !record->opened;
        }
    } catch (...) {
        return false;
    }
    // Membership is the group handle's own readiness input.
    ReadinessSignal::notify(*record->readiness_source);
    return true;
}

void GroupRegistry::mark_opened(
    SRTSOCKET group, std::uint64_t group_generation) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    std::lock_guard lock(record->mutex);
    if (!record->closed
        && record->generation == group_generation) {
        record->opened = true;
    }
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
bool GroupRegistry::commit_group_bound_member(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET member_socket,
    std::uint64_t member_generation, std::uint32_t member_isn,
    std::span<const std::byte, 32> verified_key_id,
    std::span<const std::byte, 64> verified_peer_public_key,
    std::uint32_t& committed_receive_floor) noexcept
{
    committed_receive_floor = 0U;
    const auto record = find(group);
    if (record == nullptr) {
        return false;
    }
    bool notify = false;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || record->generation != group_generation
            || !record->group_bound_peer_auth || !record->peer_auth_key_id_bound
            || !std::equal(record->peer_auth_key_id.begin(),
                record->peer_auth_key_id.end(), verified_key_id.begin())) {
            return false;
        }
        const auto member =
            find_member(*record, member_socket, member_generation);
        if (member == record->members.end()) {
            return false;
        }
        constexpr std::int32_t maximum_peer_drop_distance =
            static_cast<std::int32_t>(1U << 29U);
        if (!record->receive_sequence_initialized) {
            committed_receive_floor = member_isn;
            record->next_receive_sequence = member_isn;
            record->receive_sequence_initialized = true;
        } else {
            const SequenceNumber frontier {record->next_receive_sequence};
            const SequenceNumber isn {member_isn};
            const std::int32_t distance = frontier.distance_from(isn);
            if (distance > maximum_peer_drop_distance) {
                return false;
            }
            committed_receive_floor =
                distance > 0 ? frontier.value() : isn.value();
        }
        std::copy(verified_peer_public_key.begin(),
            verified_peer_public_key.end(), record->peer_auth_peer.begin());
        record->peer_auth_peer_known = true;
        member->deferred_pending = false;
        record->opened = true;
        advance_version(record->snapshot_version);
        notify = true;
    }
    if (notify) {
        ReadinessSignal::notify(*record->readiness_source);
    }
    return true;
}

void GroupRegistry::record_caller_group_peer_key(SRTSOCKET group,
    std::uint64_t group_generation,
    std::span<const std::byte, 64> verified_peer_public_key) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    std::lock_guard lock(record->mutex);
    if (record->closed || record->generation != group_generation) {
        return;
    }
    std::copy(verified_peer_public_key.begin(), verified_peer_public_key.end(),
        record->peer_auth_peer.begin());
    record->peer_auth_peer_known = true;
}
#endif

void GroupRegistry::update_member(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation, SRT_SOCKSTATUS state, int result,
    bool broken_connection, std::int64_t open_time_microseconds) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    bool changed = false;
    bool replay_on_connect = false;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || record->generation != group_generation) {
            return;
        }
        const auto member = find_member(*record, socket, member_generation);
        if (member == record->members.end()) {
            return;
        }
        const SRT_SOCKSTATUS previous_state = member->public_data.sockstate;
        replay_on_connect = previous_state != SRTS_CONNECTED
            && state == SRTS_CONNECTED && record->type == SRT_GTYPE_BACKUP
            && record->active_send_member == SRT_INVALID_SOCK
            && record->replay_first_sequence.has_value();
        if (member->coordinator_detached && state == SRTS_CONNECTED)
            result = member->public_data.result;
        if (state == SRTS_CONNECTED
            && member->path_data.identifier_length != 0U)
            member->path_data.flags |= ROBOTWEAX_SRT_PATHID_NEGOTIATED;
        if (state == SRTS_CONNECTED && record->open_time_microseconds == 0)
            record->open_time_microseconds = open_time_microseconds;
        if (state == SRTS_CONNECTED && !record->statistics.activated) {
            const auto start = record->timestamp_origin.value_or(
                std::chrono::steady_clock::now());
            const auto start_microseconds =
                std::chrono::duration_cast<std::chrono::microseconds>(
                    start.time_since_epoch())
                    .count();
            record->statistics.start_microseconds =
                static_cast<std::uint64_t>(start_microseconds);
            record->statistics.interval_start_microseconds =
                record->statistics.start_microseconds;
            record->statistics.activated = true;
        }
        if (previous_state != state || member->public_data.result != result) {
            member->public_data.sockstate = state;
            member->public_data.memberstate = member->coordinator_detached
                ? SRT_GST_BROKEN
                : state == SRTS_CONNECTED
                    && (member->received_data
                        || (previous_state == SRTS_CONNECTED
                            && member->public_data.memberstate
                                == SRT_GST_RUNNING))
                ? SRT_GST_RUNNING
                : group_member_status(state);
            member->public_data.result = result;
            advance_version(record->snapshot_version);
            if (broken_connection && previous_state == SRTS_CONNECTED
                && terminal_member_state(state)) {
                const bool still_usable = std::any_of(
                    record->members.begin(), record->members.end(),
                    [socket, member_generation](const auto& candidate) {
                        return (candidate.public_data.id != socket
                                || candidate.generation
                                    != member_generation)
                            && !terminal_member_state(
                                candidate.public_data.sockstate);
                    });
                if (still_usable) {
                    advance_version(record->update_version);
                }
            }
            changed = true;
        }
    }
    if (changed) {
        ReadinessSignal::notify(*record->readiness_source);
    }
    if (replay_on_connect)
        schedule_backup_join_recheck(record);
}

void GroupRegistry::retain_member_receive(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation,
    const std::shared_ptr<ConnectionRuntime>& runtime,
    std::size_t maximum_payload_size) noexcept
{
    if (runtime == nullptr) {
        return;
    }
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    std::unique_lock retirement_lock(record->receive_retirement_mutex);
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || record->generation != group_generation
            || find_member(*record, socket, member_generation)
                == record->members.end()) {
            return;
        }
    }
    // No membership metadata lock across runtime inspection or payload copy.
    auto batch = runtime->copy_group_receive_prefix();
    batch.maximum_payload_size = maximum_payload_size;
    if (batch.copies.error == Error::none && batch.copies.messages.empty()) {
        return;
    }
    {
        std::lock_guard lock(record->mutex);
        if (record->closed || record->generation != group_generation
            || find_member(*record, socket, member_generation)
                == record->members.end()) {
            return;
        }
        try {
            if (record->retained_receive == nullptr) {
                record->retained_receive =
                    std::make_shared<GroupReceiveRetention>(
                        record->readiness_source);
            }
            record->retained_receive->retain(std::move(batch),
                SequenceNumber {record->next_receive_sequence});
        } catch (...) {
            // No retention storage: the closed member's unread prefix is
            // lost for this receiver and the group skips it.
        }
        ++record->snapshot_version;
    }
    ReadinessSignal::notify(*record->readiness_source);
}

void GroupRegistry::remove_member(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation,
    RetiredGroupMemberStatistics* retirement) noexcept
{
    if (retirement != nullptr)
        *retirement = {};
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    bool changed = false;
    bool replay_after_removal = false;
    std::shared_ptr<GroupSendCoordinator> coordinator;
    std::uint64_t coordinator_member = 0;
    {
        std::lock_guard lock(record->mutex);
        if (record->closed
            || record->generation != group_generation) {
            return;
        }
        if (record->dispatch && record->dispatch->coordinator) {
            const auto member = find_member(*record, socket, member_generation);
            if (member != record->members.end())
                coordinator_member = member->coordinator_member;
            coordinator = record->dispatch->coordinator;
        }
        if (retirement != nullptr) {
            const auto member = find_member(*record, socket, member_generation);
            if (member != record->members.end())
                *retirement = {
                    group, group_generation, member->retransmitted_folded};
        }
        const auto previous = record->members.size();
        record->members.erase(std::remove_if(
            record->members.begin(), record->members.end(),
            [socket, member_generation](const auto& candidate) {
                return candidate.public_data.id == socket
                    && candidate.generation == member_generation;
            }), record->members.end());
        changed = record->members.size() != previous;
        if (changed) {
            if (record->active_send_member == socket
                && record->active_send_generation
                    == member_generation) {
                ++record->send_authority_revision;
                record->active_send_observed_since_microseconds = 0;
                record->active_send_member = SRT_INVALID_SOCK;
                record->active_send_generation = 0;
                record->active_send_since_microseconds = 0;
                replay_after_removal = record->type == SRT_GTYPE_BACKUP
                    && record->replay_first_sequence.has_value()
                    && !record->members.empty();
            }
            if (record->probe_send_member == socket
                && record->probe_send_generation
                    == member_generation) {
                record->clear_backup_probe();
            }
            ++record->snapshot_version;
        }
    }
    if (changed) {
        ReadinessSignal::notify(*record->readiness_source);
    }
    if (replay_after_removal)
        schedule_backup_join_recheck(record);
    if (coordinator_member)
        coordinator->remove_member(coordinator_member);
}

bool peer_group_admits(const GroupRecord& group, SRTSOCKET peer_group) noexcept
{
    if (group.peer_group == SRT_INVALID_SOCK
        || group.peer_group == peer_group) {
        return true;
    }
    if (group.peer_group_confirmed) {
        return false;
    }
    // A pin nobody established may be replaced: every member that claimed
    // it failed before its runtime was attached, so no data was exchanged
    // with the previous peer group.
    return std::none_of(
        group.members.begin(), group.members.end(), [](const auto& candidate) {
            return candidate.holds_peer_group
                && !terminal_member_state(candidate.public_data.sockstate);
        });
}

bool GroupRegistry::set_peer_group(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation, SRTSOCKET peer_group) noexcept
{
    if (!is_group_handle(peer_group)) {
        return false;
    }
    const auto record = find(group);
    if (record == nullptr) {
        return false;
    }
    std::lock_guard lock(record->mutex);
    if (record->closed
        || record->generation != group_generation) {
        return false;
    }
    const auto member = find_member(*record, socket, member_generation);
    if (member == record->members.end()) {
        return false;
    }
    if (!peer_group_admits(*record, peer_group)) {
        return false;
    }
    if (record->peer_group != peer_group) {
        for (auto& candidate : record->members) {
            candidate.holds_peer_group = false;
        }
    }
    record->peer_group = peer_group;
    member->holds_peer_group = true;
    return true;
}

void GroupRegistry::confirm_peer_group(SRTSOCKET group,
    std::uint64_t group_generation, SRTSOCKET socket,
    std::uint64_t member_generation) noexcept
{
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    std::lock_guard lock(record->mutex);
    if (record->closed || record->generation != group_generation) {
        return;
    }
    const auto member = find_member(*record, socket, member_generation);
    if (member != record->members.end() && member->holds_peer_group) {
        record->peer_group_confirmed = true;
    }
}

void GroupRegistry::release_dispatch_owner(
    SRTSOCKET group, const std::shared_ptr<ConnectionRuntime>& runtime) noexcept
{
    if (runtime == nullptr) {
        return;
    }
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    std::shared_ptr<DatagramChannel> receive_channel;
    std::shared_ptr<DatagramChannel> control_channel;
    std::uint32_t ingress_group_id = 0U;
    {
        std::lock_guard lock(record->mutex);
        if (!record->closed && record->dispatch != nullptr
            && !record->dispatch->sender
            && record->dispatch->owner_runtime.lock() == runtime) {
            receive_channel.swap(record->dispatch->receive_channel);
            control_channel = record->dispatch->control_channel.lock();
            record->dispatch->control_channel.reset();
            record->dispatch->owner_runtime.reset();
            ingress_group_id = record->dispatch->ingress_group_id;
            record->dispatch->ingress_group_id = 0U;
            record->dispatch->joined = false;
        }
    }
    if (receive_channel != nullptr) {
        if (ingress_group_id != 0U) {
            receive_channel->unregister_connection(
                ingress_group_id, runtime.get());
        }
        receive_channel.reset();
    }
    if (control_channel != nullptr && ingress_group_id != 0U) {
        control_channel->unregister_connection(ingress_group_id, runtime.get());
        control_channel.reset();
    }
}

void GroupRegistry::close(SRTSOCKET group) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (close_live_group(group))
        return;
#endif
    const auto record = find(group);
    if (record == nullptr) {
        return;
    }
    std::vector<GroupMemberSnapshot> members;
    std::shared_ptr<DatagramChannel> receive_channel;
    std::shared_ptr<DatagramChannel> transmit_channel;
    std::shared_ptr<DatagramChannel> control_channel;
    std::uint32_t ingress_group_id = 0;
    std::shared_ptr<GroupSendCoordinator> coordinator;
    {
        std::lock_guard lock(record->mutex);
        if (record->dispatch)
            coordinator = record->dispatch->coordinator;
    }
    // The actor's gate is the first close barrier for coordinated sends.
    // Never acquire it while holding GroupRecord::mutex.
    if (coordinator)
        coordinator->close();
    {
        // Mark closure under the metadata lock only. A group send blocked in
        // its readiness wait holds `send_mutex`; taking it here would wait
        // for that send to finish on its own, which never happens while the
        // peer keeps the member buffers full.
        std::lock_guard lock(record->mutex);
        if (record->closed) {
            return;
        }
        record->closed = true;
        if (record->retained_receive != nullptr) {
            record->retained_receive->close();
            record->retained_receive.reset();
        }
        record->receive_clock.reset();
        (void)record->member_native_options.set_passphrase({});
        record->member_native_options = {};
        members.swap(record->members);
        ++record->snapshot_version;
        if (record->dispatch != nullptr) {
            transmit_channel.swap(record->dispatch->transmit_channel);
            // Leave the multicast group before the control link goes: the
            // channel's socket closes with the channel, which ends the
            // membership, and the routes are dropped so no late datagram
            // reaches a member that is closing.
            receive_channel.swap(record->dispatch->receive_channel);
            control_channel = record->dispatch->control_channel.lock();
            record->dispatch->control_channel.reset();
            record->dispatch->owner_runtime.reset();
            ingress_group_id = record->dispatch->ingress_group_id;
            record->dispatch->joined = false;
        }
    }
    if (receive_channel != nullptr) {
        receive_channel->unregister_connection(ingress_group_id);
        receive_channel.reset();
    }
    if (control_channel != nullptr) {
        control_channel->unregister_connection(ingress_group_id);
        control_channel.reset();
    }
    // Wake blocked group I/O so it observes the closure and returns before
    // the members go away underneath it.
    ReadinessSignal::notify();
    for (const auto& member : members) {
        SocketRegistry::instance().close(
            member.public_data.id);
    }
    {
        // Replay history is owned by the send coordinator. In-flight shared
        // owners may outlive registry retirement; release its storage once
        // the coordinator has left.
        std::lock_guard send_lock(record->send_mutex);
        std::lock_guard lock(record->mutex);
        record->replay_history.release_storage();
        record->replay_first_sequence.reset();
    }
    {
        std::lock_guard lock(mutex_);
        const auto entry = groups_.find(group);
        if (entry != groups_.end() && entry->second == record) {
            closed_handles_.remember(group);
            groups_.erase(entry);
        }
    }
    ReadinessSignal::notify();
}

void GroupRegistry::clear() noexcept
{
    std::unordered_map<SRTSOCKET, std::shared_ptr<GroupRecord>> records;
    {
        std::lock_guard lock(mutex_);
        clearing_ = true;
        // Private reservations stay pinned until SocketRegistry shuts down
        // their exact children and resolves any pending commit.
        records.swap(groups_);
        listener_bond_scopes_.clear();
        closed_handles_.clear();
    }
    for (const auto& entry : records) {
        auto& record = *entry.second;
        std::shared_ptr<GroupSendCoordinator> coordinator;
        {
            std::lock_guard lock(record.mutex);
            if (record.dispatch)
                coordinator = record.dispatch->coordinator;
        }
        if (coordinator)
            coordinator->close();
        std::lock_guard lock(record.mutex);
        record.closed = true;
        if (record.retained_receive != nullptr) {
            record.retained_receive->close();
            record.retained_receive.reset();
        }
        record.receive_clock.reset();
        (void)record.member_native_options.set_passphrase({});
        record.member_native_options = {};
        record.members.clear();
        ++record.snapshot_version;
    }
    // Blocked group I/O must observe the closure before the send coordinator
    // lock can be taken to release replay storage.
    ReadinessSignal::notify();
    for (const auto& entry : records) {
        auto& record = *entry.second;
        std::lock_guard send_lock(record.send_mutex);
        std::lock_guard lock(record.mutex);
        record.replay_history.release_storage();
        record.replay_first_sequence.reset();
    }
    {
        std::lock_guard lock(mutex_);
        clearing_ = false;
    }
    ReadinessSignal::notify();
}

} // namespace robotweax::srt::compat
