#include "compat/group_io_snapshot_buffer.hpp"
#include "compat/group_receive_retention.hpp"
#include "compat/message_io.hpp"

#include "compat/error_state.hpp"
#include "compat/group_registry.hpp"
#include "compat/group_send_coordinator.hpp"
#include "compat/readiness.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"

#include <algorithm>
#include <thread>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace robotweax::srt::compat {
namespace {

[[nodiscard]] int fail(SRT_ERRNO error, int system_error = 0) noexcept
{
    set_last_error(error, system_error);
    return SRT_ERROR;
}

[[nodiscard]] int map_send_result(
    const MessageIoResult& result,
    SRT_MSGCTRL* control) noexcept
{
    switch (result.status) {
    case MessageIoStatus::success:
        if (control != nullptr) {
            control->msgno =
                static_cast<std::int32_t>(result.message_number);
        }
        return static_cast<int>(result.bytes);
    case MessageIoStatus::would_block:
        return fail(SRT_EASYNCSND);
    case MessageIoStatus::timeout:
        return fail(SRT_ETIMEOUT);
    case MessageIoStatus::local_closed:
        return fail(SRT_ESCLOSED);
    case MessageIoStatus::peer_closed:
    case MessageIoStatus::broken:
        return fail(SRT_ECONNLOST, result.system_error);
    case MessageIoStatus::peer_error:
        return fail(SRT_EPEERERR);
    case MessageIoStatus::buffer_too_small:
        return fail(SRT_ELARGEMSG);
    case MessageIoStatus::invalid_state:
        return fail(SRT_EINVOP);
    }
    return fail(SRT_EUNKNOWN);
}

[[nodiscard]] int map_receive_result(
    const MessageIoResult& result,
    SRT_MSGCTRL* control) noexcept
{
    switch (result.status) {
    case MessageIoStatus::success:
        if (control != nullptr) {
            control->srctime = result.source_time_microseconds;
            control->pktseq = static_cast<std::int32_t>(
                result.first_sequence.value());
            control->msgno =
                static_cast<std::int32_t>(result.message_number);
        }
        return static_cast<int>(result.bytes);
    case MessageIoStatus::peer_closed:
        return fail(SRT_ECONNLOST);
    case MessageIoStatus::peer_error:
        return fail(SRT_EPEERERR);
    case MessageIoStatus::would_block:
        return fail(SRT_EASYNCRCV);
    case MessageIoStatus::timeout:
        return fail(SRT_ETIMEOUT);
    case MessageIoStatus::local_closed:
        return fail(SRT_ESCLOSED);
    case MessageIoStatus::broken:
        return fail(SRT_ECONNLOST, result.system_error);
    case MessageIoStatus::buffer_too_small:
        return fail(SRT_ELARGEMSG);
    case MessageIoStatus::invalid_state:
        return fail(SRT_EINVOP);
    }
    return fail(SRT_EUNKNOWN);
}

[[nodiscard]] bool valid_single_socket_control(
    const SRT_MSGCTRL& control) noexcept
{
    return control.flags == 0
        && control.boundary == 0
        && control.grpdata == nullptr
        && control.grpdata_size == 0U;
}

// Keep the Sensor profile's own message checks and error mapping.
[[nodiscard]] bool uses_live_message_size(const SocketRecord& socket) noexcept
{
    const auto& options = socket.public_options;
    return options.message_api
        && (options.tsbpd_mode
            || (options.transmission_type != SRTT_SENSOR
                && socket.native_options.congestion_controller()
                    == CongestionController::live));
}

[[nodiscard]] bool valid_group_control(
    const SRT_MSGCTRL& control) noexcept
{
    return control.flags == 0 && control.boundary == 0;
}

struct GroupIoMember {
    SRTSOCKET id = SRT_INVALID_SOCK;
    std::uint64_t generation = 0;
    std::uint16_t weight = 0;
    std::int32_t minimum_stability_timeout_milliseconds = 60;
    std::shared_ptr<ConnectionRuntime> runtime {};
    std::shared_ptr<GroupReceiveRetention> retained {};
    std::int32_t maximum_payload_size = 0;
    std::int32_t effective_maximum_payload_size = 0;
    bool message_api = true;
    bool tsbpd_mode = true;
    bool terminal = false;
    RuntimeResponseHealth response_health {};
    std::optional<SequenceNumber> backup_replay_join_sequence {};
    std::optional<std::uint64_t> backup_join_group_position {};
};

struct FailedGroupIoMember {
    GroupIoMember member;
    MessageIoResult result;
};

struct GroupReadVersion {
    std::uint64_t ordinary = 0;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    std::array<std::uint64_t, 2> live {};
#endif
    bool operator==(const GroupReadVersion&) const = default;
};

GroupReadVersion group_read_version_locked(const GroupRecord& group) noexcept
{
    GroupReadVersion version;
    version.ordinary = group.snapshot_version;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (group.live_ag1_receive)
        version.live = group.live_generations_locked();
#endif
    return version;
}

[[nodiscard]] GroupIoSnapshotBuffer<GroupIoMember> group_members(
    const std::shared_ptr<GroupRecord>& group,
    GroupReadVersion* snapshot_version = nullptr)
{
    GroupIoSnapshotBuffer<GroupIoMember> result;
    {
        std::lock_guard lock(group->mutex);
        const auto version = group_read_version_locked(*group);
        if (snapshot_version != nullptr)
            *snapshot_version = version;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (group->live_ag1_receive) {
            for (std::size_t index = 0; index < version.live.size(); ++index) {
                if (version.live[index]) {
                    const auto& row = group->live_ag1_slots[index].row;
                    result.push_back({.id = row.id,
                        .generation = version.live[index],
                        .weight = row.weight});
                }
            }
        }
#endif
        result.reserve(group->members.size());
        for (const auto& member : group->members) {
            if (member.deferred_pending) {
                continue;
            }
            GroupIoMember identity;
            identity.id = member.public_data.id;
            identity.generation = member.generation;
            identity.weight = member.public_data.weight;
            identity.minimum_stability_timeout_milliseconds =
                group->minimum_stability_timeout_milliseconds;
            identity.backup_join_group_position =
                member.backup_join_group_position;
            result.push_back(std::move(identity));
        }
    }
    // Resolve and compact the identities in their original storage, after
    // releasing the membership lock. No second allocation for large groups.
    std::size_t retained = 0;
    for (auto& member : result) {
        const auto socket = SocketRegistry::instance().find(member.id);
        if (socket == nullptr) {
            continue;
        }
        // Resolve once and keep the owner through terminal publication and
        // generation validation, including concurrent member teardown.
        const auto state = SocketRegistry::instance().refresh_state(socket);
        if (state != SRTS_CONNECTED && state != SRTS_BROKEN) {
            continue;
        }
        {
            std::lock_guard lock(socket->mutex);
            bool matches = socket->group_id == group->handle
                && socket->group_generation == group->generation
                && socket->member_generation == member.generation;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            if (group->live_ag1_receive) {
                const auto& prepared = socket->live_ag1_prepared;
                matches = prepared
                    && prepared->published_generation() == member.generation
                    && prepared->reservation().group_generation
                        == group->generation
                    && prepared->reservation().listener_group_socket
                        == group->handle;
            }
#endif
            if ((socket->state != SRTS_CONNECTED
                    && socket->state != SRTS_BROKEN)
                || socket->runtime == nullptr || !matches) {
                continue;
            }
            member.runtime = socket->runtime;
            member.backup_replay_join_sequence =
                socket->backup_replay_join_sequence;
            if (socket->group_minimum_stability_timeout_milliseconds != 0) {
                member.minimum_stability_timeout_milliseconds =
                    socket->group_minimum_stability_timeout_milliseconds;
            }
            member.maximum_payload_size =
                socket->public_options.maximum_payload_size;
            member.effective_maximum_payload_size = static_cast<std::int32_t>(
                member.runtime->effective_maximum_payload_size());
            member.message_api = socket->public_options.message_api;
            member.tsbpd_mode = socket->public_options.tsbpd_mode;
            member.terminal = socket->state == SRTS_BROKEN;
        }
        auto& destination = result.view()[retained++];
        if (&destination != &member) {
            destination = std::move(member);
        }
    }
    result.truncate(retained);
    return result;
}

[[nodiscard]] GroupIoSnapshotBuffer<GroupIoMember> group_receive_members(
    const std::shared_ptr<GroupRecord>& group,
    GroupReadVersion* snapshot_version = nullptr)
{
    auto members = group_members(group, snapshot_version);
    std::shared_ptr<GroupReceiveRetention> retained;
    {
        std::lock_guard lock(group->mutex);
        retained = group->retained_receive;
    }
    if (retained != nullptr) {
        members.push_back({.retained = std::move(retained), .terminal = true});
    }
    return members;
}

struct GroupReceiveDecision {
    const GroupIoMember* selected = nullptr;
    std::optional<SequenceNumber> skip_to;
    std::optional<ReadinessSignal::Clock::time_point> next_delivery;
    bool live_member = false;
};

[[nodiscard]] GroupReceiveDecision inspect_group_receive(
    std::span<const GroupIoMember> members, SequenceNumber expected,
    bool retire_consumed_prefix = true)
{
    GroupReceiveDecision decision;
    bool member_may_supply_expected = false;
    bool buffered_expected_path = false;
    bool later_message_due = false;
    bool all_tsbpd = true;
    std::optional<SequenceNumber> lowest_unreachable_floor;
    const auto note_unreachable_floor = [&](SequenceNumber floor) {
        if (!lowest_unreachable_floor.has_value()
            || floor.distance_from(*lowest_unreachable_floor) < 0) {
            lowest_unreachable_floor = floor;
        }
    };
    for (const auto& member : members) {
        if (!member.message_api) {
            decision.live_member |= !member.terminal;
            continue;
        }
        all_tsbpd &= member.tsbpd_mode;
        // A member may still hold a prefix already consumed through another
        // path. Retire that prefix before judging group deliverability.
        const auto receive = member.retained != nullptr
            ? member.retained->snapshot(expected, retire_consumed_prefix)
            : member.runtime->receive_snapshot(
                  expected, retire_consumed_prefix);
        const bool terminal = member.terminal || receive.terminal;
        decision.live_member |= !terminal;
        const auto candidate = receive.readable_sequence;
        if (!candidate.has_value()) {
            const auto member_delivery = receive.next_delivery;
            if (member_delivery.has_value()
                && (!decision.next_delivery.has_value()
                    || *member_delivery < *decision.next_delivery)) {
                decision.next_delivery = member_delivery;
            }
            const SequenceNumber floor = receive.floor_sequence;
            if (floor.distance_from(expected) > 0) {
                note_unreachable_floor(floor);
            } else {
                const bool complete_expected = receive.complete_expected;
                const bool buffered = receive.buffered;
                const bool pending_terminal_delivery =
                    terminal && buffered && member_delivery.has_value();
                if (!terminal || complete_expected
                    || pending_terminal_delivery) {
                    member_may_supply_expected = true;
                    buffered_expected_path |= buffered;
                }
            }
            continue;
        }
        const std::int32_t distance = candidate->distance_from(expected);
        if (distance < 0) {
            // A concurrent receiver may have moved the cursor after this
            // inspection began. A readiness query never discards data at a
            // cursor it only simulated.
            if (retire_consumed_prefix) {
                if (member.retained != nullptr) {
                    member.retained->discard_before(expected);
                } else {
                    (void)member.runtime->discard_received_before(expected);
                }
            }
        } else if (distance == 0) {
            if (decision.selected == nullptr) {
                decision.selected = &member;
            }
        } else {
            note_unreachable_floor(*candidate);
            later_message_due = true;
        }
    }
    const bool expected_expired =
        all_tsbpd && later_message_due && !buffered_expected_path;
    if (decision.selected == nullptr
        && (!member_may_supply_expected || expected_expired)) {
        decision.skip_to = lowest_unreachable_floor;
    }
    return decision;
}

[[nodiscard]] std::uint64_t backup_stability_timeout_for(
    std::int32_t minimum_stability_timeout_milliseconds,
    const RuntimeResponseHealth& health) noexcept
{
    const std::uint64_t minimum =
        static_cast<std::uint64_t>(minimum_stability_timeout_milliseconds)
        * 1'000U;
    const std::uint64_t rtt_timeout = 2ULL * health.smoothed_rtt_microseconds
        + 4ULL * health.rtt_variation_microseconds;
    std::uint64_t result = std::max(minimum, rtt_timeout);
    if (health.peer_latency_microseconds != 0U) {
        result = std::min(result,
            static_cast<std::uint64_t>(health.peer_latency_microseconds));
    }
    if (health.peer_idle_timeout_microseconds != 0U) {
        result = std::min(result, health.peer_idle_timeout_microseconds);
    }
    return result;
}

[[nodiscard]] std::uint64_t backup_stability_timeout(
    const GroupIoMember& member) noexcept
{
    return backup_stability_timeout_for(
        member.minimum_stability_timeout_milliseconds, member.response_health);
}

// A member is judged only on what it had to answer. Silence while its send
// buffer is empty is not a missed response: a sparse Live sender gets no ACK
// between its own sends. With DATA retained, the deadline runs from the later
// of the last response and the time the oldest retained packet was sent (or
// queued, if it could not be sent yet).
[[nodiscard]] bool backup_member_responsive(const RuntimeResponseHealth& health,
    std::uint64_t response_floor, std::uint64_t timeout) noexcept
{
    if (!health.outstanding_since_microseconds.has_value())
        return true;
    const std::uint64_t reference =
        std::max({response_floor, health.last_response_microseconds,
            *health.outstanding_since_microseconds});
    return health.now_microseconds <= reference
        || health.now_microseconds - reference <= timeout;
}

struct BackupSendPlan {
    SRTSOCKET probe_member = SRT_INVALID_SOCK;
    std::uint64_t probe_generation = 0;
};

[[nodiscard]] std::uint64_t resolve_backup_join_group_position(
    const GroupIoMember& member, const std::shared_ptr<GroupRecord>& group,
    const ValidatedPeerAck& peer_ack) noexcept
{
    if (member.backup_join_group_position.has_value()) {
        return *member.backup_join_group_position;
    }
    std::lock_guard lock(group->mutex);
    for (auto& entry : group->members) {
        if (entry.public_data.id == member.id
            && entry.generation == member.generation) {
            if (entry.backup_join_group_position.has_value()) {
                return *entry.backup_join_group_position;
            }
            const SequenceNumber group_next {group->next_send_sequence};
            const std::int32_t lag =
                group_next.distance_from(peer_ack.next_send_sequence);
            const std::uint64_t member_next_group_pos = lag >= 0
                    && static_cast<std::uint64_t>(lag)
                        <= group->next_send_position
                ? group->next_send_position - static_cast<std::uint64_t>(lag)
                : group->next_send_position;
            const std::uint64_t join_pos =
                member_next_group_pos >= peer_ack.next_send_position
                ? member_next_group_pos - peer_ack.next_send_position
                : 0U;
            entry.backup_join_group_position = join_pos;
            return join_pos;
        }
    }
    return 0U;
}

[[nodiscard]] bool has_qualifying_probe_clean_ack(
    const GroupAckTrackingSnapshot& tracking, std::uint64_t probe_join_position,
    std::uint64_t probe_start_position) noexcept
{
    if (!tracking.caller_committed || !tracking.authenticated_peer_ack_known
        || tracking.ack_interval_overflow
        || tracking.clean_ack_ranges.empty()) {
        return false;
    }
    const std::uint64_t max_local_end = tracking.clean_ack_ranges.max_end();
    if (max_local_end
        > (std::numeric_limits<std::uint64_t>::max)() - probe_join_position) {
        return true;
    }
    return probe_join_position + max_local_end > probe_start_position;
}

void latch_backup_probe_clean_ack(std::span<const GroupIoMember> members,
    const std::shared_ptr<GroupRecord>& group) noexcept
{
    SRTSOCKET probe_id = SRT_INVALID_SOCK;
    std::uint64_t probe_generation = 0;
    std::uint64_t probe_start_position = 0;
    bool already_observed = false;
    {
        std::lock_guard lock(group->mutex);
        if (group->closed || !group->group_bound_peer_auth
            || group->probe_send_member == SRT_INVALID_SOCK) {
            return;
        }
        probe_id = group->probe_send_member;
        probe_generation = group->probe_send_generation;
        probe_start_position = group->probe_send_start_position;
        already_observed = group->probe_clean_ack_observed;
    }
    if (already_observed) {
        return;
    }
    const auto probe = std::find_if(members.begin(), members.end(),
        [probe_id, probe_generation](const auto& member) {
            return member.id == probe_id
                && member.generation == probe_generation;
        });
    if (probe == members.end() || probe->runtime == nullptr) {
        return;
    }
    const auto health = probe->runtime->response_health();
    const auto tracking = probe->runtime->group_ack_tracking();
    const std::uint64_t join_pos =
        resolve_backup_join_group_position(*probe, group, health.peer_ack);
    if (!has_qualifying_probe_clean_ack(
            tracking, join_pos, probe_start_position)) {
        return;
    }
    std::lock_guard lock(group->mutex);
    if (!group->closed && group->probe_send_member == probe_id
        && group->probe_send_generation == probe_generation
        && group->probe_send_start_position == probe_start_position) {
        group->probe_clean_ack_observed = true;
    }
}

void prune_backup_member_ack_tracking(std::span<const GroupIoMember> members,
    const std::shared_ptr<GroupRecord>& group,
    std::uint64_t prune_group_position) noexcept
{
    if (prune_group_position == 0U) {
        return;
    }
    for (const auto& member : members) {
        if (member.runtime == nullptr) {
            continue;
        }
        const auto health = member.runtime->response_health();
        const std::uint64_t join_pos =
            resolve_backup_join_group_position(member, group, health.peer_ack);
        if (prune_group_position > join_pos) {
            member.runtime->prune_group_ack_tracking_before(
                prune_group_position - join_pos);
        }
    }
}

[[nodiscard]] std::uint64_t shifted_interval_end_containing(
    const CoalescedPositionIntervals& set, std::uint64_t join_position,
    std::uint64_t group_position) noexcept
{
    if (group_position < join_position) {
        return group_position;
    }
    const std::uint64_t local_pos = group_position - join_position;
    const std::uint64_t local_end = set.interval_end_containing(local_pos);
    if (local_end <= local_pos) {
        return group_position;
    }
    return join_position + local_end;
}

void acknowledge_group_bound_backup_replay(
    std::span<const GroupIoMember> members,
    const std::shared_ptr<GroupRecord>& group) noexcept
{
    SRTSOCKET active_id = SRT_INVALID_SOCK;
    std::uint64_t active_generation = 0;
    SRTSOCKET probe_id = SRT_INVALID_SOCK;
    std::uint64_t probe_generation = 0;
    std::uint64_t probe_start_position = 0;
    std::uint64_t effective_floor = 0;
    {
        std::lock_guard lock(group->mutex);
        if (group->closed) {
            return;
        }
        active_id = group->active_send_member;
        active_generation = group->active_send_generation;
        probe_id = group->probe_send_member;
        probe_generation = group->probe_send_generation;
        probe_start_position = group->probe_send_start_position;
        effective_floor = std::max(
            group->replay_confirmed_position, group->replay_abandoned_position);
    }

    const auto active = std::find_if(members.begin(), members.end(),
        [active_id, active_generation](const auto& member) {
            return member.id == active_id
                && member.generation == active_generation;
        });
    if (active == members.end() || active->runtime == nullptr) {
        return;
    }
    const auto active_health = active->runtime->response_health();
    const auto active_tracking = active->runtime->group_ack_tracking();
    const std::uint64_t active_join_pos = resolve_backup_join_group_position(
        *active, group, active_health.peer_ack);

    const auto probe = std::find_if(members.begin(), members.end(),
        [probe_id, probe_generation](const auto& member) {
            return member.id == probe_id
                && member.generation == probe_generation;
        });
    const bool has_probe = probe != members.end() && probe->runtime != nullptr;
    GroupAckTrackingSnapshot probe_tracking {};
    std::uint64_t probe_join_pos = 0;
    if (has_probe) {
        const auto probe_health = probe->runtime->response_health();
        probe_tracking = probe->runtime->group_ack_tracking();
        probe_join_pos = resolve_backup_join_group_position(
            *probe, group, probe_health.peer_ack);
        // Latch probe_clean_ack_observed strictly BEFORE any pruning (either
        // clean retirement or authorized abandonment).
        if (has_qualifying_probe_clean_ack(
                probe_tracking, probe_join_pos, probe_start_position)) {
            std::lock_guard lock(group->mutex);
            if (!group->closed && group->probe_send_member == probe_id
                && group->probe_send_generation == probe_generation
                && group->probe_send_start_position == probe_start_position) {
                group->probe_clean_ack_observed = true;
            }
        }
    }

    std::uint64_t abandoned_prune_position = 0;
    // Authorized abandonment (condition 2): sole surviving ahead-joiner member
    // when all earlier-covering members are dead. Never advances
    // replay_confirmed_position across the unconfirmed gap.
    if (!has_probe && probe_id == SRT_INVALID_SOCK && !active->terminal
        && active_join_pos > effective_floor) {
        std::lock_guard lock(group->mutex);
        const std::uint64_t live_floor = std::max(
            group->replay_confirmed_position, group->replay_abandoned_position);
        if (!group->closed && group->active_send_member == active_id
            && group->active_send_generation == active_generation
            && group->probe_send_member == SRT_INVALID_SOCK
            && group->members.size() == 1U && live_floor == effective_floor) {
            const SequenceNumber abandoned_seq =
                SequenceNumber {group->initial_sequence}.advanced(
                    static_cast<std::uint32_t>(active_join_pos));
            group->replay_history.acknowledge_before(abandoned_seq);
            if (group->note_group_bound_replay_abandonment(active_join_pos)) {
                const auto replay_first =
                    group->replay_history.first_sequence();
                group->replay_first_sequence = replay_first
                    ? std::optional<std::uint32_t> {replay_first->value()}
                    : std::nullopt;
                effective_floor = active_join_pos;
                abandoned_prune_position = active_join_pos;
            }
        }
    }

    struct AuthMember {
        const GroupAckTrackingSnapshot* tracking = nullptr;
        std::uint64_t join_pos = 0;
    };
    std::array<AuthMember, 2> auth {};
    std::size_t auth_count = 0;
    auth[auth_count++] = {&active_tracking, active_join_pos};
    if (probe_id != SRT_INVALID_SOCK) {
        if (!has_probe) {
            if (abandoned_prune_position != 0U) {
                prune_backup_member_ack_tracking(
                    members, group, abandoned_prune_position);
            }
            return;
        }
        auth[auth_count++] = {&probe_tracking, probe_join_pos};
    }

    bool all_eligible = true;
    for (std::size_t index = 0; index < auth_count; ++index) {
        const auto& m = auth[index];
        if (!m.tracking->caller_committed
            || !m.tracking->authenticated_peer_ack_known
            || m.tracking->ack_interval_overflow
            || m.join_pos > effective_floor) {
            all_eligible = false;
            break;
        }
    }

    std::uint64_t clean_end = effective_floor;
    if (all_eligible) {
        std::uint64_t cursor = effective_floor;
        for (;;) {
            // Condition (1): at least one authoritative member has clean ACK
            // evidence covering cursor.
            std::uint64_t clean_step = cursor;
            for (std::size_t index = 0; index < auth_count; ++index) {
                clean_step = std::max(clean_step,
                    shifted_interval_end_containing(
                        auth[index].tracking->clean_ack_ranges,
                        auth[index].join_pos, cursor));
            }
            if (clean_step == cursor) {
                break;
            }
            // Condition (2): every authoritative member either cleanly
            // confirmed cursor or already abandoned its local copy.
            std::uint64_t step = clean_step;
            bool all_covered = true;
            for (std::size_t index = 0; index < auth_count; ++index) {
                const std::uint64_t cover =
                    std::max(shifted_interval_end_containing(
                                 auth[index].tracking->clean_ack_ranges,
                                 auth[index].join_pos, cursor),
                        shifted_interval_end_containing(
                            auth[index].tracking->sender_dropped_ranges,
                            auth[index].join_pos, cursor));
                if (cover == cursor) {
                    all_covered = false;
                    break;
                }
                step = std::min(step, cover);
            }
            if (!all_covered || step == cursor) {
                break;
            }
            cursor = step;
        }
        clean_end = cursor;
    }

    std::optional<SequenceNumber> confirmed_sequence;
    std::uint64_t clean_prune_position = 0;
    if (clean_end > effective_floor) {
        std::lock_guard lock(group->mutex);
        const std::uint64_t live_floor = std::max(
            group->replay_confirmed_position, group->replay_abandoned_position);
        if (!group->closed && group->active_send_member == active_id
            && group->active_send_generation == active_generation
            && group->probe_send_member == probe_id
            && group->probe_send_generation == probe_generation
            && live_floor == effective_floor) {
            const SequenceNumber confirmed =
                SequenceNumber {group->initial_sequence}.advanced(
                    static_cast<std::uint32_t>(clean_end));
            group->replay_confirmed_position = clean_end;
            group->replay_acknowledged_sequence = confirmed.value();
            if (group->replay_confirmed_position
                >= group->replay_abandoned_position) {
                group->replay_abandoned_before.reset();
            }
            group->replay_history.acknowledge_before(confirmed);
            const auto replay_first = group->replay_history.first_sequence();
            group->replay_first_sequence = replay_first
                ? std::optional<std::uint32_t> {replay_first->value()}
                : std::nullopt;
            confirmed_sequence = confirmed;
            clean_prune_position = clean_end;
        }
    }

    const std::uint64_t prune_position =
        std::max(abandoned_prune_position, clean_prune_position);
    if (prune_position != 0U) {
        prune_backup_member_ack_tracking(members, group, prune_position);
    }
    if (confirmed_sequence.has_value()) {
        for (const auto& member : members) {
            if (member.terminal || member.runtime == nullptr) {
                continue;
            }
            if ((member.id == active_id
                    && member.generation == active_generation)
                || (member.id == probe_id
                    && member.generation == probe_generation)) {
                continue;
            }
            member.runtime->sync_backup_standby(*confirmed_sequence);
        }
    }
}

void acknowledge_backup_replay(std::span<const GroupIoMember> members,
    const std::shared_ptr<GroupRecord>& group) noexcept
{
    bool group_bound = false;
    {
        std::lock_guard lock(group->mutex);
        group_bound = group->group_bound_peer_auth;
    }
    if (group_bound) {
        acknowledge_group_bound_backup_replay(members, group);
        return;
    }
    SRTSOCKET active_id = SRT_INVALID_SOCK;
    std::uint64_t active_generation = 0;
    SRTSOCKET probe_id = SRT_INVALID_SOCK;
    std::uint64_t probe_generation = 0;
    SequenceNumber acknowledged{};
    {
        std::lock_guard lock(group->mutex);
        active_id = group->active_send_member;
        active_generation = group->active_send_generation;
        probe_id = group->probe_send_member;
        probe_generation = group->probe_send_generation;
        acknowledged = group->backup_replay_boundary();
    }

    const auto active = std::find_if(
        members.begin(), members.end(),
        [active_id, active_generation](const auto& member) {
            return member.id == active_id
                && member.generation == active_generation;
        });
    if (active == members.end()) {
        return;
    }
    const auto active_ack = active->runtime->response_health().peer_ack;
    auto common_progress = active_ack.progress_from(acknowledged);

    const auto probe = std::find_if(
        members.begin(), members.end(),
        [probe_id, probe_generation](const auto& member) {
            return member.id == probe_id
                && member.generation == probe_generation;
        });
    if (probe != members.end()) {
        const auto probe_ack = probe->runtime->response_health().peer_ack;
        common_progress =
            std::min(common_progress, probe_ack.progress_from(acknowledged));
    }
    {
        std::lock_guard lock(group->mutex);
        if (group->closed || group->active_send_member != active_id
            || group->active_send_generation != active_generation
            || group->probe_send_member != probe_id
            || group->probe_send_generation != probe_generation) {
            return;
        }
        // A sole surviving later joiner can confirm its own suffix. Record
        // the unreachable prefix as loss before retiring the confirmed suffix.
        const auto join = active_ack.initial_sequence();
        if (common_progress == 0 && !active->terminal
            && probe_id == SRT_INVALID_SOCK && group->members.size() == 1
            && join.distance_from(acknowledged) > 0
            && active_ack.progress_from(join) > 0) {
            const auto prior_messages = group->replay_history.size();
            const auto prior_bytes = group->replay_history.buffered_bytes();
            group->replay_history.acknowledge_before(join);
            group->note_backup_replay_abandonment(join,
                prior_messages - group->replay_history.size(),
                prior_bytes - group->replay_history.buffered_bytes());
            acknowledged = join;
            common_progress = active_ack.progress_from(join);
        }
        if (common_progress == 0) {
            return;
        }

        acknowledged =
            acknowledged.advanced(static_cast<std::uint32_t>(common_progress));
        group->replay_history.acknowledge_before(acknowledged);
        const auto replay_first = group->replay_history.first_sequence();
        group->replay_acknowledged_sequence = acknowledged.value();
        group->replay_abandoned_before.reset();
        group->replay_first_sequence = replay_first
            ? std::optional<std::uint32_t> {replay_first->value()}
            : std::nullopt;
    }
    for (const auto& member : members) {
        if (member.terminal || member.runtime == nullptr) {
            continue;
        }
        if ((member.id == active_id && member.generation == active_generation)
            || (member.id == probe_id
                && member.generation == probe_generation)) {
            continue;
        }
        member.runtime->sync_backup_standby(acknowledged);
    }
}

[[nodiscard]] MessageIoResult prepare_backup_member(
    const GroupIoMember& member,
    const std::shared_ptr<GroupRecord>& group,
    SequenceNumber target_sequence) noexcept
{
    const RuntimeResponseHealth health =
        member.runtime->response_health();
    SequenceNumber acknowledged{};
    std::optional<SequenceNumber> abandoned;
    {
        std::lock_guard lock(group->mutex);
        acknowledged = SequenceNumber{
            group->replay_acknowledged_sequence};
        abandoned = group->replay_abandoned_before;
    }

    SequenceNumber cursor = health.next_send_sequence;
    if (member.backup_replay_join_sequence == cursor) {
        const auto first = group->replay_history.first_sequence();
        // A join can spend long enough in the handshake for its original
        // replay start to be evicted. Announce that gap on the new path before
        // replay. Established paths still fail if their history is missing.
        if (first && first->distance_from(acknowledged) > 0)
            acknowledged = *first;
        if (abandoned)
            acknowledged = *abandoned;
    }
    if (cursor.distance_from(acknowledged) < 0) {
        // Retire the acknowledged or evicted prefix before replay. The ordered
        // DROPREQ covers the old tail and any unsent gap before DATA resumes.
        const auto retired = member.runtime->retire_group_prefix(acknowledged);
        if (retired.status != MessageIoStatus::success) {
            return retired;
        }
        cursor = retired.next_sequence;
    }

    if (cursor == target_sequence) {
        return {
            .status = MessageIoStatus::success,
            .next_sequence = target_sequence,
        };
    }
    if (target_sequence.distance_from(cursor) <= 0) {
        return {.status = MessageIoStatus::invalid_state};
    }

    std::array<std::byte, maximum_data_payload_size> scratch{};
    GroupReplayBuffer::Cursor replay_cursor;
    if (!group->replay_history.begin_at(cursor, replay_cursor)) {
        return {.status = MessageIoStatus::invalid_state};
    }
    while (cursor != target_sequence) {
        GroupReplayMessage replay;
        std::size_t payload_size = 0;
        if (!group->replay_history.copy_next(
                replay_cursor, scratch, replay, payload_size)
            || replay.first_sequence != cursor
            || replay.next_sequence.distance_from(target_sequence) > 0) {
            // The bounded history no longer covers this member's gap. Sending
            // newer data would create an unrecoverable hole at the receiver.
            return {.status = MessageIoStatus::invalid_state};
        }
        const auto result = member.runtime->queue_group_message(
            std::span {scratch}.first(payload_size), replay.first_sequence,
            replay.message_number, replay.source_time_microseconds,
            replay.in_order, replay.ttl_milliseconds);
        if (result.status != MessageIoStatus::success) {
            return result;
        }
        if (result.next_sequence != replay.next_sequence) {
            return {.status = MessageIoStatus::invalid_state};
        }
        cursor = result.next_sequence;
    }
    return {
        .status = MessageIoStatus::success,
        .next_sequence = target_sequence,
    };
}

[[nodiscard]] MessageIoResult prepare_broadcast_member(
    const GroupIoMember& member, SequenceNumber target_sequence) noexcept
{
    const auto health = member.runtime->response_health();
    const SequenceNumber cursor = health.next_send_sequence;
    if (cursor == target_sequence) {
        return {
            .status = MessageIoStatus::success,
            .next_sequence = target_sequence,
        };
    }
    if (target_sequence.distance_from(cursor) <= 0) {
        return {.status = MessageIoStatus::invalid_state};
    }
    // Broadcast has no replay history for a member that missed a send. Keep
    // its buffered earlier data intact while it is congested. Once drained,
    // issue a DROPREQ for the skipped prefix before this path rejoins.
    if (!health.send_buffer_empty) {
        return {.status = MessageIoStatus::would_block};
    }
    return member.runtime->skip_group_sequences(target_sequence);
}

void clear_backup_probe(GroupRecord& group) noexcept
{
    group.clear_backup_probe();
}

void set_backup_authority_locked(
    GroupRecord& group, const GroupIoMember& member, std::uint64_t now) noexcept
{
    if (group.active_send_member == member.id
        && group.active_send_generation == member.generation)
        return;
    group.active_send_member = member.id;
    group.active_send_generation = member.generation;
    group.active_send_since_microseconds = now;
    group.active_send_observed_since_microseconds =
        group_statistics_now_microseconds();
    ++group.send_authority_revision;
    clear_backup_probe(group);
}

[[nodiscard]] BackupSendPlan order_backup_members(
    std::span<GroupIoMember> members, const std::shared_ptr<GroupRecord>& group,
    SequenceNumber first_sequence) noexcept
{
    const auto preferred = [](const GroupIoMember& left,
                               const GroupIoMember& right) {
        return left.weight != right.weight
            ? left.weight > right.weight
            : left.id < right.id;
    };
    std::sort(members.begin(), members.end(), preferred);

    SRTSOCKET active_id = SRT_INVALID_SOCK;
    std::uint64_t active_generation = 0;
    std::uint64_t active_since = 0;
    SRTSOCKET probe_id = SRT_INVALID_SOCK;
    std::uint64_t probe_generation = 0;
    std::uint64_t probe_since = 0;
    SequenceNumber probe_start{};
    std::uint64_t probe_start_position = 0;
    bool probe_clean_ack_observed = false;
    bool group_bound = false;
    std::uint64_t effective_floor = 0;
    std::uint64_t first_position = 0;
    SequenceNumber replay_boundary {};
    {
        std::lock_guard lock(group->mutex);
        active_id = group->active_send_member;
        active_generation = group->active_send_generation;
        active_since = group->active_send_since_microseconds;
        probe_id = group->probe_send_member;
        probe_generation = group->probe_send_generation;
        probe_since = group->probe_send_since_microseconds;
        probe_start = SequenceNumber{
            group->probe_send_start_sequence};
        probe_start_position = group->probe_send_start_position;
        probe_clean_ack_observed = group->probe_clean_ack_observed;
        group_bound = group->group_bound_peer_auth;
        effective_floor = std::max(
            group->replay_confirmed_position, group->replay_abandoned_position);
        first_position = group->next_send_position;
        replay_boundary = group->backup_replay_boundary();
    }
    const auto active = std::find_if(
        members.begin(), members.end(),
        [active_id, active_generation](const auto& member) {
            return member.id == active_id
                && member.generation == active_generation;
        });
    if (active == members.end()) {
        if (group_bound && members.size() > 1U) {
            // Section 5.4: when selecting a new authority on failover, prefer
            // committed members covering effective_floor (zero-loss eligible)
            // over ahead-joiners or uncommitted members, preserving weight order
            // within each tier.
            std::stable_partition(members.begin(), members.end(),
                [&](const GroupIoMember& member) {
                    if (member.terminal || member.runtime == nullptr) {
                        return false;
                    }
                    const auto health = member.runtime->response_health();
                    const auto tracking = member.runtime->group_ack_tracking();
                    const std::uint64_t join_pos =
                        resolve_backup_join_group_position(
                            member, group, health.peer_ack);
                    return tracking.caller_committed
                        && !tracking.ack_interval_overflow
                        && join_pos <= effective_floor;
                });
        }
        std::lock_guard lock(group->mutex);
        clear_backup_probe(*group);
        return {};
    }

    active->response_health = active->runtime->response_health();

    const bool responsive = backup_member_responsive(active->response_health,
        active_since, backup_stability_timeout(*active));
    // Keep the current authority first even after its response deadline. A
    // locally accepted send is not evidence that another path recovered, so
    // failover and failback both use the same parallel ACK-qualified probe.
    // This also prevents an unreachable higher-weight path from repeatedly
    // stealing authority from a healthy replacement merely because its local
    // send buffer still accepts packets.
    std::rotate(members.begin(), active, std::next(active));

    auto probe = std::find_if(members.begin(), members.end(),
        [probe_id, probe_generation](const auto& member) {
            return member.id == probe_id
                && member.generation == probe_generation;
        });
    auto candidate = members.end();
    if (probe != members.end()) {
        // A fallback probe is no longer needed after the preferred current
        // authority recovers. Cancel before qualification, including when the
        // candidate already has ACK progress and a complete interval. A probe
        // toward a better-priority path still follows normal failback gating.
        if (responsive && preferred(members.front(), *probe)) {
            std::lock_guard lock(group->mutex);
            if (!group->closed && group->active_send_member == active_id
                && group->active_send_generation == active_generation
                && group->probe_send_member == probe_id
                && group->probe_send_generation == probe_generation) {
                clear_backup_probe(*group);
            }
            return {};
        }
        probe->response_health = probe->runtime->response_health();
        const std::uint64_t timeout = backup_stability_timeout(*probe);
        const std::uint64_t probe_now = probe->response_health.now_microseconds;
        const bool elapsed =
            probe_now >= probe_since && probe_now - probe_since >= timeout;
        const bool response_recent =
            backup_member_responsive(probe->response_health, 0U, timeout);
        bool qualified = false;
        if (group_bound) {
            const auto probe_tracking = probe->runtime->group_ack_tracking();
            const std::uint64_t probe_join_pos =
                resolve_backup_join_group_position(
                    *probe, group, probe->response_health.peer_ack);
            const bool authenticated_fresh =
                probe->response_health.last_authenticated_peer_control_known
                && probe_now
                    >= probe->response_health
                           .last_authenticated_peer_control_microseconds
                && (probe_now
                       - probe->response_health
                           .last_authenticated_peer_control_microseconds)
                    <= timeout;
            const bool live_clean_ack = has_qualifying_probe_clean_ack(
                probe_tracking, probe_join_pos, probe_start_position);
            const bool covers_replay = probe_join_pos <= effective_floor;
            qualified = elapsed && response_recent && authenticated_fresh
                && probe_tracking.caller_committed
                && !probe_tracking.ack_interval_overflow && covers_replay
                && (probe_clean_ack_observed || live_clean_ack);
        } else {
            const auto probe_ack = probe->response_health.peer_ack;
            const bool acknowledged = probe_ack.progress_from(probe_start) > 0
                && probe_ack.covers_start(replay_boundary);
            qualified = elapsed && acknowledged && response_recent;
        }
        if (qualified) {
            const SRTSOCKET promoted_id = probe->id;
            const std::uint64_t promoted_generation = probe->generation;
            bool promoted = false;
            {
                std::lock_guard lock(group->mutex);
                if (!group->closed && group->active_send_member == active_id
                    && group->active_send_generation == active_generation
                    && group->probe_send_member == promoted_id
                    && group->probe_send_generation == promoted_generation
                    && (!group_bound
                        || group->probe_send_start_position
                            == probe_start_position)) {
                    ++group->send_authority_revision;
                    group->active_send_observed_since_microseconds =
                        group_statistics_now_microseconds();
                    group->active_send_member = promoted_id;
                    group->active_send_generation = promoted_generation;
                    group->active_send_since_microseconds = probe_now;
                    clear_backup_probe(*group);
                    promoted = true;
                }
            }
            if (promoted) {
                probe = std::find_if(members.begin(), members.end(),
                    [promoted_id, promoted_generation](const auto& member) {
                        return member.id == promoted_id
                            && member.generation == promoted_generation;
                    });
                std::rotate(members.begin(), probe, std::next(probe));
                return {};
            }

            // A concurrent group update invalidated the qualification
            // snapshot. Keep the old active member authoritative for this
            // send; the next call will build a fresh plan.
            return {};
        }

        // A probe that cannot qualify must not monopolize recovery when
        // another path is available. Walk priority order cyclically, skipping
        // the current authority. A healthy authority still permits only
        // better-priority failback candidates. ACK qualification above wins
        // before rotation at the exact interval boundary.
        if (elapsed) {
            auto next = std::next(probe);
            if (next == members.end()) {
                next = std::next(members.begin());
            }
            while (next != probe) {
                if (!responsive || preferred(*next, members.front())) {
                    candidate = next;
                    break;
                }
                if (++next == members.end()) {
                    next = std::next(members.begin());
                }
            }
        }
        if (candidate == members.end()) {
            if (probe != std::next(members.begin())) {
                std::rotate(
                    std::next(members.begin()), probe, std::next(probe));
            }
            return {
                .probe_member = probe_id,
                .probe_generation = probe_generation,
            };
        }
    } else {
        // A better path is first exercised in parallel while an active path
        // is responsive. After its response deadline, exercise the best
        // alternative, including one with a lower configured weight.
        candidate = responsive
            ? std::find_if(std::next(members.begin()), members.end(),
                  [&members, &preferred](const auto& member) {
                      return preferred(member, members.front());
                  })
            : std::next(members.begin());
    }
    if (candidate == members.end()) {
        std::lock_guard lock(group->mutex);
        clear_backup_probe(*group);
        return {};
    }
    const auto candidate_health = candidate->runtime->response_health();
    {
        std::lock_guard lock(group->mutex);
        if (group->closed || group->active_send_member != active_id
            || group->active_send_generation != active_generation
            || group->probe_send_member != probe_id
            || group->probe_send_generation != probe_generation) {
            return {};
        }
        group->probe_send_observed_since_microseconds =
            group_statistics_now_microseconds();
        group->probe_send_member = candidate->id;
        group->probe_send_generation = candidate->generation;
        group->probe_send_since_microseconds =
            candidate_health.now_microseconds;
        group->probe_send_start_sequence = first_sequence.value();
        group->probe_send_start_position = first_position;
        group->probe_clean_ack_observed = false;
    }
    const SRTSOCKET candidate_id = candidate->id;
    const std::uint64_t candidate_generation = candidate->generation;
    auto relocated = std::find_if(
        members.begin(), members.end(),
        [candidate_id, candidate_generation](const auto& member) {
            return member.id == candidate_id
                && member.generation == candidate_generation;
        });
    if (relocated != std::next(members.begin())) {
        std::rotate(
            std::next(members.begin()), relocated, std::next(relocated));
    }
    return {
        .probe_member = candidate_id,
        .probe_generation = candidate_generation,
    };
}

[[nodiscard]] SRT_ERRNO result_error(
    const MessageIoResult& result, bool sending) noexcept
{
    switch (result.status) {
    case MessageIoStatus::would_block:
        return sending ? SRT_EASYNCSND : SRT_EASYNCRCV;
    case MessageIoStatus::timeout:
        return SRT_ETIMEOUT;
    case MessageIoStatus::local_closed:
        return SRT_ESCLOSED;
    case MessageIoStatus::peer_closed:
    case MessageIoStatus::broken:
        return SRT_ECONNLOST;
    case MessageIoStatus::peer_error:
        return SRT_EPEERERR;
    case MessageIoStatus::buffer_too_small:
        return SRT_ELARGEMSG;
    case MessageIoStatus::invalid_state:
        return SRT_EINVOP;
    case MessageIoStatus::success:
        return SRT_SUCCESS;
    }
    return SRT_EUNKNOWN;
}

void fill_group_data(
    const std::shared_ptr<GroupRecord>& group,
    SRT_MSGCTRL* control,
    SRT_SOCKGROUPDATA* requested_data,
    std::size_t requested_capacity,
    bool report_size_without_buffer) noexcept
{
    if (control == nullptr) {
        return;
    }
    control->grpdata = nullptr;
    control->grpdata_size = 0U;
    if (requested_data == nullptr && !report_size_without_buffer) {
        return;
    }
    std::lock_guard lock(group->mutex);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (group->live_ag1_receive) {
        const auto generations = group->live_generations_locked();
        const auto count = static_cast<std::size_t>(generations[0] != 0)
            + static_cast<std::size_t>(generations[1] != 0);
        control->grpdata_size = count;
        if (requested_data && requested_capacity >= count) {
            std::size_t output_index = 0;
            for (std::size_t index = 0; index < generations.size(); ++index)
                if (generations[index])
                    requested_data[output_index++] =
                        group->live_ag1_slots[index].row;
            control->grpdata = requested_data;
        }
        return;
    }
#endif
    control->grpdata_size = group->members.size();
    if (requested_data == nullptr
        || requested_capacity < group->members.size()) {
        return;
    }
    std::transform(group->members.begin(), group->members.end(),
        requested_data, [](const GroupMemberSnapshot& member) {
            return member.public_data;
        });
    control->grpdata = requested_data;
}

[[nodiscard]] ReadinessSignal::Clock::time_point io_deadline(
    std::int32_t timeout_milliseconds,
    ReadinessSignal::Clock::time_point from =
        ReadinessSignal::Clock::now()) noexcept
{
    return timeout_milliseconds < 0
        ? ReadinessSignal::Clock::time_point::max()
        : from + std::chrono::milliseconds {timeout_milliseconds};
}

[[nodiscard]] GroupReceiveReadiness inspect_group_readiness(
    std::span<const GroupIoMember> members, SequenceNumber expected)
{
    GroupReceiveReadiness readiness;
    if (members.empty()) {
        readiness.terminal_error = true;
        return readiness;
    }
    // Mirror the receiver's gap skips without changing its logical cursor.
    // Retire only the prefix already consumed by the real group cursor.
    bool retire_consumed_prefix = true;
    for (;;) {
        const GroupReceiveDecision decision =
            inspect_group_receive(members, expected, retire_consumed_prefix);
        retire_consumed_prefix = false;
        if (decision.selected != nullptr) {
            readiness.message_ready = true;
            return readiness;
        }
        if (!decision.skip_to.has_value()) {
            readiness.next_delivery = decision.next_delivery;
            readiness.terminal_error =
                !decision.live_member && !decision.next_delivery.has_value();
            return readiness;
        }
        if (decision.skip_to->distance_from(expected) <= 0) {
            return readiness;
        }
        expected = *decision.skip_to;
    }
}

} // namespace

int send_message(
    SocketRecord* socket,
    const char* buffer,
    int length,
    SRT_MSGCTRL* control) noexcept
{
    if (buffer == nullptr || length <= 0) {
        return fail(SRT_EINVPARAM);
    }
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    SRT_MSGCTRL local_control = control == nullptr
        ? srt_msgctrl_default
        : *control;
    if (!valid_single_socket_control(local_control)
        || local_control.srctime < 0) {
        return fail(SRT_EINVALMSGAPI);
    }
    std::shared_ptr<ConnectionRuntime> runtime;
    bool blocking = true;
    std::int32_t timeout_milliseconds = -1;
    std::int32_t maximum_payload_size = 0;
    bool message_api = true;
    bool live_message_mode = true;
    bool control_profile = false;
    std::int64_t open_time = 0;
    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CLOSED) {
            return fail(SRT_EINVSOCK);
        }
        if (socket->state == SRTS_BROKEN) {
            return fail(SRT_ECONNLOST);
        }
        if (socket->state != SRTS_CONNECTED
            || socket->runtime == nullptr) {
            return fail(SRT_ENOCONN);
        }
        runtime = socket->runtime;
        open_time = socket->open_time_microseconds;
        blocking = socket->public_options.send_synchronous;
        timeout_milliseconds =
            socket->public_options.send_timeout_milliseconds;
        maximum_payload_size =
            socket->public_options.maximum_payload_size;
        message_api =
            socket->public_options.message_api;
        live_message_mode = uses_live_message_size(*socket);
        control_profile = socket->native_options.control_profile();
    }
    if (control_profile && local_control.msgttl >= 0) {
        return fail(SRT_EINVALMSGAPI);
    }
    if (live_message_mode && length > maximum_payload_size) {
        return fail(SRT_EINVALMSGAPI);
    }
    // Haivision SRT 1.5.7 rejects a source time before the start time that
    // srt_connection_time reports. A later one before the timestamp origin
    // (connection start, or the group's origin) is still sent as timestamp 0.
    if (local_control.srctime != 0 && local_control.srctime < open_time) {
        return fail(SRT_EINVALMSGAPI);
    }

    const auto bytes = std::as_bytes(std::span{
        buffer, static_cast<std::size_t>(length)});
    const auto result = message_api
        ? runtime->queue_message(bytes,
              local_control.srctime,
              local_control.inorder != 0,
              blocking, timeout_milliseconds,
              local_control.msgttl)
        : runtime->queue_stream(bytes, blocking,
              timeout_milliseconds);
    return map_send_result(result,
        control);
}

int receive_message(
    SocketRecord* socket,
    char* buffer,
    int length,
    SRT_MSGCTRL* control) noexcept
{
    if (buffer == nullptr || length <= 0) {
        return fail(SRT_EINVPARAM);
    }
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    std::shared_ptr<ConnectionRuntime> runtime;
    bool blocking = true;
    std::int32_t timeout_milliseconds = -1;
    std::int32_t maximum_payload_size = 0;
    bool message_api = true;
    bool live_message_mode = true;
    {
        std::lock_guard lock(socket->mutex);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (socket->live_ag1_prepared
            && socket->live_ag1_prepared->published_generation() != 0)
            return fail(SRT_EINVOP); // The Group owns the receive cursor.
#endif
        if (socket->state == SRTS_CLOSED) {
            return fail(SRT_EINVSOCK);
        }
        // A terminal peer state does not invalidate already buffered input.
        // Let the runtime drain it before exposing message ECONNLOST or
        // stream EOF to the application.
        if (socket->state == SRTS_BROKEN && socket->runtime == nullptr) {
            return fail(SRT_ECONNLOST);
        }
        if ((socket->state != SRTS_CONNECTED && socket->state != SRTS_BROKEN)
            || socket->runtime == nullptr) {
            return fail(SRT_ENOCONN);
        }
        runtime = socket->runtime;
        blocking = socket->public_options.receive_synchronous;
        timeout_milliseconds =
            socket->public_options.receive_timeout_milliseconds;
        maximum_payload_size = socket->public_options.maximum_payload_size;
        message_api = socket->public_options.message_api;
        live_message_mode = uses_live_message_size(*socket);
    }
    // Haivision's LiveCC validates the application buffer against the
    // configured maximum payload before inspecting the receive queue.
    // Reject without consuming the due message so a correctly sized retry
    // can still drain it, including after peer shutdown.
    if (live_message_mode && length < maximum_payload_size) {
        return fail(SRT_EINVALMSGAPI);
    }

    auto bytes = std::as_writable_bytes(std::span{
        buffer, static_cast<std::size_t>(length)});
    const auto result = message_api
        ? runtime->receive_message(bytes, blocking, timeout_milliseconds,
              ShortMessageBuffer::truncate_message)
        : runtime->receive_stream(bytes, blocking, timeout_milliseconds);
    return map_receive_result(result, control);
}

namespace {

struct BackupRecheckDelays {
    std::uint64_t response_delay = 0;
    std::uint64_t probe_delay = 0;
};

// Pending Backup deadlines measured from now: both the current active member's
// response deadline (when packets are outstanding) and the active probe's
// stability deadline (even when the active send buffer is empty).
[[nodiscard]] BackupRecheckDelays backup_recheck_delay(
    std::span<GroupIoMember> members,
    const std::shared_ptr<GroupRecord>& group) noexcept
{
    SRTSOCKET active_id = SRT_INVALID_SOCK;
    std::uint64_t active_generation = 0;
    std::uint64_t active_since = 0;
    SRTSOCKET probe_id = SRT_INVALID_SOCK;
    std::uint64_t probe_generation = 0;
    std::uint64_t probe_since = 0;
    {
        std::lock_guard lock(group->mutex);
        active_id = group->active_send_member;
        active_generation = group->active_send_generation;
        active_since = group->active_send_since_microseconds;
        probe_id = group->probe_send_member;
        probe_generation = group->probe_send_generation;
        probe_since = group->probe_send_since_microseconds;
    }
    BackupRecheckDelays delays {};
    const auto active = std::find_if(members.begin(), members.end(),
        [active_id, active_generation](const auto& member) {
            return member.id == active_id
                && member.generation == active_generation;
        });
    if (active != members.end() && active->runtime != nullptr) {
        active->response_health = active->runtime->response_health();
        const auto& health = active->response_health;
        if (health.outstanding_since_microseconds.has_value()) {
            const std::uint64_t reference =
                std::max({active_since, health.last_response_microseconds,
                    *health.outstanding_since_microseconds});
            const std::uint64_t deadline =
                reference + backup_stability_timeout(*active);
            // A missed deadline was already acted on by the caller's own
            // decision. Otherwise wake one millisecond after it: the decision
            // uses "exceeded".
            if (deadline > health.now_microseconds) {
                delays.response_delay =
                    deadline - health.now_microseconds + 1'000U;
            }
        }
    }
    if (probe_id != SRT_INVALID_SOCK) {
        const auto probe = std::find_if(members.begin(), members.end(),
            [probe_id, probe_generation](const auto& member) {
                return member.id == probe_id
                    && member.generation == probe_generation;
            });
        if (probe != members.end() && probe->runtime != nullptr) {
            probe->response_health = probe->runtime->response_health();
            const std::uint64_t probe_now =
                probe->response_health.now_microseconds;
            const std::uint64_t probe_deadline =
                probe_since + backup_stability_timeout(*probe);
            if (probe_deadline > probe_now) {
                delays.probe_delay = probe_deadline - probe_now + 1'000U;
            }
        }
    }
    return delays;
}

constexpr std::uint64_t backup_join_retry_microseconds = 5'000U;
enum class BackupRecheck { response_deadline, probe_deadline, join };

void clear_backup_recheck_pending_locked(GroupRecord& group,
    BackupRecheck reason, std::optional<std::uint64_t> token) noexcept
{
    if (reason == BackupRecheck::join) {
        group.backup_join_recheck_scheduled = false;
        return;
    }
    if (reason == BackupRecheck::probe_deadline) {
        if (!token.has_value() || group.backup_probe_recheck_token == *token) {
            group.backup_probe_recheck_scheduled = false;
        }
        return;
    }
    if (!token.has_value() || group.backup_recheck_token == *token) {
        group.backup_recheck_scheduled = false;
    }
}

void schedule_backup_recheck(const std::shared_ptr<GroupRecord>& group,
    std::uint64_t delay_microseconds,
    BackupRecheck reason = BackupRecheck::response_deadline) noexcept;

// Runs the Backup failover decision without new application data. When the
// active member has missed its response deadline or an active probe reaches
// its stability deadline, the decision runs without waiting for the next group
// send. If the send lock is contended while a probe is active, re-arm a retry
// so a probe-deadline wakeup is never lost.
void recheck_backup_group_impl(const std::shared_ptr<GroupRecord>& group,
    BackupRecheck reason,
    std::optional<std::uint64_t> token = std::nullopt) noexcept
{
    if (group == nullptr) {
        return;
    }
    std::unique_lock io_lock(group->send_mutex, std::try_to_lock);
    bool may_need_cold_replay = false;
    bool has_active_probe = false;
    {
        std::lock_guard lock(group->mutex);
        clear_backup_recheck_pending_locked(*group, reason, token);
        if (group->closed || group->type != SRT_GTYPE_BACKUP
            || group->dispatch != nullptr) {
            return;
        }
        may_need_cold_replay = group->replay_first_sequence.has_value()
            && group->active_send_member == SRT_INVALID_SOCK;
        has_active_probe = group->probe_send_member != SRT_INVALID_SOCK;
    }
    if (!io_lock.owns_lock()) {
        if (may_need_cold_replay) {
            schedule_backup_recheck(
                group, backup_join_retry_microseconds, BackupRecheck::join);
        }
        if (has_active_probe) {
            schedule_backup_recheck(group, backup_join_retry_microseconds,
                BackupRecheck::probe_deadline);
        }
        return;
    }
    bool retry_cold_replay = false;
    BackupRecheckDelays delays {};
    try {
        GroupIoSnapshotBuffer<GroupIoMember> members = group_members(group);
        if (members.empty()) {
            return;
        }
        acknowledge_backup_replay(members.view(), group);
        SequenceNumber target {};
        {
            std::lock_guard lock(group->mutex);
            if (group->closed) {
                return;
            }
            target = SequenceNumber {group->next_send_sequence};
        }
        const BackupSendPlan plan =
            order_backup_members(members.view(), group, target);
        if (plan.probe_member != SRT_INVALID_SOCK) {
            const auto probe = std::find_if(
                members.begin(), members.end(), [&plan](const auto& member) {
                    return member.id == plan.probe_member
                        && member.generation == plan.probe_generation;
                });
            if (probe != members.end()) {
                const auto result =
                    prepare_backup_member(*probe, group, target);
                if (result.status != MessageIoStatus::success
                    && result.status != MessageIoStatus::would_block) {
                    // Leave fallback to the next send, which owns member
                    // retirement; only withdraw a probe that cannot catch up.
                    std::lock_guard lock(group->mutex);
                    if (group->probe_send_member == plan.probe_member
                        && group->probe_send_generation
                            == plan.probe_generation) {
                        clear_backup_probe(*group);
                    }
                }
            }
        }
        if (may_need_cold_replay) {
            // No old authority remains to qualify a probe. Catch up the best
            // newly joined path, and retry after its ACKs free queue capacity.
            for (const auto& member : members) {
                if (member.terminal || !member.backup_replay_join_sequence)
                    continue;
                const auto result =
                    prepare_backup_member(member, group, target);
                if (result.status == MessageIoStatus::would_block) {
                    retry_cold_replay = true;
                    break;
                }
                if (result.status != MessageIoStatus::success)
                    continue;
                const auto now =
                    member.runtime->response_health().now_microseconds;
                std::lock_guard lock(group->mutex);
                const auto current = std::find_if(group->members.begin(),
                    group->members.end(), [&member](const auto& entry) {
                        return entry.public_data.id == member.id
                            && entry.generation == member.generation
                            && entry.public_data.sockstate == SRTS_CONNECTED;
                    });
                if (!group->closed
                    && group->active_send_member == SRT_INVALID_SOCK
                    && current != group->members.end()) {
                    set_backup_authority_locked(*group, member, now);
                }
                break;
            }
        }
        if (!retry_cold_replay) {
            delays = backup_recheck_delay(members.view(), group);
        }
    } catch (...) {
        return;
    }
    io_lock.unlock();
    if (retry_cold_replay) {
        schedule_backup_recheck(
            group, backup_join_retry_microseconds, BackupRecheck::join);
    } else {
        if (delays.response_delay != 0U) {
            schedule_backup_recheck(
                group, delays.response_delay, BackupRecheck::response_deadline);
        }
        if (delays.probe_delay != 0U) {
            schedule_backup_recheck(
                group, delays.probe_delay, BackupRecheck::probe_deadline);
        }
    }
}

struct BackupRecheckContext
    : std::enable_shared_from_this<BackupRecheckContext> {
    BackupRecheckContext(std::weak_ptr<GroupRecord> target, BackupRecheck why,
        std::uint64_t slot_token) noexcept
        : group(std::move(target))
        , reason(why)
        , token(slot_token)
    {
    }

    std::weak_ptr<GroupRecord> group;
    BackupRecheck reason;
    std::uint64_t token = 0;
};

void run_backup_recheck(void* context) noexcept
{
    const auto* recheck = static_cast<BackupRecheckContext*>(context);
    recheck_backup_group_impl(
        recheck->group.lock(), recheck->reason, recheck->token);
}

void dispatch_backup_recheck(void* context) noexcept
{
    // Scheduler shards must not block on group or member locks. Move the
    // decision to the process work executor.
    auto* recheck = static_cast<BackupRecheckContext*>(context);
    const auto group = recheck->group.lock();
    if (group == nullptr) {
        return;
    }
    bool submitted = false;
    try {
        const auto executor = acquire_runtime_work_executor();
        if (executor != nullptr) {
            submitted = executor->submit({
                            .function = run_backup_recheck,
                            .context = recheck->shared_from_this(),
                        })
                == RuntimeWorkExecutor::SubmitStatus::accepted;
        }
    } catch (...) {
        submitted = false;
    }
    if (!submitted) {
        std::lock_guard lock(group->mutex);
        clear_backup_recheck_pending_locked(
            *group, recheck->reason, recheck->token);
    }
}

void schedule_backup_recheck(const std::shared_ptr<GroupRecord>& group,
    std::uint64_t delay_microseconds, BackupRecheck reason) noexcept
{
    const auto deadline = std::chrono::steady_clock::now()
        + std::chrono::microseconds {delay_microseconds};
    std::uint64_t token = 0;
    {
        std::lock_guard lock(group->mutex);
        if (group->closed) {
            return;
        }
        if (reason == BackupRecheck::join) {
            if (group->backup_join_recheck_scheduled) {
                return;
            }
            group->backup_join_recheck_scheduled = true;
        } else if (reason == BackupRecheck::probe_deadline) {
            if (group->backup_probe_recheck_scheduled
                && deadline >= group->backup_probe_recheck_deadline) {
                return;
            }
            group->backup_probe_recheck_scheduled = true;
            group->backup_probe_recheck_deadline = deadline;
            token = ++group->backup_probe_recheck_token;
        } else {
            if (group->backup_recheck_scheduled
                && deadline >= group->backup_recheck_deadline) {
                return;
            }
            group->backup_recheck_scheduled = true;
            group->backup_recheck_deadline = deadline;
            token = ++group->backup_recheck_token;
        }
    }
    bool scheduled = false;
    try {
        const auto scheduler = acquire_runtime_scheduler();
        const auto executor = acquire_runtime_work_executor();
        if (scheduler != nullptr && executor != nullptr) {
            auto context =
                std::make_shared<BackupRecheckContext>(group, reason, token);
            scheduled =
                scheduler
                    ->schedule_at(static_cast<std::uint64_t>(group->handle),
                        deadline,
                        {.function = dispatch_backup_recheck,
                            .context = std::move(context)})
                    .status
                == RuntimeScheduler::SubmitStatus::accepted;
        }
    } catch (...) {
        scheduled = false;
    }
    if (!scheduled) {
        // Fail open to the send-driven decision.
        std::lock_guard lock(group->mutex);
        clear_backup_recheck_pending_locked(*group, reason, token);
    }
}

} // namespace

void recheck_backup_group(const std::shared_ptr<GroupRecord>& group) noexcept
{
    recheck_backup_group_impl(group, BackupRecheck::response_deadline);
}

void schedule_backup_join_recheck(
    const std::shared_ptr<GroupRecord>& group) noexcept
{
    schedule_backup_recheck(group, 0U, BackupRecheck::join);
}

void notify_backup_probe_authenticated_control(
    const std::shared_ptr<GroupRecord>& group, SRTSOCKET member_id,
    std::uint64_t member_generation, const RuntimeResponseHealth& health,
    bool caller_committed, bool authenticated_peer_ack_known,
    bool ack_interval_overflow, bool has_clean_ack,
    std::uint64_t max_clean_ack_local_position) noexcept
{
    if (group == nullptr || member_id == SRT_INVALID_SOCK) {
        return;
    }
    std::int32_t socket_min_ms = 0;
    if (const auto socket = SocketRegistry::instance().find(member_id)) {
        std::lock_guard socket_lock(socket->mutex);
        socket_min_ms = socket->group_minimum_stability_timeout_milliseconds;
    }
    std::optional<std::uint64_t> schedule_delay;
    {
        std::lock_guard lock(group->mutex);
        if (!group->closed && group->type == SRT_GTYPE_BACKUP
            && group->group_bound_peer_auth
            && group->probe_send_member == member_id
            && group->probe_send_generation == member_generation) {
            const std::int32_t minimum_ms = socket_min_ms != 0
                ? socket_min_ms
                : group->minimum_stability_timeout_milliseconds;
            const std::uint64_t timeout =
                backup_stability_timeout_for(minimum_ms, health);
            const std::uint64_t probe_deadline =
                group->probe_send_since_microseconds + timeout;
            const bool elapsed = health.now_microseconds >= probe_deadline;
            if (elapsed) {
                std::uint64_t join_pos = 0;
                for (const auto& entry : group->members) {
                    if (entry.public_data.id == member_id
                        && entry.generation == member_generation) {
                        join_pos =
                            entry.backup_join_group_position.value_or(0U);
                        break;
                    }
                }
                const bool has_evidence = group->probe_clean_ack_observed
                    || (caller_committed && authenticated_peer_ack_known
                        && !ack_interval_overflow && has_clean_ack
                        && (join_pos + max_clean_ack_local_position)
                            > group->probe_send_start_position);
                if (has_evidence) {
                    schedule_delay = 1'000U;
                }
            } else {
                // If an updated RTT shortened the probe's stability timeout,
                // schedule_backup_recheck() supersedes any later armed timer
                // and is a no-op if an equal or earlier timer is already armed.
                schedule_delay =
                    probe_deadline - health.now_microseconds + 1'000U;
            }
        }
    }
    if (schedule_delay.has_value()) {
        schedule_backup_recheck(
            group, *schedule_delay, BackupRecheck::probe_deadline);
    }
}

int send_group_message_implementation(
    const std::shared_ptr<GroupRecord>& group,
    const char* buffer, int length,
    SRT_MSGCTRL* control)
{
    if (group == nullptr) {
        return fail(SRT_EINVSOCK);
    }
    if (length == 0) {
        bool group_bound = false;
        {
            std::lock_guard lock(group->mutex);
            group_bound = group->group_bound_peer_auth;
        }
        if (group_bound) {
            return fail(SRT_EINVALMSGAPI);
        }
    }
    if (buffer == nullptr || length <= 0) {
        return fail(SRT_EINVPARAM);
    }
    SRT_MSGCTRL local_control = control == nullptr
        ? srt_msgctrl_default : *control;
    if (!valid_group_control(local_control)
        || local_control.srctime < 0) {
        return fail(SRT_EINVALMSGAPI);
    }
    const bool explicit_source_time = local_control.srctime != 0;
    if (!explicit_source_time) {
        local_control.srctime =
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count();
    }
    SRT_SOCKGROUPDATA* const requested_data =
        local_control.grpdata;
    const std::size_t requested_capacity =
        local_control.grpdata_size;

    // The timeout runs from the call, not from this caller's turn: another
    // caller may hold the lock through its own blocking wait.
    const auto entered = ReadinessSignal::Clock::now();
    std::unique_lock io_lock(group->send_mutex);
    bool blocking = true;
    std::int32_t timeout = -1;
    std::uint64_t generation = 0;
    SRT_GROUP_TYPE group_type = SRT_GTYPE_UNDEFINED;
    bool group_bound_peer_auth = false;
    bool dispatch_sender = false;
    IpEndpoint dispatch_destination {};
    std::shared_ptr<DispatchTransmitState> dispatch_transmit;
    std::shared_ptr<DatagramChannel> dispatch_channel;
    std::shared_ptr<GroupSendCoordinator> coordinator;
    std::chrono::steady_clock::time_point timestamp_origin;
    std::int32_t coordinated_payload = 0;
    bool coordinated_opened = false;
    {
        std::lock_guard lock(group->mutex);
        if (group->closed) {
            return fail(SRT_ESCLOSED);
        }
        dispatch_sender = group->category == GroupCategory::dispatch
            && group->dispatch != nullptr && group->dispatch->sender;
        if (group->type != SRT_GTYPE_BROADCAST
            && group->type != SRT_GTYPE_BACKUP && !dispatch_sender) {
            // A dispatch receiver has nothing to send on; its control link
            // is not a data channel.
            return fail(SRT_EINVOP);
        }
        if (group->category == GroupCategory::bonding && explicit_source_time
            && local_control.srctime < group->open_time_microseconds) {
            // The reference reports ECONNLOST when all member sends reject
            // this timestamp. Reject before touching the members or replay.
            return fail(SRT_ECONNLOST);
        }
        group_type = group->type;
        group_bound_peer_auth = group->group_bound_peer_auth;
        blocking = group->send_synchronous;
        timeout = group->send_timeout_milliseconds;
        generation = group->generation;
        if (dispatch_sender) {
            dispatch_destination = group->dispatch->multicast_group;
            dispatch_transmit = group->dispatch->transmit;
            dispatch_channel = group->dispatch->transmit_channel;
            coordinator = group->dispatch->coordinator;
            timestamp_origin = group->timestamp_origin.value_or(
                std::chrono::steady_clock::time_point {});
            coordinated_payload =
                group->member_public_options.maximum_payload_size;
            coordinated_opened = group->opened;
        }
    }
    const auto deadline = io_deadline(timeout, entered);
    const auto bytes = std::as_bytes(std::span{
        buffer, static_cast<std::size_t>(length)});

    if (coordinator) {
        using Clock = GroupSendCoordinator::Clock;
        if (!coordinated_opened)
            return fail(SRT_ENOCONN);
        if (length > coordinated_payload)
            return fail(SRT_EINVALMSGAPI);
        const auto origin_us =
            std::chrono::duration_cast<std::chrono::microseconds>(
                timestamp_origin.time_since_epoch())
                .count();
        const auto maximum_us =
            std::chrono::duration_cast<std::chrono::microseconds>(
                Clock::duration::max())
                .count();
        if (local_control.srctime > maximum_us)
            return fail(SRT_EINVALMSGAPI);
        const auto relative = local_control.srctime > origin_us
            ? local_control.srctime - origin_us
            : 0;
        auto expiration = Clock::time_point::max();
        if (local_control.msgttl >= 0) {
            const auto ttl_us =
                static_cast<std::int64_t>(local_control.msgttl) * 1'000;
            // int64_t is long on Android and long long elsewhere: name the type.
            const auto base =
                std::max<std::int64_t>(local_control.srctime, origin_us + 1);
            const auto expires =
                base > maximum_us - ttl_us ? maximum_us : base + ttl_us;
            expiration =
                Clock::time_point {std::chrono::duration_cast<Clock::duration>(
                    std::chrono::microseconds {expires})};
        }
        std::optional<ReadinessObserver> observer;
        std::optional<ReadinessWatch> group_watch;
        std::optional<ReadinessWatch> coordinator_watch;
        for (;;) {
            const std::uint64_t observed =
                observer.has_value() ? observer->arm_wait() : 0U;
            const auto before = coordinator->snapshot();
            const auto result = coordinator->send(bytes,
                PacketTimestamp {static_cast<std::uint32_t>(relative)},
                expiration, local_control.inorder != 0);
            using Status = GroupSendCoordinator::Status;
            if (result == Status::accepted
                || result == Status::advanced_without_receivers) {
                const auto state = coordinator->snapshot();
                GroupRegistry::refresh_coordinated_members(group);
                {
                    std::lock_guard lock(group->mutex);
                    // This mirror is diagnostic only. Handshakes read the
                    // actor's authoritative cursor outside metadata locks.
                    group->next_send_sequence = state.next_sequence.value();
                    group->atomic_next_send_sequence.store(
                        group->next_send_sequence, std::memory_order_release);
                    group->next_send_message = state.next_message;
                    GroupRegistry::note_group_sent(
                        *group, static_cast<std::uint64_t>(length));
                    for (auto& member : group->members)
                        if (member.coordinator_member
                            && !member.coordinator_detached) {
                            member.public_data.memberstate = SRT_GST_RUNNING;
                            member.public_data.result = SRT_SUCCESS;
                        }
                }
                if (control) {
                    control->srctime = local_control.srctime;
                    control->pktseq =
                        static_cast<std::int32_t>(before.next_sequence.value());
                    control->msgno =
                        static_cast<std::int32_t>(before.next_message);
                }
                fill_group_data(
                    group, control, requested_data, requested_capacity, true);
                return length;
            }
            if (result == Status::receivers_lost) {
                // Publish the detachments this call caused before reporting
                // that the message reached no member.
                GroupRegistry::refresh_coordinated_members(group);
                return fail(SRT_ECONNLOST);
            }
            if (result == Status::allocation_failure)
                return fail(SRT_ENOBUF);
            if (result == Status::closed)
                return fail(SRT_ESCLOSED);
            if (result == Status::failed)
                return fail(SRT_ESOCKFAIL);
            if (result == Status::invalid)
                return fail(SRT_EINVALMSGAPI);
            if (result == Status::expired)
                return fail(SRT_ETIMEOUT);
            if (!blocking)
                return fail(SRT_EASYNCSND);
            const auto now = Clock::now();
            if (now >= deadline)
                return fail(SRT_ETIMEOUT);
            // A member admission was busy: the coordinator refuses sends
            // until its retry gate opens. Sleep out the gate instead of
            // spinning through refused calls.
            const auto retry_wait = result == Status::busy
                ? coordinator->snapshot().retry_wait
                : Clock::duration::zero();
            if (retry_wait > Clock::duration::zero()) {
                std::this_thread::sleep_until(
                    std::min(deadline, now + retry_wait));
            } else if (!observer.has_value()) {
                observer.emplace();
                group_watch.emplace(*observer, group->handle, false);
                (void)group_watch->bind(group->readiness_source);
                if (auto coord_source = coordinator->readiness_source();
                    coord_source != nullptr
                    && coord_source != group->readiness_source) {
                    coordinator_watch.emplace(*observer, group->handle, false);
                    (void)coordinator_watch->bind(std::move(coord_source));
                }
            } else {
                observer->wait_until(observed, deadline);
            }
        }
    }

    std::optional<ReadinessObserver> send_observer;
    std::optional<ReadinessWatch> send_watch;
    const auto wait_for_group_send = [&](std::uint64_t observed) noexcept {
        if (!send_observer.has_value()) {
            send_observer.emplace();
            send_watch.emplace(*send_observer, group->handle, false);
            (void)send_watch->bind(group->readiness_source);
            return;
        }
        send_observer->wait_until(observed, deadline);
    };
    for (;;) {
        const std::uint64_t observed =
            send_observer.has_value() ? send_observer->arm_wait() : 0U;
        auto members = group_members(group);
        if (members.empty()) {
            if (!dispatch_sender) {
                // srt_close() on the group wakes a blocked sender: report
                // the close, as the receive path does, not a missing peer.
                std::lock_guard lock(group->mutex);
                return fail(group->closed || group->generation != generation
                        ? SRT_ESCLOSED
                        : SRT_ENOCONN);
            }
            // Nobody has joined (yet). The stream still advances so a later
            // receiver joins at a live position, but no datagram is worth
            // sending to an empty group.
            std::lock_guard lock(group->mutex);
            if (group->closed || group->generation != generation) {
                return fail(SRT_ESCLOSED);
            }
            if (!group->opened) {
                return fail(SRT_ENOCONN);
            }
            if (length > SRT_LIVE_MAX_PLSIZE) {
                return fail(SRT_EINVALMSGAPI);
            }
            const std::size_t payload =
                group->member_native_options.maximum_payload_size();
            const std::size_t packets = payload == 0U
                ? 1U
                : (static_cast<std::size_t>(length) + payload - 1U) / payload;
            if (group->dispatch->key_schedule != nullptr
                && group->dispatch->key_schedule->advance_unused(
                       SequenceNumber {group->next_send_sequence},
                       static_cast<std::uint32_t>(packets))
                    != Error::none) {
                return fail(SRT_ESECFAIL);
            }
            group->next_send_sequence =
                SequenceNumber {group->next_send_sequence}
                    .advanced(static_cast<std::uint32_t>(packets))
                    .value();
            group->atomic_next_send_sequence.store(
                group->next_send_sequence, std::memory_order_release);
            group->next_send_position += packets;
            group->next_send_message =
                (group->next_send_message + 1U) & 0x03ff'ffffU;
            if (group->next_send_message == 0U) {
                group->next_send_message = 1U;
            }
            GroupRegistry::note_group_sent(
                *group, static_cast<std::uint64_t>(length));
            if (control != nullptr) {
                control->srctime = local_control.srctime;
            }
            return length;
        }
        SRTSOCKET dispatch_owner = SRT_INVALID_SOCK;
        if (dispatch_sender) {
            // The first live member transmits the single multicast copy;
            // every other member only records the packets as sent. New
            // members start suppressed and take over only when they become
            // first, so one receiver's departure re-elects deterministically.
            std::uint32_t repeat_threshold = 0;
            {
                std::lock_guard lock(group->mutex);
                if (group->dispatch != nullptr) {
                    repeat_threshold = group->dispatch->repeat_threshold;
                }
            }
            bool elected = false;
            for (const auto& member : members) {
                if (member.runtime == nullptr) {
                    continue;
                }
                using Egress = ConnectionRuntime::GroupDataEgress;
                Egress egress {
                    .mode = Egress::Mode::suppress,
                    .destination = dispatch_destination,
                    .destination_socket_id =
                        static_cast<std::uint32_t>(group->handle),
                    .transmit = dispatch_transmit,
                    .transmit_channel = dispatch_channel,
                    .repeat_threshold = repeat_threshold,
                    .member_id = member.id,
                };
                if (!elected && !member.terminal) {
                    egress.mode = Egress::Mode::redirect;
                    dispatch_owner = member.id;
                    elected = true;
                }
                member.runtime->set_group_data_egress(egress);
            }
        }
        if (group_type == SRT_GTYPE_BACKUP) {
            acknowledge_backup_replay(members.view(), group);
        }
        std::uint32_t first_sequence = 0;
        std::uint32_t message_number = 0;
        {
            std::lock_guard lock(group->mutex);
            if (group->closed || group->generation != generation) {
                return fail(SRT_ESCLOSED);
            }
            first_sequence = group->next_send_sequence;
            message_number = group->next_send_message;
        }
        BackupSendPlan backup_plan;
        if (group_type == SRT_GTYPE_BACKUP) {
            // Backup policy belongs to the group coordinator, not to the
            // member transports. The initial choice is weight ordered. A
            // responsive active member stays sticky, while a member that has
            // exceeded its RTT-derived response timeout is moved behind the
            // weight-ordered alternatives.
            backup_plan = order_backup_members(
                members.view(), group, SequenceNumber {first_sequence});
        }
        if (std::any_of(members.begin(), members.end(),
                [length, group_bound_peer_auth](const GroupIoMember& member) {
                    const std::int32_t limit = group_bound_peer_auth
                        ? member.effective_maximum_payload_size
                        : member.maximum_payload_size;
                    return !member.message_api || !member.tsbpd_mode
                        || limit <= 0 || length > limit;
                })) {
            return fail(SRT_EINVALMSGAPI);
        }
        GroupIoSnapshotBuffer<FailedGroupIoMember> failed_members;
        GroupIoSnapshotBuffer<std::pair<SRTSOCKET, std::uint64_t>>
            successful_members;
        failed_members.reserve_deferred(members.size());
        successful_members.reserve_deferred(members.size());
        bool succeeded = false;
        bool would_block = false;
        bool hard_failure = false;
        MessageIoResult first_failure{
            .status = MessageIoStatus::invalid_state};
        bool have_failure = false;
        SRTSOCKET successful_member = SRT_INVALID_SOCK;
        std::uint64_t successful_generation = 0;
        SequenceNumber next_sequence{first_sequence};
        for (const auto& member : members) {
            MessageIoResult result;
            if (group_type == SRT_GTYPE_BACKUP) {
                result = prepare_backup_member(
                    member, group, SequenceNumber{first_sequence});
            } else {
                result = prepare_broadcast_member(
                    member, SequenceNumber {first_sequence});
            }
            if (result.status == MessageIoStatus::success) {
                result = member.runtime->queue_group_message(bytes,
                    SequenceNumber {first_sequence}, message_number,
                    local_control.srctime, local_control.inorder != 0,
                    local_control.msgttl);
            }
            if (result.status == MessageIoStatus::success) {
                if (!succeeded) {
                    next_sequence = result.next_sequence;
                    successful_member = member.id;
                    successful_generation = member.generation;
                } else if (result.next_sequence != next_sequence) {
                    result.status = MessageIoStatus::invalid_state;
                    failed_members.push_back({member, result});
                    continue;
                }
                succeeded = true;
                successful_members.push_back({member.id, member.generation});
                GroupRegistry::note_io_result(*group, generation, member.id,
                    member.generation, SRT_GST_RUNNING, length);
                if (group_type == SRT_GTYPE_BACKUP) {
                    const bool is_probe =
                        member.id == backup_plan.probe_member
                        && member.generation
                            == backup_plan.probe_generation;
                    if (backup_plan.probe_member == SRT_INVALID_SOCK
                        || is_probe) {
                        break;
                    }
                    continue;
                }
                continue;
            }
            if (result.status == MessageIoStatus::would_block) {
                would_block = true;
            } else {
                hard_failure = true;
            }
            if (!have_failure
                || (first_failure.status == MessageIoStatus::would_block
                    && result.status != MessageIoStatus::would_block)) {
                first_failure = result;
                have_failure = true;
            }
            failed_members.push_back({member, result});
            if (dispatch_sender && member.id == dispatch_owner) {
                // Suppressed members cannot emit an original. Do not let
                // their queue acceptance commit a sequence the transmitter
                // could not accept. Retry the same sequence after capacity
                // returns, or after a failed owner has been retired.
                break;
            }
        }

        if (!succeeded && would_block) {
            // A replay/cursor preparation can block before queue_group_message
            // observes the capacity shortage. Preserve that group low epoch.
            group->readiness_source->note_not_ready(SRT_EPOLL_OUT);
        }
        if (succeeded) {
            std::uint64_t group_bound_evicted_prune_position = 0;
            {
                std::lock_guard lock(group->mutex);
                if (!group->closed && group->generation == generation
                    && group->next_send_sequence == first_sequence
                    && group->next_send_message == message_number) {
                    const std::int32_t sent_distance =
                        next_sequence.distance_from(
                            SequenceNumber {first_sequence});
                    group->next_send_sequence = next_sequence.value();
                    group->atomic_next_send_sequence.store(
                        next_sequence.value(), std::memory_order_release);
                    if (sent_distance > 0) {
                        group->next_send_position +=
                            static_cast<std::uint64_t>(sent_distance);
                    }
                    group->next_send_message =
                        (message_number + 1U) & 0x03ff'ffffU;
                    if (group->next_send_message == 0U) {
                        group->next_send_message = 1U;
                    }
                    if (group_type == SRT_GTYPE_BACKUP) {
                        const auto prior_messages =
                            group->replay_history.size();
                        const auto prior_bytes =
                            group->replay_history.buffered_bytes();
                        const auto appended =
                            group->replay_history.append(bytes,
                                {
                                    .first_sequence =
                                        SequenceNumber {first_sequence},
                                    .next_sequence = next_sequence,
                                    .message_number = message_number,
                                    .source_time_microseconds =
                                        local_control.srctime,
                                    .ttl_milliseconds = local_control.msgttl,
                                    .in_order = local_control.inorder != 0,
                                });
                        if (appended
                            != GroupReplayBuffer::AppendResult::success) {
                            // The message has already been accepted by a member. Keep
                            // normal delivery intact, but make future failover fail
                            // closed if this missing range is still required.
                            group->replay_history.clear();
                            if (group->group_bound_peer_auth) {
                                if (group->note_group_bound_replay_abandonment(
                                        group->next_send_position)) {
                                    group_bound_evicted_prune_position =
                                        group->next_send_position;
                                }
                            } else {
                                group->note_backup_replay_abandonment(
                                    next_sequence, prior_messages + 1U,
                                    prior_bytes + bytes.size());
                            }
                        } else if (group->replay_history.size()
                            <= prior_messages) {
                            const SequenceNumber evicted_boundary =
                                *group->replay_history.first_sequence();
                            if (group->group_bound_peer_auth) {
                                const std::int32_t lag =
                                    next_sequence.distance_from(
                                        evicted_boundary);
                                const std::uint64_t abandoned_end_pos = lag >= 0
                                        && static_cast<std::uint64_t>(lag)
                                            <= group->next_send_position
                                    ? group->next_send_position
                                        - static_cast<std::uint64_t>(lag)
                                    : group->next_send_position;
                                if (group->note_group_bound_replay_abandonment(
                                        abandoned_end_pos)) {
                                    group_bound_evicted_prune_position =
                                        abandoned_end_pos;
                                }
                            } else {
                                group->note_backup_replay_abandonment(
                                    evicted_boundary,
                                    prior_messages + 1U
                                        - group->replay_history.size(),
                                    prior_bytes + bytes.size()
                                        - group->replay_history
                                            .buffered_bytes());
                            }
                        }
                        const auto replay_first =
                            group->replay_history.first_sequence();
                        group->replay_first_sequence = replay_first
                            ? std::optional<std::uint32_t> {replay_first
                                      ->value()}
                            : std::nullopt;
                    }
                }
            }
            if (group_bound_evicted_prune_position != 0U) {
                latch_backup_probe_clean_ack(members.view(), group);
                prune_backup_member_ack_tracking(
                    members.view(), group, group_bound_evicted_prune_position);
            }
            GroupIoSnapshotBuffer<SRTSOCKET> members_to_close;
            members_to_close.reserve_deferred(failed_members.size());
            for (const auto& failure : failed_members) {
                const bool failed_probe =
                    group_type == SRT_GTYPE_BACKUP
                    && failure.member.id == backup_plan.probe_member
                    && failure.member.generation
                        == backup_plan.probe_generation;
                if (failure.result.status == MessageIoStatus::would_block) {
                    GroupRegistry::note_io_result(*group, generation,
                        failure.member.id, failure.member.generation,
                        SRT_GST_IDLE, SRT_EASYNCSND);
                    if (failed_probe && succeeded) {
                        std::lock_guard lock(group->mutex);
                        if (group->probe_send_member
                                == failure.member.id
                            && group->probe_send_generation
                                == failure.member.generation) {
                            clear_backup_probe(*group);
                        }
                    }
                    continue;
                }
                if (failed_probe && succeeded
                    && failure.result.status
                        == MessageIoStatus::invalid_state) {
                    GroupRegistry::note_io_result(*group, generation,
                        failure.member.id, failure.member.generation,
                        SRT_GST_IDLE, SRT_EINVOP);
                    std::lock_guard lock(group->mutex);
                    if (group->probe_send_member == failure.member.id
                        && group->probe_send_generation
                            == failure.member.generation) {
                        clear_backup_probe(*group);
                    }
                    continue;
                }
                GroupRegistry::note_io_result(*group, generation,
                    failure.member.id, failure.member.generation,
                    SRT_GST_BROKEN, result_error(failure.result, true));
                {
                    std::lock_guard lock(group->mutex);
                    if (group->active_send_member == failure.member.id
                        && group->active_send_generation
                            == failure.member.generation) {
                        ++group->send_authority_revision;
                        group->active_send_observed_since_microseconds = 0;
                        group->active_send_member = SRT_INVALID_SOCK;
                        group->active_send_generation = 0;
                        group->active_send_since_microseconds = 0;
                    }
                    if (group->probe_send_member == failure.member.id
                        && group->probe_send_generation
                            == failure.member.generation) {
                        clear_backup_probe(*group);
                    }
                }
                members_to_close.push_back(failure.member.id);
            }
            if (group_type == SRT_GTYPE_BACKUP) {
                const auto selected =
                    std::find_if(members.begin(), members.end(),
                        [successful_member, successful_generation](
                            const auto& member) {
                            return member.id == successful_member
                                && member.generation == successful_generation;
                        });
                const bool selected_unqualified_probe =
                    backup_plan.probe_member != SRT_INVALID_SOCK
                    && successful_member == backup_plan.probe_member
                    && successful_generation == backup_plan.probe_generation;
                if (selected != members.end() && !selected_unqualified_probe) {
                    const std::uint64_t selected_now =
                        selected->runtime->response_health().now_microseconds;
                    std::lock_guard lock(group->mutex);
                    if (!group->closed && group->generation == generation) {
                        set_backup_authority_locked(
                            *group, *selected, selected_now);
                    }
                }
                for (const auto& member : members) {
                    const bool member_succeeded = std::any_of(
                        successful_members.begin(),
                        successful_members.end(),
                        [&member](const auto& candidate) {
                            return candidate.first == member.id
                                && candidate.second
                                    == member.generation;
                        });
                    if (member_succeeded) {
                        continue;
                    }
                    const bool failed = std::any_of(
                        failed_members.begin(), failed_members.end(),
                        [&member](const FailedGroupIoMember& candidate) {
                            return candidate.member.id == member.id
                                && candidate.member.generation
                                    == member.generation;
                        });
                    if (!failed) {
                        GroupRegistry::note_io_result(*group, generation,
                            member.id, member.generation, SRT_GST_IDLE,
                            SRT_SUCCESS);
                    }
                }
            }
            if (group_type == SRT_GTYPE_BACKUP) {
                const BackupRecheckDelays delays =
                    backup_recheck_delay(members.view(), group);
                if (delays.response_delay != 0U) {
                    schedule_backup_recheck(group, delays.response_delay,
                        BackupRecheck::response_deadline);
                }
                if (delays.probe_delay != 0U) {
                    schedule_backup_recheck(group, delays.probe_delay,
                        BackupRecheck::probe_deadline);
                }
            }
            {
                std::lock_guard lock(group->mutex);
                GroupRegistry::note_group_sent(
                    *group, static_cast<std::uint64_t>(length));
            }
            if (control != nullptr) {
                control->srctime = local_control.srctime;
                control->pktseq = static_cast<std::int32_t>(first_sequence);
                control->msgno = static_cast<std::int32_t>(message_number);
            }
            io_lock.unlock();
            for (const SRTSOCKET failed_id : members_to_close) {
                SocketRegistry::instance().close_failed(failed_id);
            }
            fill_group_data(group, control,
                requested_data, requested_capacity, true);
            return length;
        }
        if (group_type == SRT_GTYPE_BROADCAST || dispatch_sender) {
            GroupIoSnapshotBuffer<SRTSOCKET> members_to_close;
            members_to_close.reserve_deferred(failed_members.size());
            for (const auto& failure : failed_members) {
                if (failure.result.status == MessageIoStatus::would_block) {
                    GroupRegistry::note_io_result(*group, generation,
                        failure.member.id, failure.member.generation,
                        SRT_GST_IDLE, SRT_EASYNCSND);
                    continue;
                }
                GroupRegistry::note_io_result(*group, generation,
                    failure.member.id, failure.member.generation,
                    SRT_GST_BROKEN, result_error(failure.result, true));
                members_to_close.push_back(failure.member.id);
            }
            if (!members_to_close.empty()) {
                io_lock.unlock();
                for (const SRTSOCKET failed_id : members_to_close) {
                    SocketRegistry::instance().close_failed(failed_id);
                }
                io_lock.lock();
            }
            // A failed path does not turn congestion on the surviving paths
            // into a terminal group error. Retire it once, then wait for those
            // members or expose their ordinary nonblocking send result.
            if (would_block) {
                if (!blocking) {
                    return fail(SRT_EASYNCSND);
                }
                if (ReadinessSignal::Clock::now() >= deadline) {
                    return fail(SRT_ETIMEOUT);
                }
                wait_for_group_send(observed);
                continue;
            }
        }
        if (group_type == SRT_GTYPE_BACKUP && would_block) {
            // A replacement may have accepted only part of the bounded replay
            // range before its ordinary member send buffer filled. Let its
            // own pacer/ACK cycle create capacity, then resume from the
            // member's exact next sequence. A hard failure on the old active
            // path must not turn that recoverable catch-up into ECONNLOST.
            if (!blocking) {
                return fail(SRT_EASYNCSND);
            }
            if (ReadinessSignal::Clock::now() >= deadline) {
                return fail(SRT_ETIMEOUT);
            }
            wait_for_group_send(observed);
            continue;
        }
        if (dispatch_sender && hard_failure && !would_block) {
            // Every remaining receiver has gone away at once. The failed
            // members were closed above; the stream itself is still open,
            // so this payload is treated like a send to an empty group
            // instead of reporting a lost connection.
            continue;
        }
        if (hard_failure || !would_block || !blocking) {
            return fail(result_error(first_failure, true),
                first_failure.system_error);
        }
        if (ReadinessSignal::Clock::now() >= deadline) {
            return fail(SRT_ETIMEOUT);
        }
        wait_for_group_send(observed);
    }
}

int receive_group_message_implementation(
    const std::shared_ptr<GroupRecord>& group,
    char* buffer, int length,
    SRT_MSGCTRL* control)
{
    if (buffer == nullptr || length <= 0) {
        return fail(SRT_EINVPARAM);
    }
    if (group == nullptr) {
        return fail(SRT_EINVSOCK);
    }
    SRT_SOCKGROUPDATA* const requested_data =
        control == nullptr ? nullptr : control->grpdata;
    const std::size_t requested_capacity =
        control == nullptr ? 0U : control->grpdata_size;

    // The timeout runs from the call, not from this caller's turn: another
    // caller may hold the lock through its own blocking wait.
    const auto entered = ReadinessSignal::Clock::now();
    std::unique_lock io_lock(group->receive_mutex);
    bool blocking = true;
    std::int32_t timeout = -1;
    std::uint64_t generation = 0;
    SRT_GROUP_TYPE group_type = SRT_GTYPE_UNDEFINED;
    {
        std::lock_guard lock(group->mutex);
        if (group->closed) {
            return fail(SRT_ESCLOSED);
        }
        // A dispatch receiver reads its single member like a one-member
        // Broadcast group; the dispatch sender has nothing to read.
        const bool dispatch_receiver =
            group->category == GroupCategory::dispatch
            && group->dispatch != nullptr && !group->dispatch->sender;
        if (group->type != SRT_GTYPE_BROADCAST
            && group->type != SRT_GTYPE_BACKUP && !dispatch_receiver) {
            return fail(SRT_EINVOP);
        }
        group_type = dispatch_receiver ? SRT_GTYPE_BROADCAST : group->type;
        blocking = group->receive_synchronous;
        timeout = group->receive_timeout_milliseconds;
        generation = group->generation;
    }
    const auto deadline = io_deadline(timeout, entered);
    auto bytes = std::as_writable_bytes(std::span{
        buffer, static_cast<std::size_t>(length)});
    std::optional<ReadinessObserver> receive_observer;
    std::optional<ReadinessWatch> receive_watch;

    for (;;) {
        const std::uint64_t observed =
            receive_observer.has_value() ? receive_observer->arm_wait() : 0U;
        GroupReadVersion snapshot_version;
        const auto members = group_receive_members(group, &snapshot_version);
        if (members.empty()) {
            std::lock_guard lock(group->mutex);
            return fail(group->closed ? SRT_ESCLOSED : SRT_ENOCONN);
        }
        std::uint32_t expected = 0;
        {
            std::lock_guard lock(group->mutex);
            if (group->closed || group->generation != generation) {
                return fail(SRT_ESCLOSED);
            }
            expected = group->next_receive_sequence;
        }

        const GroupReceiveDecision decision =
            inspect_group_receive(members.view(), SequenceNumber {expected});
        if (decision.skip_to.has_value()) {
            // No path can supply this prefix; advance to the lowest reachable
            // sequence, then inspect again before attempting a pop.
            std::lock_guard lock(group->mutex);
            if (group->closed || group->generation != generation) {
                return fail(SRT_ESCLOSED);
            }
            if (group_read_version_locked(*group) != snapshot_version) {
                continue;
            }
            if (group->next_receive_sequence == expected) {
                group->next_receive_sequence = decision.skip_to->value();
                const auto skipped =
                    decision.skip_to->distance_from(SequenceNumber {expected});
                if (skipped > 0) {
                    GroupRegistry::note_group_dropped(
                        *group, static_cast<std::uint64_t>(skipped));
                }
            }
            continue;
        }
        const GroupIoMember* const selected = decision.selected;
        if (selected != nullptr) {
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            if (group->live_ag1_receive) {
                std::lock_guard lock(group->mutex);
                if (group_read_version_locked(*group) != snapshot_version)
                    continue;
            }
#endif
            // LiveCC validates against the selected member's payload limit
            // even when the queued message would fit the caller's buffer.
            if (selected->retained == nullptr
                && length < selected->maximum_payload_size) {
                return fail(SRT_EINVALMSGAPI);
            }
            const auto result = selected->retained != nullptr
                ? selected->retained->receive_message(
                      bytes, SequenceNumber {expected})
                : selected->runtime->receive_message(
                      bytes, false, -1, ShortMessageBuffer::truncate_message);
            if (result.status == MessageIoStatus::success) {
                {
                    std::lock_guard lock(group->mutex);
                    if (!group->closed && group->generation == generation
                        && group->next_receive_sequence == expected) {
                        group->next_receive_sequence =
                            result.next_sequence.value();
                    }
                    const auto packets = result.next_sequence.distance_from(
                        result.first_sequence);
                    GroupRegistry::note_group_received(*group,
                        packets > 0 ? static_cast<std::uint64_t>(packets) : 1U,
                        result.bytes);
                }
                for (const auto& member : members) {
                    if (member.id != selected->id) {
                        if (member.retained != nullptr) {
                            member.retained->discard_before(
                                result.next_sequence);
                        } else {
                            (void)member.runtime->discard_received_before(
                                result.next_sequence);
                        }
                    }
                }
                // The member's pop notification may run before the group
                // consumption cursor advances. Record a drained group level
                // for edge-triggered observers even if a refill wins the
                // race before their next wait.
                if (group->readiness_source->has_observers()) {
                    const auto snapshot_current = [&] {
                        std::lock_guard lock(group->mutex);
                        return !group->closed
                            && group_read_version_locked(*group)
                            == snapshot_version
                            && group->next_receive_sequence
                            == result.next_sequence.value();
                    };
                    // Reuse only this call's owning references. Membership
                    // changes require fresh generation-checked resolution;
                    // receive_snapshot observes current runtime state.
                    bool message_ready = false;
                    if (snapshot_current()) {
                        message_ready = inspect_group_readiness(
                            members.view(), result.next_sequence)
                                            .message_ready;
                        if (!snapshot_current()) {
                            message_ready =
                                group_receive_readiness(group).message_ready;
                        }
                    } else {
                        message_ready =
                            group_receive_readiness(group).message_ready;
                    }
                    if (!message_ready) {
                        group->readiness_source->note_not_ready(SRT_EPOLL_IN);
                        ReadinessSignal::notify(*group->readiness_source);
                    }
                }
                GroupRegistry::note_io_result(*group, generation, selected->id,
                    selected->generation,
                    selected->terminal ? SRT_GST_BROKEN : SRT_GST_RUNNING,
                    static_cast<int>(result.bytes));
                if (group_type == SRT_GTYPE_BACKUP) {
                    for (const auto& member : members) {
                        if (member.id == selected->id
                            && member.generation == selected->generation) {
                            continue;
                        }
                        GroupRegistry::note_io_result(*group, generation,
                            member.id, member.generation,
                            member.terminal ? SRT_GST_BROKEN : SRT_GST_IDLE,
                            member.terminal ? SRT_ECONNLOST : SRT_SUCCESS);
                    }
                }
                if (control != nullptr) {
                    control->srctime = result.source_time_microseconds;
                    control->pktseq = static_cast<std::int32_t>(
                        result.first_sequence.value());
                    control->msgno =
                        static_cast<std::int32_t>(result.message_number);
                }
                fill_group_data(
                    group, control, requested_data, requested_capacity, false);
                return static_cast<int>(result.bytes);
            }
            if (result.status == MessageIoStatus::buffer_too_small) {
                return fail(SRT_EINVALMSGAPI);
            }
        }
        {
            std::lock_guard lock(group->mutex);
            if (group_read_version_locked(*group) != snapshot_version) {
                continue;
            }
        }
        if (!decision.live_member && !decision.next_delivery.has_value()) {
            return fail(SRT_ECONNLOST);
        }
        if (!blocking) {
            return fail(SRT_EASYNCRCV);
        }
        if (ReadinessSignal::Clock::now() >= deadline) {
            return fail(SRT_ETIMEOUT);
        }
        if (!receive_observer.has_value()) {
            receive_observer.emplace();
            receive_watch.emplace(*receive_observer, group->handle, false);
            (void)receive_watch->bind(group->readiness_source);
            continue;
        }
        const auto wake_deadline = decision.next_delivery.has_value()
            ? std::min(deadline, *decision.next_delivery)
            : deadline;
        receive_observer->wait_until(observed, wake_deadline);
    }
}

GroupReceiveReadiness group_receive_readiness(
    const std::shared_ptr<GroupRecord>& group)
{
    GroupReceiveReadiness readiness;
    if (group == nullptr) {
        return readiness;
    }
    const auto members = group_receive_members(group);
    if (members.empty()) {
        readiness.terminal_error = true;
        return readiness;
    }
    SequenceNumber expected;
    {
        std::lock_guard lock(group->mutex);
        if (group->closed) {
            return readiness;
        }
        expected = SequenceNumber {group->next_receive_sequence};
    }
    return inspect_group_readiness(members.view(), expected);
}

SocketReadinessSnapshot group_poll_readiness(
    const std::shared_ptr<GroupRecord>& group)
{
    SocketReadinessSnapshot readiness {};
    if (group == nullptr) {
        return readiness;
    }
    std::shared_ptr<GroupSendCoordinator> coordinator;
    {
        std::lock_guard lock(group->mutex);
        if (group->dispatch)
            coordinator = group->dispatch->coordinator;
    }
    if (coordinator) {
        GroupRegistry::refresh_coordinated_members(group);
        const auto state = coordinator->snapshot();
        std::lock_guard lock(group->mutex);
        readiness.exists = true;
        readiness.source = group->readiness_source;
        readiness.update_version = group->update_version;
        if (group->closed || state.closed)
            readiness.events = SRT_EPOLL_ERR;
        else if (state.failed)
            readiness.events = SRT_EPOLL_OUT | SRT_EPOLL_ERR;
        else if (group->opened && state.writable)
            readiness.events = SRT_EPOLL_OUT;
        return readiness;
    }
    // Resolve identities and publish terminal member states once per query.
    // These owned, generation-checked references live only for this refresh.
    const auto members = group_receive_members(group);
    readiness.exists = true;
    readiness.source = group->readiness_source;
    bool opened = false;
    bool connected = false;
    bool pending = false;
    bool dispatch_sender = false;
    SequenceNumber expected;
    {
        std::lock_guard lock(group->mutex);
        readiness.update_version = group->update_version;
        if (group->closed) {
            readiness.events = SRT_EPOLL_ERR;
            return readiness;
        }
        opened = group->opened;
        dispatch_sender = group->category == GroupCategory::dispatch
            && group->dispatch != nullptr && group->dispatch->sender;
        expected = SequenceNumber {group->next_receive_sequence};
        // Read current membership flags as well: a newly added pending member
        // must suppress terminal readiness even if absent from this snapshot.
        for (const auto& member : group->members) {
            const auto state = member.public_data.sockstate;
            connected |= state == SRTS_CONNECTED;
            pending |= state != SRTS_CONNECTED && state != SRTS_BROKEN
                && state != SRTS_CLOSING && state != SRTS_CLOSED
                && state != SRTS_NONEXIST;
        }
    }
    bool output_owner_seen = false;
    bool any_member_error = false;
    bool any_live_without_error = false;
    for (const auto& member : members) {
        if (!member.terminal) {
            // Include terminal transitions after the registry snapshot and
            // preserve the runtime's delayed SHUTDOWN drain semantics.
            const auto member_readiness =
                connection_readiness(*member.runtime, false);
            if ((member_readiness.events & SRT_EPOLL_ERR) != 0) {
                any_member_error = true;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
                if (group->live_ag1_receive
                    && ag1_r6::key_lifetime_mutant.load(
                           std::memory_order_acquire)
                        == ag1_r6::KeyLifetimeMutant::
                            group_err_on_single_member_end) {
                    readiness.events |= SRT_EPOLL_ERR;
                }
#endif
            } else {
                any_live_without_error = true;
            }
            if (!dispatch_sender || !output_owner_seen) {
                readiness.events |= member_readiness.events & SRT_EPOLL_OUT;
            }
            output_owner_seen = true;
        }
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        else if (group->live_ag1_receive
            && ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire)
                == ag1_r6::KeyLifetimeMutant::group_err_on_single_member_end) {
            readiness.events |= SRT_EPOLL_ERR;
        }
#endif
    }
    if (any_member_error && !any_live_without_error && !pending) {
        readiness.events |= SRT_EPOLL_ERR;
    }
    if (dispatch_sender) {
        // This role has no receive stream. A listener-side sender stays
        // usable after its last receiver leaves, including while the next
        // receiver's control connection is being established.
        readiness.events &= SRT_EPOLL_OUT;
        if (opened && !output_owner_seen) {
            readiness.events |= SRT_EPOLL_OUT;
        }
        return readiness;
    }
    const auto receive = inspect_group_readiness(members.view(), expected);
    if (receive.message_ready) {
        readiness.events |= SRT_EPOLL_IN;
    } else {
        readiness.read_wakeup = receive.next_delivery;
    }
    if (opened && !connected && !pending && receive.terminal_error) {
        readiness.events |= SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (group->live_ag1_receive)
        readiness.events &= ~SRT_EPOLL_OUT;
#endif
    return readiness;
}

int send_group_message(const std::shared_ptr<GroupRecord>& group,
    const char* buffer, int length, SRT_MSGCTRL* control) noexcept
{
    try {
        return send_group_message_implementation(
            group, buffer, length, control);
    } catch (const std::bad_alloc&) {
        return fail(SRT_ENOBUF);
    } catch (...) {
        return fail(SRT_EUNKNOWN);
    }
}

int receive_group_message(
    const std::shared_ptr<GroupRecord>& group,
    char* buffer, int length,
    SRT_MSGCTRL* control) noexcept
{
    try {
        return receive_group_message_implementation(
            group, buffer, length, control);
    } catch (const std::bad_alloc&) {
        return fail(SRT_ENOBUF);
    } catch (...) {
        return fail(SRT_EUNKNOWN);
    }
}

} // namespace robotweax::srt::compat
