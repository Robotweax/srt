// SPDX-License-Identifier: MIT
#include "compat/ag1_live_member_api.hpp"
#include "compat/socket_registry.hpp"
#include "compat/socket_io.hpp"
#include "compat/group_registry.hpp"
#include "compat/ag1_key_lifetime.hpp"
#include "robotweax/srt/crypto.hpp"

#include <algorithm>
#include <new>

namespace {
using namespace robotweax::srt::compat;
using ag1::PreparedMember;
using ag1::PreparedWatch;
using Clock = PreparedMember::Clock;
using Selection = robotweax_srt_private_ag1_selection_v1;
using Snapshot = robotweax_srt_private_ag1_snapshot_v1;

thread_local SRTSOCKET selection_child = SRT_INVALID_SOCK;

template <std::size_t N> bool zero(const uint8_t (&bytes)[N]) noexcept
{
    return std::ranges::all_of(bytes, [](uint8_t byte) {
        return byte == 0;
    });
}

std::uint64_t now_ns() noexcept
{
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            Clock::now().time_since_epoch())
            .count());
}

void close_pending(SRTSOCKET child) noexcept
{
    lks::no_locks();
    SocketRegistry::instance().close_failed(child);
}
}

struct robotweax_srt_private_ag1_watch_v1 {
    std::shared_ptr<PreparedWatch> watch;
};

struct robotweax_srt_private_ag1_prepared_v1 {
    std::shared_ptr<PreparedMember> member;
};

bool ag1::key_refresh_rate_allows_lifetime(
    const SocketOptions& options) noexcept
{
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (robotweax::srt::ag1_r6::key_lifetime_mutant.load(
            std::memory_order_acquire)
        == robotweax::srt::ag1_r6::KeyLifetimeMutant::
            setup_accepts_low_refresh_rate)
        return true;
#endif
    const auto configured = static_cast<std::uint64_t>(
        options.get(SocketOption::key_refresh_rate_packets).value);
    const std::uint64_t effective = configured == 0U
        ? robotweax::srt::default_key_refresh_rate
        : configured;
    return effective >= key_lifetime_limits().positions;
}

bool ag1::configure_live_caller(SRTSOCKET child,
    const peer_authentication::Ag1Binding& binding, bool create,
    std::optional<std::uint32_t> initial_sequence) noexcept
{
    if (binding.slot > 1
        || (initial_sequence && *initial_sequence > 0x7fff'ffffU)
        || !is_group_handle(static_cast<SRTSOCKET>(binding.caller_group))
        || !is_group_handle(static_cast<SRTSOCKET>(binding.listener_group))
        || std::ranges::all_of(binding.incarnation,
               [](std::byte byte) {
                   return byte == std::byte {};
               })
            != create)
        return false;
    const auto socket = SocketRegistry::instance().find(child);
    if (!socket)
        return false;
    std::lock_guard lock(socket->mutex);
    if ((socket->state != SRTS_INIT && socket->state != SRTS_OPENED)
        || socket->live_ag1_caller || socket->live_ag1_listener_watch
        || socket->group_id != SRT_INVALID_SOCK
        || !key_refresh_rate_allows_lifetime(socket->native_options))
        return false;
    socket->live_ag1_caller = SocketRecord::LiveAg1CallerSelection {
        binding, create, initial_sequence};
    return true;
}

ag1::LiveSelectionScope::LiveSelectionScope(SRTSOCKET child) noexcept
    : previous_(selection_child)
{
    selection_child = child;
}

ag1::LiveSelectionScope::~LiveSelectionScope()
{
    selection_child = previous_;
}

int32_t ag1::stage_live_ag1_prepared(const std::shared_ptr<SocketRecord>& child,
    const Snapshot& snapshot, Clock::time_point setup_expiry,
    SRTSOCKET listener, const std::shared_ptr<CryptoSession>& crypto) noexcept
{
    if (!child)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    std::shared_ptr<PreparedWatch> watch;
    std::shared_ptr<PreparedMember> member;
    {
        std::lock_guard guard(child->mutex);
        const auto& selection = child->live_ag1_selection;
        if (child->state != SRTS_CONNECTING || !selection
            || selection->profile != 1 || child->live_ag1_prepared
            || !snapshot.member_generation || !snapshot.attempt_id
            || !key_refresh_rate_allows_lifetime(child->native_options))
            return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
        watch = child->live_ag1_setup_watch.lock();
        if (!watch)
            return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
        if (snapshot.member_socket
                != static_cast<SRTSOCKET>(child->protocol_socket_id)
            || snapshot.relay_ticket_id != selection->relay_ticket_id
            || snapshot.caller_group_id != selection->caller_group_id
            || snapshot.listener_group_id != selection->listener_group_id
            || snapshot.operation != selection->operation
            || snapshot.slot != selection->slot
            || !std::ranges::equal(snapshot.context, selection->context)
            || zero(snapshot.verified_key_id) || zero(snapshot.incarnation)
            || (selection->operation == 1 ? zero(snapshot.creation_id)
                                          : !zero(snapshot.creation_id)
                        || !std::ranges::equal(
                            snapshot.incarnation, selection->incarnation)))
            return ROBOTWEAX_SRT_PRIVATE_AG1_STALE;
        const auto deadline =
            Clock::time_point {std::chrono::duration_cast<Clock::duration>(
                std::chrono::nanoseconds {
                    selection->relay_ticket_deadline_ns})};
        const auto expiry = std::min(setup_expiry, deadline);
        if (listener != SRT_INVALID_SOCK) {
            if (!crypto)
                return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
            SRT_SOCKGROUPDATA row {};
            row.id = snapshot.member_socket;
            // Rows are visible only once the staged runtime can receive.
            row.sockstate = SRTS_CONNECTED;
            row.memberstate = SRT_GST_IDLE;
            row.token = -1;
            int address_size = sizeof(row.peeraddr);
            if (write_ip_endpoint(child->peer_endpoint,
                    reinterpret_cast<sockaddr*>(&row.peeraddr), &address_size)
                == SRT_ERROR)
                return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
            const auto receive_capacity = static_cast<std::uint32_t>(
                std::min<std::size_t>(
                    child->native_options.receive_buffer_packets(),
                    static_cast<std::size_t>(
                        child->public_options.flow_window_packets)));
            const auto status = GroupRegistry::instance().reserve_live_member(
                listener, snapshot, row, child->peer_connection_initial_sequence,
                receive_capacity, child->public_options, expiry, close_pending,
                member);
            if (status != ROBOTWEAX_SRT_PRIVATE_AG1_OK)
                return status;
        } else {
            // Lifecycle-only fixtures have no reservation.
            member =
                PreparedMember::prepare(snapshot, expiry, close_pending, false);
            if (!member)
                return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
        }
        child->live_ag1_prepared = member;
        // The setup actor has finished KM. The runtime takes these keys
        // before the prepared handle can be offered.
        child->crypto = crypto;
    }
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t ag1::offer_live_ag1_prepared(
    const std::shared_ptr<SocketRecord>& child) noexcept
{
    std::shared_ptr<PreparedWatch> watch;
    std::shared_ptr<PreparedMember> member;
    {
        std::lock_guard lock(child->mutex);
        watch = child->live_ag1_setup_watch.lock();
        member = child->live_ag1_prepared;
    }
    if (watch && member)
        member->bind_watch(watch);
    return watch ? watch->enqueue(member) : ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
}

uint64_t robotweax_srt_private_ag1_now_ns_v1(void)
{
    return now_ns();
}

int32_t robotweax_srt_private_ag1_watch_open_v1(SRTSOCKET listener,
    robotweax_srt_private_ag1_watch_v1** out, int32_t* poll_fd)
{
    if (!out || !poll_fd)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    auto record = SocketRegistry::instance().find(listener);
    if (!record)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    try {
        auto handle = std::make_unique<robotweax_srt_private_ag1_watch_v1>();
        handle->watch = PreparedWatch::open(true);
        if (!handle->watch)
            return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
        const auto fd = handle->watch->poll_fd();
        {
            std::lock_guard guard(record->mutex);
            if ((record->state != SRTS_INIT && record->state != SRTS_OPENED)
                || record->live_ag1_listener_watch
                || record->private_profile_callback || record->live_ag1_caller)
                return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
            record->live_ag1_listener_watch = handle->watch;
        }
        *poll_fd = fd;
        *out = handle.release();
        return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
    } catch (...) {
        return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
    }
}

int32_t robotweax_srt_private_ag1_select_v1(
    SRTSOCKET child, const Selection* selection, uint32_t selection_size)
{
    if (!selection || selection_size != sizeof(Selection)
        || child == SRT_INVALID_SOCK || selection_child != child)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    const auto& value = *selection;
    if (value.profile > 1 || value.reserved != 0 || !zero(value.reserved_tail))
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    if (value.profile == 0) {
        if (value.operation || value.slot || value.relay_ticket_id
            || value.relay_ticket_deadline_ns || value.caller_group_id
            || value.listener_group_id || !zero(value.context)
            || !zero(value.incarnation))
            return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    } else {
        if ((value.operation != 1 && value.operation != 2) || value.slot > 1
            || value.relay_ticket_id == 0
            || !is_group_handle(static_cast<SRTSOCKET>(value.caller_group_id))
            || !is_group_handle(static_cast<SRTSOCKET>(value.listener_group_id))
            || zero(value.incarnation) != (value.operation == 1))
            return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
        const auto now = now_ns();
        if (value.relay_ticket_deadline_ns <= now)
            return ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED;
        if (value.relay_ticket_deadline_ns - now > 30'000'000'000ULL)
            return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    }
    const auto record = SocketRegistry::instance().find(child);
    if (!record)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    std::lock_guard guard(record->mutex);
    if (record->state != SRTS_CONNECTING || !record->listen_callback_active
        || record->live_ag1_setup_watch.expired() || record->live_ag1_selection)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    record->live_ag1_selection = value;
    if (value.profile == 0)
        record->selected_child_profile.emplace();
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t robotweax_srt_private_ag1_take_prepared_v1(
    robotweax_srt_private_ag1_watch_v1* watch,
    robotweax_srt_private_ag1_prepared_v1** out, Snapshot* snapshot,
    uint32_t snapshot_size)
{
    if (!watch || !out || !snapshot || snapshot_size != sizeof(Snapshot))
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    auto handle = std::unique_ptr<robotweax_srt_private_ag1_prepared_v1>(
        new (std::nothrow) robotweax_srt_private_ag1_prepared_v1);
    if (!handle)
        return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
    const auto result = watch->watch->take(handle->member, *snapshot);
    if (result == ROBOTWEAX_SRT_PRIVATE_AG1_OK)
        *out = handle.release();
    return result;
}

int32_t robotweax_srt_private_ag1_commit_v1(
    robotweax_srt_private_ag1_prepared_v1* member)
{
    if (!member || selection_child != SRT_INVALID_SOCK)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    return member->member->commit();
}

int32_t robotweax_srt_private_ag1_cancel_v1(
    robotweax_srt_private_ag1_prepared_v1* member)
{
    if (!member)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    const auto result = member->member->cancel();
    member->member->retire_socket();
    return result;
}

void robotweax_srt_private_ag1_release_v1(
    robotweax_srt_private_ag1_prepared_v1* member)
{
    if (member) {
        (void)robotweax_srt_private_ag1_cancel_v1(member);
        delete member;
    }
}

int32_t robotweax_srt_private_ag1_socket_end_reason_v1(
    SRTSOCKET member, int32_t* reason)
{
    if (!reason)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    const auto record = SocketRegistry::instance().find(member);
    if (!record)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    std::shared_ptr<ag1::LiveEndState> end;
    {
        std::lock_guard guard(record->mutex);
        end = record->live_ag1_end;
    }
    if (!end)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    *reason = end->reason.load(std::memory_order_acquire);
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t robotweax_srt_private_ag1_member_end_reason_v1(
    robotweax_srt_private_ag1_prepared_v1* member, int32_t* reason)
{
    if (!member || !reason)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    *reason = member->member->end_reason();
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t robotweax_srt_private_ag1_take_ended_v1(
    robotweax_srt_private_ag1_watch_v1* watch,
    robotweax_srt_private_ag1_ended_v1* out, uint32_t out_size)
{
    if (!watch || !out
        || out_size != sizeof(robotweax_srt_private_ag1_ended_v1))
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    return watch->watch->take_ended(*out);
}

int32_t robotweax_srt_private_ag1_remaining_positions_v1(
    SRTSOCKET member, uint64_t* remaining)
{
    if (!remaining)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    const auto record = SocketRegistry::instance().find(member);
    if (!record)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    std::shared_ptr<ag1::LiveEndState> end;
    {
        std::lock_guard guard(record->mutex);
        end = record->live_ag1_end;
    }
    if (!end)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    const auto limit = end->limit.load(std::memory_order_acquire);
    const auto used = end->position.load(std::memory_order_acquire);
    *remaining = used >= limit ? 0 : limit - used;
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t robotweax_srt_private_ag1_watch_queue_full_count_v1(
    robotweax_srt_private_ag1_watch_v1* watch, uint64_t* out)
{
    if (!watch || !out)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    *out = watch->watch->queue_full_count();
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

void robotweax_srt_private_ag1_watch_close_v1(
    robotweax_srt_private_ag1_watch_v1* watch)
{
    if (watch)
        watch->watch->close();
}

void robotweax_srt_private_ag1_watch_release_v1(
    robotweax_srt_private_ag1_watch_v1* watch)
{
    robotweax_srt_private_ag1_watch_close_v1(watch);
    delete watch;
}
