// SPDX-License-Identifier: MIT
#include "compat/group_prepared_admission.hpp"

#include "compat/group_registry.hpp"
#include "compat/readiness.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <new>
#include <span>
#include <thread>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

namespace robotweax::srt::compat {
namespace {
thread_local SRTSOCKET selection_child = SRT_INVALID_SOCK;

std::uint64_t steady_now_ns() noexcept
{
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            PreparedGroupMember::Clock::now().time_since_epoch())
            .count());
}

#ifndef _WIN32
bool prepare_pipe_end(int fd) noexcept
{
    const int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0
        && ::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
template <std::size_t N> bool all_zero(const uint8_t (&bytes)[N]) noexcept
{
    return std::ranges::all_of(bytes, [](uint8_t byte) {
        return byte == 0U;
    });
}

void retire_prepared_member(SRTSOCKET member, SRTSOCKET group,
    std::uint64_t group_generation, bool first_member) noexcept
{
    lks::no_locks();
    if (member != SRT_INVALID_SOCK) {
        SocketRegistry::instance().close_failed(member);
    }
    if (first_member && group != SRT_INVALID_SOCK && group_generation != 0U) {
        GroupRegistry::instance().release_empty_mirror(group, group_generation);
    }
}

bool commit_prepared_member_floor(const PreparedGroupMember::Snapshot& snapshot,
    std::uint32_t member_isn, std::uint32_t& committed_floor) noexcept
{
    lks::no_locks();
    std::array<std::byte, 32> key_id {};
    std::array<std::byte, 64> peer_public_key {};
    std::memcpy(key_id.data(), snapshot.verified_key_id, key_id.size());
    std::memcpy(peer_public_key.data(), snapshot.verified_peer_public_key,
        peer_public_key.size());
    return GroupRegistry::instance().commit_group_bound_member(
        snapshot.listener_group_socket, snapshot.group_generation,
        snapshot.member_socket, snapshot.member_generation, member_isn, key_id,
        peer_public_key, committed_floor);
}

void publish_prepared_member(const PreparedGroupMember::Snapshot& snapshot,
    std::uint32_t committed_floor) noexcept
{
    lks::no_locks();
    const auto socket = SocketRegistry::instance().find(snapshot.member_socket);
    if (!socket) {
        return;
    }
    const std::int64_t open_time = srt_time_now();
    std::shared_ptr<ConnectionRuntime> runtime;
    std::shared_ptr<ReadinessSource> readiness;
    bool publish = false;
    {
        std::lock_guard lock(socket->mutex);
        if (socket->member_generation == snapshot.member_generation
            && (socket->state == SRTS_CONNECTING
                || socket->state == SRTS_CONNECTED)) {
            socket->state = SRTS_CONNECTED;
            if (socket->open_time_microseconds == 0) {
                socket->open_time_microseconds = open_time;
            }
            runtime = socket->runtime;
            readiness = socket->readiness_source;
            publish = true;
        }
    }
    if (!publish) {
        return;
    }
    GroupRegistry::instance().update_member(snapshot.listener_group_socket,
        snapshot.group_generation, snapshot.member_socket,
        snapshot.member_generation, SRTS_CONNECTED, SRT_SUCCESS, false,
        open_time);
    if (readiness) {
        ReadinessSignal::notify(*readiness);
    }
    if (runtime) {
        runtime->notify_group_bound_committed(SequenceNumber {committed_floor});
    }
}
#endif
} // namespace

PreparedGroupMember::PreparedGroupMember(const Snapshot& snapshot,
    std::uint32_t member_isn, Clock::time_point expiry, RetireCallback retire,
    CommitFloorCallback on_commit, PublishCallback on_publish) noexcept
    : snapshot_(snapshot)
    , member_isn_(member_isn)
    , expiry_(expiry)
    , retire_(retire)
    , on_commit_(on_commit)
    , on_publish_(on_publish)
{
}

std::shared_ptr<PreparedGroupMember> PreparedGroupMember::prepare(
    const Snapshot& snapshot, std::uint32_t member_isn,
    Clock::time_point expiry, RetireCallback retire,
    CommitFloorCallback on_commit, PublishCallback on_publish) noexcept
{
    if (snapshot.attempt_id == 0U || snapshot.member_generation == 0U
        || snapshot.group_generation == 0U
        || snapshot.member_socket == SRT_INVALID_SOCK
        || snapshot.listener_group_socket == SRT_INVALID_SOCK) {
        return {};
    }
    try {
        return std::shared_ptr<PreparedGroupMember>(new PreparedGroupMember(
            snapshot, member_isn, expiry, retire, on_commit, on_publish));
    } catch (...) {
        return {};
    }
}

int32_t PreparedGroupMember::commit() noexcept
{
    lks::no_locks();
    // Phase 1: claim pending -> committing under the leaf mutex alone.
    {
        std::unique_lock lock(leaf_, std::defer_lock);
        for (;;) {
            const auto state = state_.load(std::memory_order_acquire);
            if (state == State::committed) {
                return ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED;
            }
            if (state == State::closed) {
                return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
            }
            if (state == State::expired || Clock::now() >= expiry_) {
                return ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED;
            }
            if (state == State::committing) {
                std::this_thread::yield();
                continue;
            }
            if (lock.try_lock_until(expiry_)) {
                const auto locked_state =
                    state_.load(std::memory_order_relaxed);
                if (locked_state == State::committed) {
                    return ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED;
                }
                if (locked_state == State::closed) {
                    return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
                }
                if (locked_state == State::expired || Clock::now() >= expiry_) {
                    state_.store(State::expired, std::memory_order_release);
                    lock.unlock();
                    retire_socket();
                    return ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED;
                }
                if (locked_state == State::committing) {
                    lock.unlock();
                    std::this_thread::yield();
                    continue;
                }
                if (!taken_ || on_commit_ == nullptr) {
                    return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
                }
                state_.store(State::committing, std::memory_order_release);
                break;
            }
        }
    }

    // Phase 2: validate same-principal key ID and compute committed_floor under
    // GroupRecord::mutex alone (no leaf or runtime lock held).
    std::uint32_t floor = member_isn_;
    const bool floor_ok = on_commit_(snapshot_, member_isn_, floor);

    // Phase 3: finalize committing -> committed/closed/expired under leaf_.
    int32_t outcome = ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
    {
        std::lock_guard lock(leaf_);
        const auto current = state_.load(std::memory_order_relaxed);
        const bool ended = end_reason_.load(std::memory_order_relaxed)
            != ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE;
        const auto now = Clock::now();
        if (!floor_ok) {
            state_.store(State::closed, std::memory_order_release);
            outcome = ROBOTWEAX_SRT_GROUP_ADMISSION_STALE;
        } else if (current != State::committing || ended) {
            state_.store(State::closed, std::memory_order_release);
            outcome = ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
        } else if (now >= expiry_) {
            state_.store(State::expired, std::memory_order_release);
            outcome = ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED;
        } else {
            committed_floor_.store(floor, std::memory_order_release);
            commit_time_ = now;
            state_.store(State::committed, std::memory_order_release);
            outcome = ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
        }
    }
    if (outcome != ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
        retire_socket();
        return outcome;
    }

    // Phase 4: transition socket state and trigger commit ACK emission.
    if (on_publish_ != nullptr) {
        on_publish_(snapshot_, floor);
    }
    return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
}

int32_t PreparedGroupMember::cancel() noexcept
{
    std::lock_guard lock(leaf_);
    const auto state = state_.load(std::memory_order_relaxed);
    if (state == State::committed) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED;
    }
    if (state == State::closed) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
    }
    if (state == State::expired || Clock::now() >= expiry_) {
        state_.store(State::expired, std::memory_order_release);
        return ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED;
    }
    state_.store(State::closed, std::memory_order_release);
    return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
}

void PreparedGroupMember::cancel_and_notify_watch() noexcept
{
    std::shared_ptr<GroupAdmissionWatch> watch;
    {
        std::lock_guard lock(leaf_);
        const auto state = state_.load(std::memory_order_relaxed);
        if (state == State::pending || state == State::committing) {
            state_.store(State::closed, std::memory_order_release);
        }
        watch = watch_.lock();
    }
    if (watch) {
        watch->notify_state_changed();
    }
}

void PreparedGroupMember::retire_socket() noexcept
{
    const auto state = state_.load(std::memory_order_acquire);
    if (retire_ != nullptr
        && (state == State::closed || state == State::expired)
        && !retired_.exchange(true, std::memory_order_relaxed)) {
        retire_(snapshot_.member_socket, snapshot_.listener_group_socket,
            snapshot_.group_generation, snapshot_.first_member != 0U);
    }
}

void PreparedGroupMember::bind_watch(
    const std::shared_ptr<GroupAdmissionWatch>& watch) noexcept
{
    std::lock_guard lock(leaf_);
    watch_ = watch;
}

bool PreparedGroupMember::end(int32_t reason) noexcept
{
    if (reason == ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE) {
        return false;
    }
    bool committed = false;
    std::shared_ptr<GroupAdmissionWatch> watch;
    {
        std::lock_guard lock(leaf_);
        if (end_reason_.load(std::memory_order_relaxed)
            != ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE) {
            return false;
        }
        end_reason_.store(reason, std::memory_order_release);
        const auto state = state_.load(std::memory_order_relaxed);
        committed = state == State::committed;
        if (state == State::pending || state == State::committing) {
            state_.store(State::closed, std::memory_order_release);
        }
        watch = watch_.lock();
    }
    if (committed && watch) {
        Ended event {};
        event.relay_ticket_id = snapshot_.relay_ticket_id;
        event.member_generation = snapshot_.member_generation;
        event.member_socket = snapshot_.member_socket;
        event.listener_group_socket = snapshot_.listener_group_socket;
        event.reason = reason;
        watch->enqueue_ended(event);
    }
    return true;
}

void PreparedGroupMember::expire() noexcept
{
    {
        std::lock_guard lock(leaf_);
        if (state_.load(std::memory_order_relaxed) == State::pending
            && Clock::now() >= expiry_) {
            state_.store(State::expired, std::memory_order_release);
        }
    }
    retire_socket();
}

std::optional<PreparedGroupMember::Clock::time_point>
PreparedGroupMember::committed_at() const noexcept
{
    if (state_.load(std::memory_order_acquire) != State::committed) {
        return std::nullopt;
    }
    return commit_time_;
}

bool PreparedGroupMember::accepts_receipt(
    std::uint64_t generation, Clock::time_point ingress) const noexcept
{
    std::lock_guard lock(leaf_);
    return state_.load(std::memory_order_relaxed) == State::committed
        && generation == snapshot_.member_generation && ingress >= commit_time_;
}

bool PreparedGroupMember::pending_at(Clock::time_point now) const noexcept
{
    const auto state = state_.load(std::memory_order_acquire);
    return (state == State::pending || state == State::committing)
        && now < expiry_;
}

int32_t PreparedGroupMember::take_snapshot(Snapshot& result) noexcept
{
    std::lock_guard lock(leaf_);
    if (state_.load(std::memory_order_relaxed) != State::pending) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
    }
    const auto now = Clock::now();
    if (now >= expiry_) {
        state_.store(State::expired, std::memory_order_release);
        return ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED;
    }
    taken_ = true;
    result = snapshot_;
    result.remaining_ttl_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(expiry_ - now)
            .count());
    return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
}

std::unique_ptr<GroupAdmissionWatch> GroupAdmissionWatch::open(
    bool monitor_expiry) noexcept
{
    try {
        auto watch =
            std::unique_ptr<GroupAdmissionWatch>(new GroupAdmissionWatch);
#ifndef _WIN32
        int fds[2] {-1, -1};
        if (::pipe(fds) != 0) {
            return {};
        }
        watch->read_fd_ = fds[0];
        watch->write_fd_ = fds[1];
        if (!prepare_pipe_end(fds[0]) || !prepare_pipe_end(fds[1])) {
            return {};
        }
        watch->ended_write_fd_.store(fds[1], std::memory_order_release);
#endif
        if (monitor_expiry) {
            watch->expiry_worker_ = std::thread([ptr = watch.get()] {
                ptr->monitor_expiry();
            });
        }
        return watch;
    } catch (...) {
        return {};
    }
}

GroupAdmissionWatch::~GroupAdmissionWatch()
{
    close();
    for (auto* list : {ended_incoming_.exchange(nullptr), ended_head_}) {
        while (list != nullptr) {
            auto* next = list->next;
            delete list;
            list = next;
        }
    }
}

int32_t GroupAdmissionWatch::poll_fd() const noexcept
{
    std::lock_guard lock(mutex_);
    return read_fd_;
}

void GroupAdmissionWatch::signal_locked() noexcept
{
#ifndef _WIN32
    if (signaled_ || write_fd_ < 0) {
        return;
    }
    constexpr char signal = 1;
    ssize_t result = 0;
    do {
        result = ::write(write_fd_, &signal, 1);
    } while (result < 0 && errno == EINTR);
    signaled_ = result == 1 || (result < 0 && errno == EAGAIN);
#else
    signaled_ = true;
#endif
}

void GroupAdmissionWatch::enqueue_ended(const Ended& event) noexcept
{
    auto* node = new (std::nothrow) EndedNode;
    if (node == nullptr) {
        return;
    }
    node->event = event;
    node->next = ended_incoming_.load(std::memory_order_relaxed);
    while (!ended_incoming_.compare_exchange_weak(node->next, node,
        std::memory_order_release, std::memory_order_relaxed)) {
    }
#ifndef _WIN32
    ended_writers_.fetch_add(1U, std::memory_order_acq_rel);
    const int fd = ended_write_fd_.load(std::memory_order_acquire);
    if (fd >= 0) {
        constexpr char signal = 1;
        ssize_t result = 0;
        do {
            result = ::write(fd, &signal, 1);
        } while (result < 0 && errno == EINTR);
    }
    ended_writers_.fetch_sub(1U, std::memory_order_acq_rel);
#endif
    {
        std::lock_guard lock(mutex_);
    }
    event_ready_.notify_all();
}

void GroupAdmissionWatch::collect_ended_locked() noexcept
{
    auto* incoming =
        ended_incoming_.exchange(nullptr, std::memory_order_acquire);
    EndedNode* ordered = nullptr;
    while (incoming != nullptr) {
        auto* next = incoming->next;
        incoming->next = ordered;
        ordered = incoming;
        incoming = next;
    }
    while (ordered != nullptr) {
        auto* next = ordered->next;
        ordered->next = nullptr;
        if (ended_tail_ != nullptr) {
            ended_tail_->next = ordered;
        } else {
            ended_head_ = ordered;
        }
        ended_tail_ = ordered;
        ordered = next;
    }
}

void GroupAdmissionWatch::rearm_signal_locked() noexcept
{
#ifndef _WIN32
    if (read_fd_ < 0) {
        return;
    }
    char bytes[64];
    ssize_t result = 0;
    do {
        result = ::read(read_fd_, bytes, sizeof(bytes));
    } while (result > 0 || (result < 0 && errno == EINTR));
#endif
    signaled_ = false;
    collect_ended_locked();
    if (stopped_ || !queued_.empty() || ended_head_ != nullptr) {
        signal_locked();
    }
}

int32_t GroupAdmissionWatch::enqueue(
    const std::shared_ptr<PreparedGroupMember>& member) noexcept
{
    if (!member) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    std::unique_lock lock(mutex_);
    if (stopped_) {
        lock.unlock();
        (void)member->cancel();
        member->retire_socket();
        return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
    }
    const auto now = Clock::now();
    if (now >= member->expiry_) {
        lock.unlock();
        member->expire();
        return ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED;
    }
    if (!member->pending_at(now)) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
    }
    if (member->offered_.exchange(true, std::memory_order_relaxed)) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_STALE;
    }
    if (!expiry_worker_.joinable()) {
        std::erase_if(queued_, [now](const auto& pending) {
            return !pending->pending_at(now);
        });
    }
    std::erase_if(attempts_, [](const auto& existing) {
        const auto pending = existing.lock();
        return !pending || pending->published_generation() != 0U;
    });
    if (queued_.size() == capacity) {
        lock.unlock();
        (void)member->cancel();
        member->retire_socket();
        return ROBOTWEAX_SRT_GROUP_ADMISSION_RESOURCE;
    }
    try {
        attempts_.push_back(member);
        try {
            queued_.push_back(member);
        } catch (...) {
            attempts_.pop_back();
            throw;
        }
    } catch (...) {
        rearm_signal_locked();
        lock.unlock();
        (void)member->cancel();
        member->retire_socket();
        return ROBOTWEAX_SRT_GROUP_ADMISSION_RESOURCE;
    }
    signal_locked();
    changed_.notify_one();
    event_ready_.notify_all();
    return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
}

int32_t GroupAdmissionWatch::take(
    std::shared_ptr<PreparedGroupMember>& member, Snapshot& snapshot) noexcept
{
    std::unique_lock lock(mutex_);
    if (stopped_) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
    }
    while (!queued_.empty()) {
        auto candidate = std::move(queued_.front());
        queued_.erase(queued_.begin());
        rearm_signal_locked();
        if (candidate->take_snapshot(snapshot)
            == ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
            member = std::move(candidate);
            return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
        }
        lock.unlock();
        candidate->expire();
        lock.lock();
        if (stopped_) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
        }
    }
    rearm_signal_locked();
    return ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY;
}

int32_t GroupAdmissionWatch::take_ended(Ended& event) noexcept
{
    std::lock_guard lock(mutex_);
    if (stopped_) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
    }
    collect_ended_locked();
    if (ended_head_ == nullptr) {
        rearm_signal_locked();
        if (ended_head_ == nullptr) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY;
        }
    }
    auto* node = ended_head_;
    ended_head_ = node->next;
    if (ended_head_ == nullptr) {
        ended_tail_ = nullptr;
    }
    event = node->event;
    delete node;
    rearm_signal_locked();
    return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
}

int32_t GroupAdmissionWatch::wait_for(std::int32_t timeout_ms) noexcept
{
    std::unique_lock lock(mutex_);
    auto ready = [this]() noexcept {
        collect_ended_locked();
        return stopped_ || !queued_.empty() || ended_head_ != nullptr;
    };
    if (!ready()) {
        if (timeout_ms == 0) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY;
        }
        if (timeout_ms < 0) {
            event_ready_.wait(lock, ready);
        } else {
            (void)event_ready_.wait_for(
                lock, std::chrono::milliseconds {timeout_ms}, ready);
        }
    }
    if (stopped_) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED;
    }
    return (!queued_.empty() || ended_head_ != nullptr)
        ? ROBOTWEAX_SRT_GROUP_ADMISSION_OK
        : ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY;
}

void GroupAdmissionWatch::notify_state_changed() noexcept
{
    {
        std::lock_guard lock(mutex_);
    }
    changed_.notify_one();
}

void GroupAdmissionWatch::monitor_expiry() noexcept
{
    std::unique_lock lock(mutex_);
    while (!stopped_) {
        std::shared_ptr<PreparedGroupMember> due;
        auto wake = Clock::time_point::max();
        const auto now = Clock::now();
        for (auto it = attempts_.begin(); it != attempts_.end();) {
            auto member = it->lock();
            if (!member || member->published_generation() != 0U) {
                it = attempts_.erase(it);
                continue;
            }
            if (!member->pending_at(now)) {
                due = std::move(member);
                attempts_.erase(it);
                std::erase(queued_, due);
                rearm_signal_locked();
                break;
            }
            wake = std::min(wake, member->expiry_);
            ++it;
        }
        if (due) {
            lock.unlock();
            due->expire();
            lock.lock();
        } else if (wake == Clock::time_point::max()) {
            changed_.wait(lock);
        } else {
            (void)changed_.wait_until(lock, wake);
        }
    }
}

void GroupAdmissionWatch::stop() noexcept
{
    std::vector<std::shared_ptr<PreparedGroupMember>> queued;
    std::vector<std::weak_ptr<PreparedGroupMember>> attempts;
    {
        std::lock_guard stop_lock(stop_mutex_);
        {
            std::lock_guard lock(mutex_);
            if (stopped_) {
                return;
            }
            stopped_ = true;
            signal_locked();
            changed_.notify_one();
            event_ready_.notify_all();
            queued.swap(queued_);
            attempts.swap(attempts_);
        }
        for (const auto& attempt : attempts) {
            if (const auto member = attempt.lock()) {
                (void)member->cancel();
            }
        }
    }
    for (const auto& attempt : attempts) {
        if (const auto member = attempt.lock()) {
            member->retire_socket();
        }
    }
}

void GroupAdmissionWatch::close() noexcept
{
    stop();
    std::lock_guard close_lock(close_mutex_);
    if (expiry_worker_.joinable()) {
        expiry_worker_.join();
    }
#ifndef _WIN32
    ended_write_fd_.store(-1, std::memory_order_release);
    while (ended_writers_.load(std::memory_order_acquire) != 0U) {
        std::this_thread::yield();
    }
    std::lock_guard lock(mutex_);
    if (read_fd_ >= 0) {
        ::close(read_fd_);
        read_fd_ = -1;
    }
    if (write_fd_ >= 0) {
        ::close(write_fd_);
        write_fd_ = -1;
    }
#endif
}

GroupAdmissionSelectionScope::GroupAdmissionSelectionScope(
    SRTSOCKET child) noexcept
    : previous_(selection_child)
{
    selection_child = child;
}

GroupAdmissionSelectionScope::~GroupAdmissionSelectionScope()
{
    selection_child = previous_;
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
std::shared_ptr<PreparedGroupMember> create_prepared_group_member(
    const ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1& snapshot,
    std::uint32_t member_isn, PreparedGroupMember::Clock::time_point expiry,
    const std::shared_ptr<GroupAdmissionWatch>& watch) noexcept
{
    auto member = PreparedGroupMember::prepare(snapshot, member_isn, expiry,
        retire_prepared_member, commit_prepared_member_floor,
        publish_prepared_member);
    if (member && watch) {
        member->bind_watch(watch);
    }
    return member;
}
#endif

} // namespace robotweax::srt::compat

struct ROBOTWEAX_SRT_GroupAdmissionWatchV1_ {
    std::shared_ptr<robotweax::srt::compat::GroupAdmissionWatch> watch;
};

struct ROBOTWEAX_SRT_GroupPreparedMemberV1_ {
    std::shared_ptr<robotweax::srt::compat::PreparedGroupMember> member;
};

extern "C" {

uint64_t robotweax_srt_group_admission_now_ns_v1(void)
{
    return robotweax::srt::compat::steady_now_ns();
}

int32_t robotweax_srt_group_admission_watch_open_v1(SRTSOCKET listener,
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1** out, int32_t* poll_fd)
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)listener;
    (void)out;
    (void)poll_fd;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED;
#else
    using namespace robotweax::srt::compat;
    if (!out || !poll_fd) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    const auto record = SocketRegistry::instance().find(listener);
    if (!record) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    try {
        auto handle = std::make_unique<ROBOTWEAX_SRT_GroupAdmissionWatchV1_>();
        handle->watch = GroupAdmissionWatch::open(true);
        if (!handle->watch) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_RESOURCE;
        }
        const auto fd = handle->watch->poll_fd();
        {
            std::lock_guard guard(record->mutex);
            if ((record->state != SRTS_INIT && record->state != SRTS_OPENED)
                || record->group_admission_watch
                || record->group_id != SRT_INVALID_SOCK
                || record->private_profile_callback
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                || record->live_ag1_listener_watch || record->live_ag1_caller
#endif
            ) {
                return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
            }
            record->group_admission_watch = handle->watch;
        }
        *poll_fd = fd;
        *out = handle.release();
        return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
    } catch (...) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_RESOURCE;
    }
#endif
}

int32_t robotweax_srt_group_admission_select_v1(SRTSOCKET child,
    const ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1* selection,
    uint32_t selection_size)
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)child;
    (void)selection;
    (void)selection_size;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED;
#else
    using namespace robotweax::srt::compat;
    if (!selection
        || selection_size != sizeof(ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1)
        || child == SRT_INVALID_SOCK || selection_child != child) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    const auto& value = *selection;
    if (value.defer > 1U || !all_zero(value.reserved)) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    if (value.defer == 0U) {
        if (value.relay_ticket_id != 0U
            || value.relay_ticket_deadline_ns != 0U) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
        }
    } else {
        if (value.relay_ticket_id == 0U) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
        }
        const auto now = steady_now_ns();
        if (value.relay_ticket_deadline_ns <= now) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED;
        }
        if (value.relay_ticket_deadline_ns - now > 30'000'000'000ULL) {
            return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
        }
    }
    const auto record = SocketRegistry::instance().find(child);
    if (!record) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    std::lock_guard guard(record->mutex);
    if (record->state != SRTS_CONNECTING || !record->listen_callback_active
        || record->group_admission_selection.has_value()) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    if (value.defer == 1U && record->group_admission_setup_watch.expired()) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    record->group_admission_selection = value;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_OK;
#endif
}

int32_t robotweax_srt_group_admission_take_prepared_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch,
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1** out,
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1* snapshot, uint32_t snapshot_size)
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)watch;
    (void)out;
    (void)snapshot;
    (void)snapshot_size;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED;
#else
    if (!watch || !out || !snapshot
        || snapshot_size != sizeof(ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1)) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    auto handle = std::unique_ptr<ROBOTWEAX_SRT_GroupPreparedMemberV1_>(
        new (std::nothrow) ROBOTWEAX_SRT_GroupPreparedMemberV1_);
    if (!handle) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_RESOURCE;
    }
    const auto result = watch->watch->take(handle->member, *snapshot);
    if (result == ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
        *out = handle.release();
    }
    return result;
#endif
}

int32_t robotweax_srt_group_admission_commit_v1(
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member)
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)member;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED;
#else
    if (!member
        || robotweax::srt::compat::selection_child != SRT_INVALID_SOCK) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    return member->member->commit();
#endif
}

int32_t robotweax_srt_group_admission_cancel_v1(
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member)
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)member;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED;
#else
    if (!member) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    const auto result = member->member->cancel();
    member->member->retire_socket();
    return result;
#endif
}

void robotweax_srt_group_admission_release_v1(
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member)
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (member) {
        (void)robotweax_srt_group_admission_cancel_v1(member);
        delete member;
    }
#else
    (void)member;
#endif
}

int32_t robotweax_srt_group_admission_take_ended_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch,
    ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1* out, uint32_t out_size)
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)watch;
    (void)out;
    (void)out_size;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED;
#else
    if (!watch || !out
        || out_size != sizeof(ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1)) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    return watch->watch->take_ended(*out);
#endif
}

int32_t robotweax_srt_group_admission_wait_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch, int32_t timeout_ms)
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    (void)watch;
    (void)timeout_ms;
    return ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED;
#else
    if (!watch) {
        return ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID;
    }
    return watch->watch->wait_for(timeout_ms);
#endif
}

void robotweax_srt_group_admission_watch_close_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch)
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (watch) {
        watch->watch->close();
    }
#else
    (void)watch;
#endif
}

void robotweax_srt_group_admission_watch_release_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch)
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    robotweax_srt_group_admission_watch_close_v1(watch);
    delete watch;
#else
    (void)watch;
#endif
}

} // extern "C"
