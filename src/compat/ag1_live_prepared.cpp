// SPDX-License-Identifier: MIT
#include "compat/ag1_live_prepared.hpp"
#include "ag1_r6_crypto_fixtures.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <limits>
#include <new>
#include <thread>
#include <unistd.h>

namespace robotweax::srt::compat::ag1 {
namespace {
bool prepare_pipe_end(int fd) noexcept
{
    const int flags = ::fcntl(fd, F_GETFL);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0
        && ::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
}
}

PreparedMember::PreparedMember(const Snapshot& snapshot,
    Clock::time_point expiry, RetireSocket retire, bool can_commit) noexcept
    : snapshot_(snapshot)
    , expiry_(expiry)
    , retire_(retire)
    , can_commit_(can_commit)
{
}

std::shared_ptr<PreparedMember> PreparedMember::prepare(
    const Snapshot& snapshot, Clock::time_point expiry, RetireSocket retire,
    bool can_commit) noexcept
{
    if (snapshot.attempt_id == 0 || snapshot.member_generation == 0)
        return {};
    try {
        return std::shared_ptr<PreparedMember>(
            new PreparedMember(snapshot, expiry, retire, can_commit));
    } catch (...) {
        return {};
    }
}

int32_t PreparedMember::commit() noexcept
{
    // The relay owns any outer admission lock. The library takes only this
    // leaf. Retrying an early/spurious lock miss never extends the deadline.
    lks::no_locks();
    std::unique_lock lock(leaf_, std::defer_lock);
    for (;;) {
        const auto state = state_.load(std::memory_order_acquire);
        if (state == State::committed)
            return ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED;
        if (state == State::closed)
            return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
        if (state == State::expired || Clock::now() >= expiry_)
            return ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED;
        if (lock.try_lock_until(expiry_))
            break;
    }
    const auto state = state_.load(std::memory_order_relaxed);
    if (state == State::committed)
        return ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED;
    if (state == State::closed)
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    const auto now = Clock::now();
    if (state == State::expired || now >= expiry_)
        return ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED;
    if (!taken_ || !can_commit_)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    commit_time_ = now;
    state_.store(State::committed, std::memory_order_release);
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t PreparedMember::cancel() noexcept
{
    std::lock_guard lock(leaf_);
    const auto state = state_.load(std::memory_order_relaxed);
    if (state == State::committed)
        return ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED;
    if (state == State::closed)
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    if (state == State::expired || Clock::now() >= expiry_) {
        state_.store(State::expired, std::memory_order_release);
        return ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED;
    }
    state_.store(State::closed, std::memory_order_release);
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

void PreparedMember::retire_socket() noexcept
{
    const auto state = state_.load(std::memory_order_acquire);
    if (retire_ && (state == State::closed || state == State::expired)
        && !retired_.exchange(true, std::memory_order_relaxed))
        retire_(snapshot_.member_socket);
}

void PreparedMember::bind_watch(
    const std::shared_ptr<PreparedWatch>& watch) noexcept
{
    std::lock_guard lock(leaf_);
    watch_ = watch;
}
bool PreparedMember::end(int32_t reason, std::uint64_t positions) noexcept
{
    if (reason == ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE)
        return false;
    bool committed = false;
    std::shared_ptr<PreparedWatch> watch;
    {
        std::lock_guard lock(leaf_);
        const bool first = end_reason_.load(std::memory_order_relaxed)
            == ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        const auto mutant =
            ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire);
        const bool repeat_event =
            mutant == ag1_r6::KeyLifetimeMutant::event_on_every_transition;
        const bool overwrite =
            mutant == ag1_r6::KeyLifetimeMutant::reason_overwritten;
        if (!first && !repeat_event && !overwrite)
            return false;
        if (first || overwrite)
            end_reason_.store(reason, std::memory_order_release);
#else
        if (!first)
            return false;
        end_reason_.store(reason, std::memory_order_release);
#endif
        const auto state = state_.load(std::memory_order_relaxed);
        committed = state == State::committed;
        // A member that ends before commit can no longer be committed.
        if (state == State::pending)
            state_.store(State::closed, std::memory_order_release);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (mutant == ag1_r6::KeyLifetimeMutant::event_ignores_commit)
            committed = true;
#endif
        watch = watch_.lock();
    }
    // Leaf released. The queue takes no lock.
    if (committed && watch) {
        Ended event {};
        event.relay_ticket_id = snapshot_.relay_ticket_id;
        event.member_generation = snapshot_.member_generation;
        event.positions = positions;
        event.member_socket = snapshot_.member_socket;
        event.reason = reason;
        watch->enqueue_ended(event);
    }
    return true;
}
void PreparedMember::expire() noexcept
{
    {
        std::lock_guard lock(leaf_);
        if (state_.load(std::memory_order_relaxed) == State::pending
            && Clock::now() >= expiry_)
            state_.store(State::expired, std::memory_order_release);
    }
    retire_socket();
}

std::uint64_t PreparedMember::published_generation() const noexcept
{
    return state_.load(std::memory_order_acquire) == State::committed
        ? snapshot_.member_generation
        : 0;
}

std::optional<PreparedMember::Clock::time_point>
PreparedMember::committed_at() const noexcept
{
    // commit() publishes the timestamp before its release store. The
    // timestamp is immutable once the member has committed.
    if (state_.load(std::memory_order_acquire) != State::committed)
        return std::nullopt;
    return commit_time_;
}

bool PreparedMember::accepts_receipt(
    std::uint64_t generation, Clock::time_point ingress
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    ,
    Clock::time_point* checked
#endif
) const noexcept
{
    std::lock_guard lock(leaf_);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (checked)
        *checked = Clock::now();
#endif
    return state_.load(std::memory_order_relaxed) == State::committed
        && generation == snapshot_.member_generation && ingress > commit_time_;
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
PreparedMember::Clock::time_point
PreparedMember::commit_time_for_testing() const noexcept
{
    std::lock_guard lock(leaf_);
    return commit_time_;
}
#endif

bool PreparedMember::pending_at(Clock::time_point now) const noexcept
{
    return state_.load(std::memory_order_acquire) == State::pending
        && now < expiry_;
}

int32_t PreparedMember::take_snapshot(Snapshot& result) noexcept
{
    std::lock_guard lock(leaf_);
    if (state_.load(std::memory_order_relaxed) != State::pending)
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    const auto now = Clock::now();
    if (now >= expiry_)
        return ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED;
    taken_ = true;
    result = snapshot_;
    result.remaining_ttl_ns = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(expiry_ - now)
            .count());
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

std::unique_ptr<PreparedWatch> PreparedWatch::open(bool monitor) noexcept
{
    try {
        auto watch = std::unique_ptr<PreparedWatch>(new PreparedWatch);
        int fds[2];
        if (::pipe(fds) != 0)
            return {};
        watch->read_fd_ = fds[0];
        watch->write_fd_ = fds[1];
        if (!prepare_pipe_end(fds[0]) || !prepare_pipe_end(fds[1]))
            return {};
        watch->ended_write_fd_.store(fds[1]);
        if (monitor)
            watch->expiry_worker_ = std::thread([ptr = watch.get()] {
                ptr->monitor_expiry();
            });
        return watch;
    } catch (...) {
        return {};
    }
}

PreparedWatch::~PreparedWatch()
{
    close();
    for (auto* list : {ended_incoming_.exchange(nullptr), ended_head_}) {
        while (list) {
            auto* next = list->next;
            delete list;
            list = next;
        }
    }
}

int PreparedWatch::poll_fd() const noexcept
{
    std::lock_guard lock(mutex_);
    return read_fd_;
}

void PreparedWatch::signal_locked() noexcept
{
    if (signaled_ || write_fd_ < 0)
        return;
    constexpr char signal = 1;
    ssize_t result;
    do {
        result = ::write(write_fd_, &signal, 1);
    } while (result < 0 && errno == EINTR);
    signaled_ = result == 1 || (result < 0 && errno == EAGAIN);
}

void PreparedWatch::enqueue_ended(const Ended& event) noexcept
{
    auto* node = new (std::nothrow) EndedNode;
    if (!node)
        return; // The reason stays readable through the member handle.
    node->event = event;
    node->next = ended_incoming_.load(std::memory_order_relaxed);
    while (!ended_incoming_.compare_exchange_weak(node->next, node,
        std::memory_order_release, std::memory_order_relaxed)) {
    }
    // Wake the consumer. A full pipe is already readable.
    ended_writers_.fetch_add(1);
    const int fd = ended_write_fd_.load();
    if (fd >= 0) {
        constexpr char signal = 1;
        ssize_t result;
        do {
            result = ::write(fd, &signal, 1);
        } while (result < 0 && errno == EINTR);
    }
    ended_writers_.fetch_sub(1);
}

void PreparedWatch::collect_ended_locked() noexcept
{
    auto* incoming =
        ended_incoming_.exchange(nullptr, std::memory_order_acquire);
    // The stack is newest first; reverse it to keep arrival order.
    EndedNode* ordered = nullptr;
    while (incoming) {
        auto* next = incoming->next;
        incoming->next = ordered;
        ordered = incoming;
        incoming = next;
    }
    while (ordered) {
        auto* next = ordered->next;
        ordered->next = nullptr;
        if (ended_tail_)
            ended_tail_->next = ordered;
        else
            ended_head_ = ordered;
        ended_tail_ = ordered;
        ordered = next;
    }
}

void PreparedWatch::rearm_signal_locked() noexcept
{
    if (read_fd_ < 0)
        return;
    // Drain every wake byte, then collect, then signal once if anything is
    // waiting. An event linked after the collect writes its own byte.
    char bytes[64];
    ssize_t result;
    do {
        result = ::read(read_fd_, bytes, sizeof bytes);
    } while (result > 0 || (result < 0 && errno == EINTR));
    signaled_ = false;
    collect_ended_locked();
    if (stopped_ || !queued_.empty() || ended_head_)
        signal_locked();
}

int32_t PreparedWatch::take_ended(Ended& event) noexcept
{
    std::lock_guard lock(mutex_);
    if (stopped_)
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    collect_ended_locked();
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire)
        == ag1_r6::KeyLifetimeMutant::ended_take_reports_empty)
        return ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY;
#endif
    if (!ended_head_) {
        rearm_signal_locked();
        if (!ended_head_)
            return ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY;
    }
    auto* node = ended_head_;
    ended_head_ = node->next;
    if (!ended_head_)
        ended_tail_ = nullptr;
    event = node->event;
    delete node;
    rearm_signal_locked();
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t PreparedWatch::enqueue(
    const std::shared_ptr<PreparedMember>& member) noexcept
{
    if (!member)
        return ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    std::unique_lock lock(mutex_);
    if (stopped_) {
        lock.unlock();
        (void)member->cancel();
        member->retire_socket();
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    }
    const auto now = Clock::now();
    if (now >= member->expiry_) {
        lock.unlock();
        member->expire();
        return ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED;
    }
    if (!member->pending_at(now))
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    if (member->offered_.exchange(true, std::memory_order_relaxed))
        return ROBOTWEAX_SRT_PRIVATE_AG1_STALE;
    if (!expiry_worker_.joinable())
        std::erase_if(queued_, [now](const auto& pending) {
            return !pending->pending_at(now);
        });
    std::erase_if(attempts_, [](const auto& existing) {
        const auto pending = existing.lock();
        return !pending || pending->published_generation() != 0;
    });
    if (queued_.size() == capacity) {
        if (queue_full_ != std::numeric_limits<std::uint64_t>::max())
            ++queue_full_;
        lock.unlock();
        (void)member->cancel();
        member->retire_socket();
        return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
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
        return ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE;
    }
    signal_locked();
    changed_.notify_one();
    return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
}

int32_t PreparedWatch::take(
    std::shared_ptr<PreparedMember>& member, Snapshot& snapshot) noexcept
{
    std::unique_lock lock(mutex_);
    if (stopped_)
        return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    while (!queued_.empty()) {
        auto candidate = std::move(queued_.front());
        queued_.erase(queued_.begin());
        rearm_signal_locked();
        if (candidate->take_snapshot(snapshot)
            == ROBOTWEAX_SRT_PRIVATE_AG1_OK) {
            member = std::move(candidate);
            return ROBOTWEAX_SRT_PRIVATE_AG1_OK;
        }
        lock.unlock();
        candidate->expire();
        lock.lock();
        if (stopped_)
            return ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED;
    }
    rearm_signal_locked();
    return ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY;
}

std::uint64_t PreparedWatch::queue_full_count() const noexcept
{
    std::lock_guard lock(mutex_);
    return queue_full_;
}

void PreparedWatch::monitor_expiry() noexcept
{
    std::unique_lock lock(mutex_);
    while (!stopped_) {
        std::shared_ptr<PreparedMember> due;
        auto wake = Clock::time_point::max();
        const auto now = Clock::now();
        for (auto it = attempts_.begin(); it != attempts_.end();) {
            auto member = it->lock();
            if (!member || member->published_generation() != 0) {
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

void PreparedWatch::stop() noexcept
{
    std::vector<std::shared_ptr<PreparedMember>> queued;
    std::vector<std::weak_ptr<PreparedMember>> attempts;
    {
        std::lock_guard stop_lock(stop_mutex_);
        {
            std::lock_guard lock(mutex_);
            if (stopped_)
                return;
            stopped_ = true;
            signal_locked();
            changed_.notify_one();
            queued.swap(queued_);
            attempts.swap(attempts_);
        }
        for (const auto& attempt : attempts) {
            if (const auto member = attempt.lock())
                (void)member->cancel();
        }
    }
    for (const auto& attempt : attempts) {
        if (const auto member = attempt.lock())
            member->retire_socket();
    }
}

void PreparedWatch::close() noexcept
{
    stop();
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (close_hook_for_testing_)
        close_hook_for_testing_(close_hook_context_, ClosePhase::before_lock);
#endif
    // Keep the worker join and descriptor retirement under one close owner.
    std::lock_guard close_lock(close_mutex_);
    if (expiry_worker_.joinable()) {
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (close_hook_for_testing_)
            close_hook_for_testing_(
                close_hook_context_, ClosePhase::before_join);
#endif
        expiry_worker_.join();
    }
    // No producer may still hold the write end when it is closed.
    ended_write_fd_.store(-1);
    while (ended_writers_.load() != 0)
        std::this_thread::yield();
    std::lock_guard lock(mutex_);
    if (read_fd_ >= 0) {
        ::close(read_fd_);
        read_fd_ = -1;
    }
    if (write_fd_ >= 0) {
        ::close(write_fd_);
        write_fd_ = -1;
    }
}

} // namespace robotweax::srt::compat::ag1
