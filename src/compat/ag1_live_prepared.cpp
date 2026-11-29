// SPDX-License-Identifier: MIT
#include "compat/ag1_live_prepared.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <limits>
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

void PreparedWatch::clear_signal_locked() noexcept
{
    if (!signaled_ || read_fd_ < 0)
        return;
    char signal;
    ssize_t result;
    do {
        result = ::read(read_fd_, &signal, 1);
    } while (result < 0 && errno == EINTR);
    signaled_ = false;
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
        if (queued_.empty())
            clear_signal_locked();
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
        if (queued_.empty())
            clear_signal_locked();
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
    clear_signal_locked();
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
                if (queued_.empty())
                    clear_signal_locked();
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
    if (expiry_worker_.joinable())
        expiry_worker_.join();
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
