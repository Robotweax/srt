// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <mutex>

namespace robotweax::srt::compat::lks {
enum class Kind {
    other,
    socket,
    group,
    runtime,
    send,
    submission,
    eligibility,
    // Unranked kinds. before_lock() gives them no order; they exist so a
    // check can name which registry, binding or option lock a caller holds.
    binding,
    close_service,
    socket_option,
    group_option,
    socket_registry,
    group_registry,
    count
};
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
inline thread_local std::array<unsigned, static_cast<unsigned>(Kind::count)>
    depths {};
inline unsigned depth(Kind kind) noexcept
{
    return depths[static_cast<unsigned>(kind)];
}
// Assertion failure intentionally performs no logging, formatting or callback.
inline void require(bool value) noexcept
{
    if (!value)
        std::abort();
}
inline void no_locks() noexcept
{
    for (auto value : depths)
        require(value == 0);
}
// Initial-RL setup/send only; ordinary media retains its separate lock graph.
// Relay-owned locks require assertions in the relay itself.
inline void initial_rl_d_entry() noexcept
{
    for (unsigned i = 0; i < depths.size(); ++i)
        if (i != static_cast<unsigned>(Kind::runtime))
            require(depths[i] == 0);
}
inline void no_logging() noexcept
{
    require(!depth(Kind::submission) && !depth(Kind::eligibility)
        && !depth(Kind::send));
}
inline void before_lock(Kind kind, bool blocking) noexcept
{
    if (blocking && kind == Kind::runtime)
        require(!depth(Kind::group));
    if (blocking && kind == Kind::group)
        require(!depth(Kind::runtime));
    // G is a leaf; S may acquire only G by try. Recorder is not a callback.
    require(!depth(Kind::eligibility));
    if (depth(Kind::submission))
        require(kind == Kind::eligibility && !blocking);
}
// The locks DatagramChannel::stop() may run under. stop() takes D and the
// channel lifecycle lock and waits for the channel's active task, so a caller
// may hold a lock only where no holder of those two acquires it and no task
// of this channel needs it. Every kind not granted here is refused: the five
// ranked kinds, Kind::other, group_option, socket_option and both registries.
inline void channel_stop_boundary(bool never_started) noexcept
{
    for (unsigned i = 0; i < depths.size(); ++i) {
        const auto kind = static_cast<Kind>(i);
        // close_service, always. DeferredCloseManager::service and
        // finish_all release retired channels under service_mutex_
        // (socket_registry.cpp, release_channels). Only those two functions
        // take that lock and no channel task does, so the wait cannot block
        // on it.
        if (kind == Kind::close_service)
            continue;
        // binding, only for a channel that was never started.
        // BindingRegistry::bind_new (socket_io.cpp) destroys the candidate
        // channel it created in the same call when the bind fails. The
        // channel has no task and no other thread can reach it.
        if (kind == Kind::binding && never_started)
            continue;
        // socket, only for a channel that was never started. bind_socket
        // and bind_acquired_socket (socket_io.cpp) hold the mutex of a
        // socket still in SRTS_INIT while bind_new or adopt_endpoint
        // discards the unstarted channel. A started channel's task may need
        // a socket mutex, so that case stays refused.
        if (kind == Kind::socket && never_started)
            continue;
        require(depths[i] == 0);
    }
}
template <Kind K = Kind::other, class Native = std::mutex> class TrackedMutex {
public:
    void lock()
    {
        before_lock(K, true);
        native_.lock();
        ++depths[static_cast<unsigned>(K)];
    }
    bool try_lock()
    {
        before_lock(K, false);
        if (!native_.try_lock())
            return false;
        ++depths[static_cast<unsigned>(K)];
        return true;
    }
    template <class Clock, class Duration>
    bool try_lock_until(
        const std::chrono::time_point<Clock, Duration>& deadline)
    {
        before_lock(K, true);
        if (!native_.try_lock_until(deadline))
            return false;
        ++depths[static_cast<unsigned>(K)];
        return true;
    }
    void unlock() noexcept
    {
        require(depth(K) != 0);
        --depths[static_cast<unsigned>(K)];
        native_.unlock();
    }

private:
    Native native_;
};
// Track a mutex whose type is fixed in an installed public class, without
// exposing private diagnostics in the installed headers or changing its layout.
class NativeGuard {
public:
    explicit NativeGuard(std::mutex& mutex)
        : lock_(mutex, std::defer_lock)
    {
        before_lock(Kind::other, true);
        lock_.lock();
        ++depths[static_cast<unsigned>(Kind::other)];
    }
    ~NativeGuard()
    {
        --depths[static_cast<unsigned>(Kind::other)];
    }
    NativeGuard(const NativeGuard&) = delete;

private:
    std::unique_lock<std::mutex> lock_;
};
template <Kind K = Kind::other> using Mutex = TrackedMutex<K>;
template <Kind K = Kind::other>
using TimedMutex = TrackedMutex<K, std::timed_mutex>;
using RecursiveMutex = TrackedMutex<Kind::other, std::recursive_mutex>;
using ConditionVariable = std::condition_variable_any;
#else
inline void no_locks() noexcept { }
inline void no_logging() noexcept { }
inline void initial_rl_d_entry() noexcept { }
template <Kind = Kind::other> using Mutex = std::mutex;
template <Kind = Kind::other> using TimedMutex = std::timed_mutex;
using RecursiveMutex = std::recursive_mutex;
using ConditionVariable = std::condition_variable;
using NativeGuard = std::lock_guard<std::mutex>;
#endif
} // namespace robotweax::srt::compat::lks
