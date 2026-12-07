// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_live_prepared.hpp"

#include <future>
#include <iostream>
#include <poll.h>
#include <semaphore>
#include <thread>

using namespace std::chrono_literals;
using robotweax::srt::compat::ag1::PreparedMember;
using robotweax::srt::compat::ag1::PreparedWatch;

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
namespace robotweax::srt::compat::ag1 {
struct PreparedWatchTestAccess {
    using Phase = PreparedWatch::ClosePhase;

    static void observe_close(PreparedWatch& watch,
        void (*hook)(void*, Phase) noexcept, void* context)
    {
        watch.close_hook_for_testing_ = hook;
        watch.close_hook_context_ = context;
    }

    static bool close_is_owned(PreparedWatch& watch)
    {
        std::unique_lock lock(watch.close_mutex_, std::try_to_lock);
        return !lock.owns_lock();
    }
};
}
#endif

namespace {
auto prepared(std::uint64_t id, PreparedMember::Clock::time_point deadline)
{
    PreparedMember::Snapshot snapshot {};
    snapshot.attempt_id = id;
    snapshot.member_generation = id + 100;
    snapshot.operation = 2;
    return PreparedMember::prepare(snapshot, deadline);
}

int readable(int fd, int timeout)
{
    pollfd descriptor {.fd = fd, .events = POLLIN, .revents = 0};
    const int result = ::poll(&descriptor, 1, timeout);
    if (result != 1)
        return result;
    return (descriptor.revents & POLLIN) != 0 ? 1 : -1;
}
}

TEST(ag1_live_watch_cross_thread_poll_and_one_event)
{
    auto watch = PreparedWatch::open();
    REQUIRE(watch);
    const int fd = watch->poll_fd();
    REQUIRE(fd >= 0);
    REQUIRE_EQ(readable(fd, 0), 0);
    auto reader = std::async(std::launch::async, [fd] {
        return readable(fd, 1000);
    });
    const auto attempt = prepared(1, PreparedMember::Clock::now() + 5s);
    REQUIRE(attempt);
    REQUIRE_EQ(watch->enqueue(attempt), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(watch->enqueue(attempt), ROBOTWEAX_SRT_PRIVATE_AG1_STALE);
    REQUIRE_EQ(reader.get(), 1);

    std::shared_ptr<PreparedMember> handle;
    PreparedMember::Snapshot snapshot {};
    REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(snapshot.attempt_id, 1U);
    REQUIRE(snapshot.remaining_ttl_ns > 0);
    REQUIRE_EQ(handle, attempt);
    REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY);
    REQUIRE_EQ(readable(fd, 0), 0);
    REQUIRE_EQ(handle, attempt);
    REQUIRE_EQ(snapshot.attempt_id, 1U);

    watch->stop();
    REQUIRE_EQ(readable(fd, 0), 1);
    REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
    REQUIRE_EQ(handle->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
    REQUIRE_EQ(handle->published_generation(), 0U);
    watch->close();
    REQUIRE_EQ(watch->poll_fd(), -1);
    handle.reset();
}

TEST(ag1_live_watch_full_preserves_incumbent)
{
    auto watch = PreparedWatch::open();
    REQUIRE(watch);
    const auto deadline = PreparedMember::Clock::now() + 5s;
    for (std::size_t index = 0; index < PreparedWatch::capacity; ++index)
        REQUIRE_EQ(watch->enqueue(prepared(index + 1, deadline)),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    const auto overflow = prepared(PreparedWatch::capacity + 1, deadline);
    REQUIRE(overflow);
    // The counter is cumulative: each refusal at capacity adds exactly one.
    REQUIRE_EQ(watch->queue_full_count(), 0U);
    REQUIRE_EQ(watch->enqueue(overflow), ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE);
    REQUIRE_EQ(watch->queue_full_count(), 1U);
    const auto again = prepared(PreparedWatch::capacity + 2, deadline);
    REQUIRE(again);
    REQUIRE_EQ(watch->enqueue(again), ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE);
    REQUIRE_EQ(watch->queue_full_count(), 2U);
    REQUIRE_EQ(again->published_generation(), 0U);
    REQUIRE_EQ(overflow->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
    REQUIRE_EQ(overflow->published_generation(), 0U);

    std::shared_ptr<PreparedMember> handle;
    PreparedMember::Snapshot snapshot {};
    for (std::size_t index = 0; index < PreparedWatch::capacity; ++index) {
        REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        REQUIRE_EQ(snapshot.attempt_id, index + 1);
        REQUIRE_EQ(handle->cancel(), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        REQUIRE_EQ(handle->published_generation(), 0U);
    }
    REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY);
}

TEST(ag1_live_prepared_commit_expiry_and_receipt_generation)
{
    auto watch = PreparedWatch::open();
    REQUIRE(watch);
    const auto before = PreparedMember::Clock::now();
    const auto attempt = prepared(2, before + 5s);
    REQUIRE(attempt);
    REQUIRE_EQ(attempt->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_INVALID);
    REQUIRE_EQ(watch->enqueue(attempt), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    std::shared_ptr<PreparedMember> handle;
    PreparedMember::Snapshot snapshot {};
    REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(handle->published_generation(), 0U);
    REQUIRE_EQ(handle->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(handle->published_generation(), snapshot.member_generation);
    REQUIRE(!handle->accepts_receipt(snapshot.member_generation, before));
    const auto after = PreparedMember::Clock::now() + 1ns;
    REQUIRE(handle->accepts_receipt(snapshot.member_generation, after));
    REQUIRE(!handle->accepts_receipt(snapshot.member_generation + 1, after));
    REQUIRE_EQ(handle->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED);
    REQUIRE_EQ(handle->cancel(), ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED);
    REQUIRE_EQ(watch->enqueue(attempt), ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);

    const auto deadline = PreparedMember::Clock::now() + 250ms;
    const auto expiring = prepared(3, deadline);
    REQUIRE_EQ(watch->enqueue(expiring), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    std::this_thread::sleep_until(deadline + 1ms);
    REQUIRE_EQ(handle->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED);
    REQUIRE_EQ(handle->published_generation(), 0U);
    REQUIRE_EQ(handle->cancel(), ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED);
    handle.reset();
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
TEST(ag1_r6_leaf_contention_respects_original_deadline)
{
    for (const bool expire : {false, true}) {
        auto watch = PreparedWatch::open();
        REQUIRE(watch);
        const auto deadline = PreparedMember::Clock::now() + 400ms;
        const auto token = prepared(40 + expire, deadline);
        REQUIRE(token);
        REQUIRE_EQ(watch->enqueue(token), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        std::shared_ptr<PreparedMember> handle;
        PreparedMember::Snapshot snapshot {};
        REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        std::atomic<bool> locked {false};
        std::jthread holder([&] {
            const auto leaf = token->lock_leaf_for_testing();
            locked.store(true, std::memory_order_release);
            locked.notify_one();
            std::this_thread::sleep_until(
                expire ? deadline + 20ms : deadline - 150ms);
        });
        locked.wait(false, std::memory_order_acquire);
        const auto result = handle->commit();
        const auto returned = PreparedMember::Clock::now();
        holder.join();
        REQUIRE_EQ(result,
            expire ? ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED
                   : ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        // The deadline and both samples are in the library steady clock.
        const auto ns = [](PreparedMember::Clock::time_point at) {
            return std::chrono::duration_cast<std::chrono::nanoseconds>(
                at.time_since_epoch())
                .count();
        };
        std::cout << "R6_DEADLINE outcome="
                  << (expire ? "expired" : "committed")
                  << " deadline_ns=" << ns(deadline) << " sample_ns="
                  << ns(expire ? returned : handle->commit_time_for_testing())
                  << '\n';
        if (expire) {
            REQUIRE(returned >= deadline);
            REQUIRE_EQ(handle->published_generation(), 0U);
            REQUIRE_EQ(handle->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED);
        } else {
            REQUIRE(handle->commit_time_for_testing() < deadline);
            REQUIRE_EQ(
                handle->published_generation(), snapshot.member_generation);
        }
    }
}
#endif

TEST(ag1_live_watch_close_racing_take_invalidates_pending)
{
    auto watch = PreparedWatch::open();
    REQUIRE(watch);
    const auto attempt = prepared(4, PreparedMember::Clock::now() + 5s);
    REQUIRE_EQ(watch->enqueue(attempt), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    std::shared_ptr<PreparedMember> taken;
    PreparedMember::Snapshot snapshot {};
    snapshot.attempt_id = 999;
    auto worker = std::async(std::launch::async, [&] {
        return watch->take(taken, snapshot);
    });
    watch->close();
    const int result = worker.get();
    if (result == ROBOTWEAX_SRT_PRIVATE_AG1_OK) {
        REQUIRE_EQ(taken, attempt);
        REQUIRE_EQ(snapshot.attempt_id, 4U);
    } else {
        REQUIRE_EQ(result, ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
        REQUIRE(!taken);
        REQUIRE_EQ(snapshot.attempt_id, 999U);
    }
    REQUIRE_EQ(attempt->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
    REQUIRE_EQ(attempt->published_generation(), 0U);
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
TEST(ag1_live_watch_concurrent_close_serializes_worker_join_and_pipe_close)
{
    using robotweax::srt::compat::ag1::PreparedWatchTestAccess;
    auto watch = PreparedWatch::open(true);
    REQUIRE(watch);
    const int fd = watch->poll_fd();
    REQUIRE(fd >= 0);
    const auto attempt = prepared(7, PreparedMember::Clock::now() + 30s);
    REQUIRE_EQ(watch->enqueue(attempt), ROBOTWEAX_SRT_PRIVATE_AG1_OK);

    struct JoinGate {
        std::binary_semaphore entered {0};
        std::binary_semaphore competing_close {0};
        std::binary_semaphore resume {0};
        std::atomic<unsigned> closes {0};
        unsigned joins = 0;
    } gate;
    PreparedWatchTestAccess::observe_close(
        *watch,
        [](void* context, PreparedWatchTestAccess::Phase phase) noexcept {
            auto& gate = *static_cast<JoinGate*>(context);
            if (phase == PreparedWatchTestAccess::Phase::before_lock) {
                if (++gate.closes == 2U)
                    gate.competing_close.release();
                return;
            }
            ++gate.joins;
            gate.entered.release();
            gate.resume.acquire();
        },
        &gate);

    auto first = std::async(std::launch::async, [&] {
        watch->close();
    });
    const bool at_join = gate.entered.try_acquire_for(5s);
    std::promise<bool> exclusion;
    auto observed = exclusion.get_future();
    auto second = std::async(std::launch::async, [&] {
        const bool owned = PreparedWatchTestAccess::close_is_owned(*watch);
        exclusion.set_value(owned);
        if (owned)
            watch->close();
    });
    const bool close_is_owned = observed.get();
    const bool second_entered =
        close_is_owned && gate.competing_close.try_acquire_for(5s);
    const int fd_during_join = watch->poll_fd();
    gate.resume.release();
    first.get();
    second.get();
    PreparedWatchTestAccess::observe_close(*watch, nullptr, nullptr);

    REQUIRE(at_join);
    REQUIRE(close_is_owned);
    REQUIRE(second_entered);
    REQUIRE_EQ(fd_during_join, fd);
    REQUIRE_EQ(gate.joins, 1U);
    REQUIRE_EQ(watch->poll_fd(), -1);
    REQUIRE_EQ(attempt->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
}
#endif

TEST(ag1_live_prepared_commit_racing_watch_stop)
{
    auto watch = PreparedWatch::open();
    REQUIRE(watch);
    const auto attempt = prepared(5, PreparedMember::Clock::now() + 5s);
    REQUIRE_EQ(watch->enqueue(attempt), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    std::shared_ptr<PreparedMember> handle;
    PreparedMember::Snapshot snapshot {};
    REQUIRE_EQ(watch->take(handle, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    auto worker = std::async(std::launch::async, [&] {
        return handle->commit();
    });
    watch->stop();
    const int outcome = worker.get();
    if (outcome == ROBOTWEAX_SRT_PRIVATE_AG1_OK) {
        REQUIRE_EQ(handle->published_generation(), snapshot.member_generation);
        REQUIRE_EQ(
            handle->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED);
    } else {
        REQUIRE_EQ(outcome, ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
        REQUIRE_EQ(handle->published_generation(), 0U);
        REQUIRE_EQ(handle->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
    }
    handle.reset();
}
