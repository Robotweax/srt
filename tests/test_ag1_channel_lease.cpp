// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_channel_lease.hpp"
#include "compat/transport_runtime.hpp"
#include <future>
#include <thread>

using namespace robotweax::srt;
using namespace robotweax::srt::compat;
namespace robotweax::srt::compat {
struct Ag1ChannelTestAccess {
    static auto send_lock(DatagramChannel& c)
    {
        return std::unique_lock(c.send_mutex_);
    }
    static void stop(DatagramChannel& c)
    {
        c.stop();
    }
    static bool active(DatagramChannel& c)
    {
        std::lock_guard lock(c.lifecycle_mutex_);
        return c.task_active_;
    }
};
// Lets the lock diagnostics tests reach the private stop() directly.
void ag1_test_stop_channel(DatagramChannel& channel);
void ag1_test_stop_channel(DatagramChannel& channel)
{
    Ag1ChannelTestAccess::stop(channel);
}
}
namespace {
using Gate = Ag1SubmissionGate;
using Lease = Ag1ChannelLease;
struct Fixture {
    std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    std::shared_ptr<Gate> gate = std::make_shared<Gate>();
    UdpSocket receiver;
    IpEndpoint peer;
    Gate::Clock::time_point deadline =
        Gate::Clock::now() + std::chrono::seconds(5);
    std::array<std::byte, 3> bytes {
        std::byte {1}, std::byte {2}, std::byte {3}};
    Fixture()
    {
        REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
        REQUIRE_EQ(receiver.bind(IpEndpoint::loopback()), Error::none);
        peer = receiver.local_endpoint().endpoint;
        REQUIRE_EQ(gate->commit({1, 0}, deadline), Gate::Result::committed);
    }
    auto job()
    {
        return Ag1InitialRlJob::create(gate, {1, 0}, deadline, peer, bytes);
    }
};
UdpIoResult forbidden_hook(
    std::span<const std::byte>, IpEndpoint, void* context) noexcept
{
    ++*static_cast<unsigned*>(context);
    return {.error = Error::io_error};
}
TEST(ag1_lease_real_udp_uses_immutable_job_and_bypasses_send_hook)
{
    Fixture f;
    unsigned hooks = 0;
    f.channel->set_send_hook_for_testing(forbidden_hook, &hooks);
    auto lease = Lease::acquire(f.channel);
    auto job = f.job();
    REQUIRE(lease);
    REQUIRE(job);
    f.bytes.fill(std::byte {9});
    const auto result = lease->submit(*job);
    REQUIRE_EQ(result.status, Lease::Status::submitted);
    REQUIRE_EQ(result.io.error, Error::none);
    REQUIRE_EQ(result.io.bytes_transferred, 3U);
    REQUIRE_EQ(result.submit_attempt, 1U);
    REQUIRE_EQ(hooks, 0U);
    std::array<std::byte, 8> received {};
    UdpIoResult read;
    const auto until = Gate::Clock::now() + std::chrono::seconds(1);
    do {
        read = f.receiver.receive_from(received);
        if (read.error != Error::would_block)
            break;
        std::this_thread::yield();
    } while (Gate::Clock::now() < until);
    REQUIRE_EQ(read.error, Error::none);
    REQUIRE_EQ(read.bytes_transferred, 3U);
    REQUIRE_EQ(received[0], std::byte {1});
    const auto evidence = f.gate->evidence();
    REQUIRE_EQ(evidence.available, Gate::recording_enabled);
    if constexpr (Gate::recording_enabled) {
        REQUIRE(evidence.events[1].outcome_available);
        REQUIRE_EQ(evidence.events[1].outcome.bytes_transferred, 3U);
    }
}
// Broadcast without SO_BROADCAST reaches the native call and is rejected.
// This checks failure accounting without an arbitrary hook under S.
TEST(ag1_lease_native_send_failure_counts_once_and_remains_fenceable)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto job = Ag1InitialRlJob::create(f.gate, {1, 0}, f.deadline,
        IpEndpoint {.address = {255, 255, 255, 255}, .port = 10000}, f.bytes);
    REQUIRE(lease);
    REQUIRE(job);
    const auto result = lease->submit(*job);
    REQUIRE_EQ(result.status, Lease::Status::submitted);
    REQUIRE_EQ(result.submit_attempt, 1U);
    REQUIRE_EQ(result.io.error, Error::io_error);
    REQUIRE_EQ(result.io.bytes_transferred, 0U);
    REQUIRE(result.io.system_error != 0);
    REQUIRE_EQ(f.gate->withdraw(), Gate::Result::withdrawn);
    REQUIRE_EQ(lease->submit(*job).status, Lease::Status::fenced);
    const auto evidence = f.gate->evidence();
    if constexpr (Gate::recording_enabled) {
        REQUIRE_EQ(evidence.size, 3U);
        REQUIRE(evidence.events[1].outcome_available);
        REQUIRE_EQ(evidence.events[1].outcome.error, Error::io_error);
        REQUIRE_EQ(
            evidence.events[1].outcome.system_error, result.io.system_error);
        REQUIRE_EQ(evidence.events[2].kind, Gate::EventKind::fence);
        REQUIRE_EQ(evidence.events[2].submit_attempt, 1U);
    }
}
TEST(ag1_lease_queued_on_D_rechecks_fence_before_udp)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto job = f.job();
    auto d = Ag1ChannelTestAccess::send_lock(*f.channel);
    auto future = std::async(std::launch::async, [&] {
        return lease->submit(*job);
    });
    // No sender can pass D while it is held, independent of worker scheduling.
    const auto fenced = f.gate->withdraw();
    d.unlock();
    const auto sent = future.get();
    REQUIRE_EQ(fenced, Gate::Result::withdrawn);
    REQUIRE_EQ(sent.status, Lease::Status::fenced);
    REQUIRE_EQ(sent.submit_attempt, 0U);
    REQUIRE_EQ(f.gate->evidence().size,
        Gate::recording_enabled ? 2U : 0U); // commit, fence; no submit
    std::array<std::byte, 8> bytes {};
    REQUIRE_EQ(f.receiver.receive_from(bytes).error, Error::would_block);
}
TEST(ag1_lease_busy_S_releases_D_without_counting_an_attempt)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto job = f.job();
    {
        auto held = f.gate->acquire({1, 0}, f.deadline);
        auto future = std::async(std::launch::async, [&] {
            return lease->submit(*job);
        });
        REQUIRE_EQ(future.get().status, Lease::Status::retry_later);
        // Probe D from another thread: the owner of S must never acquire D.
        auto probe = std::async(std::launch::async, [&] {
            f.channel->set_send_hook_for_testing(nullptr, nullptr);
        });
        probe.get();
    }
    REQUIRE_EQ(f.gate->evidence().size, Gate::recording_enabled ? 1U : 0U);
    REQUIRE_EQ(lease->submit(*job).submit_attempt, 1U);
}
TEST(ag1_lease_deadline_expires_while_waiting_for_D)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    const auto expires = Gate::Clock::now() + std::chrono::milliseconds(20);
    auto job =
        Ag1InitialRlJob::create(f.gate, {1, 0}, expires, f.peer, f.bytes);
    REQUIRE(job);
    auto d = Ag1ChannelTestAccess::send_lock(*f.channel);
    auto future = std::async(std::launch::async, [&] {
        return lease->submit(*job);
    });
    std::this_thread::sleep_until(expires);
    d.unlock();
    REQUIRE_EQ(future.get().status, Lease::Status::expired);
    REQUIRE_EQ(f.gate->evidence().size, Gate::recording_enabled ? 1U : 0U);
}
TEST(ag1_lease_keeps_descriptor_alive_and_stop_invalidates_leases)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto job = f.job();
    std::weak_ptr<DatagramChannel> weak = f.channel;
    f.channel.reset();
    REQUIRE(!weak.expired());
    REQUIRE_EQ(lease->submit(*job).status, Lease::Status::submitted);
    {
        auto owner = weak.lock();
        Ag1ChannelTestAccess::stop(*owner);
        REQUIRE(!Lease::acquire(owner));
    }
    REQUIRE_EQ(lease->submit(*job).status, Lease::Status::channel_closed);
    lease.reset();
    REQUIRE(weak.expired());
}
TEST(ag1_lease_invalid_destination_and_moved_lease_do_not_submit)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto wrong = Ag1InitialRlJob::create(
        f.gate, {1, 0}, f.deadline, IpEndpoint::ipv6_loopback(10000), f.bytes);
    REQUIRE_EQ(
        lease->submit(*wrong).status, Lease::Status::invalid_destination);
    auto moved = std::move(*lease);
    auto job = f.job();
    REQUIRE_EQ(lease->submit(*job).status, Lease::Status::channel_closed);
    REQUIRE_EQ(f.gate->evidence().size, Gate::recording_enabled ? 1U : 0U);
    REQUIRE_EQ(moved.submit(*job).status, Lease::Status::submitted);
}
struct ActiveWorker {
    std::promise<void> entered;
    std::promise<void> release;
    std::shared_future<void> released = release.get_future().share();
    std::weak_ptr<DatagramChannel> channel;
    bool self_stop = false;
    bool active_after_self_stop = false;
    static void ready(void* context) noexcept
    {
        auto& self = *static_cast<ActiveWorker*>(context);
        if (self.self_stop) {
            if (auto channel = self.channel.lock()) {
                Ag1ChannelTestAccess::stop(*channel);
                self.active_after_self_stop =
                    Ag1ChannelTestAccess::active(*channel);
            }
        }
        self.entered.set_value();
        // A failed parent assertion cannot leave a worker blocked indefinitely.
        (void)self.released.wait_for(std::chrono::seconds(2));
    }
};
struct RunningWorker {
    std::shared_ptr<ActiveWorker> context = std::make_shared<ActiveWorker>();
    std::shared_ptr<RuntimeScheduler> scheduler =
        std::make_shared<RuntimeScheduler>(
            RuntimeScheduler::Configuration {.shard_count = 1,
                .queue_capacity_per_shard = 8,
                .timer_capacity_per_shard = 8});
    std::shared_ptr<HandshakeInbox> inbox = std::make_shared<HandshakeInbox>(4);
    RunningWorker(Fixture& f, bool self_stop = false)
    {
        context->channel = f.channel;
        context->self_stop = self_stop;
        REQUIRE(inbox->set_ready_handler(ActiveWorker::ready, context));
        REQUIRE(f.channel->set_listener_inbox(inbox));
        REQUIRE(scheduler->start());
        REQUIRE(f.channel->start(scheduler, 0));
        HandshakeAction action;
        action.kind = HandshakeActionKind::send;
        action.packet.request = HandshakeRequest::conclusion;
        action.packet.socket_id = 101;
        action.packet.syn_cookie = 123;
        std::array<std::byte, 1500> bytes {};
        const auto encoded =
            encode_handshake_datagram(action, PacketTimestamp {1}, 0, bytes);
        REQUIRE(encoded);
        REQUIRE(
            f.receiver.send_to(std::span(bytes).first(encoded.bytes_written),
                f.channel->socket.local_endpoint().endpoint));
        REQUIRE_EQ(
            context->entered.get_future().wait_for(std::chrono::seconds(1)),
            std::future_status::ready);
    }
    ~RunningWorker()
    {
        try {
            context->release.set_value();
        } catch (const std::future_error&) {
        }
        scheduler->stop();
    }
};
TEST(ag1_stop_retires_leases_before_waiting_for_active_worker)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto job = f.job();
    RunningWorker worker(f);
    auto stop = std::async(std::launch::async, [owner = f.channel] {
        Ag1ChannelTestAccess::stop(*owner);
    });
    const auto until = Gate::Clock::now() + std::chrono::seconds(1);
    while (f.channel->running() && Gate::Clock::now() < until)
        std::this_thread::yield();
    const bool stopped_running = !f.channel->running();
    const auto state = lease->submit(*job).status;
    const bool active = Ag1ChannelTestAccess::active(*f.channel);
    const auto pending = stop.wait_for(std::chrono::milliseconds(10));
    worker.context->release.set_value();
    stop.get();
    REQUIRE(stopped_running);
    REQUIRE(active);
    REQUIRE_EQ(pending, std::future_status::timeout);
    REQUIRE_EQ(state, Lease::Status::channel_closed);
    REQUIRE(!Ag1ChannelTestAccess::active(*f.channel));
}
TEST(ag1_worker_self_stop_is_not_worker_completion_or_last_reference_release)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto job = f.job();
    RunningWorker worker(f, true);
    REQUIRE(worker.context->active_after_self_stop);
    REQUIRE(!f.channel->running());
    REQUIRE_EQ(lease->submit(*job).status, Lease::Status::channel_closed);
    std::weak_ptr<DatagramChannel> weak = f.channel;
    f.channel.reset();
    REQUIRE(!weak.expired());
    worker.context->release.set_value();
    worker.scheduler
        ->stop(); // joins worker before testing the final lease release
    REQUIRE(!weak.expired());
    lease.reset();
    REQUIRE(weak.expired());
}
} // namespace

TEST(ag1_withdrawing_one_incarnation_does_not_retire_a_shared_channel)
{
    Fixture f;
    auto lease = Lease::acquire(f.channel);
    auto job = f.job();
    auto other = std::make_shared<Gate>();
    REQUIRE_EQ(other->commit({1, 0}, f.deadline), Gate::Result::committed);
    auto other_job =
        Ag1InitialRlJob::create(other, {1, 0}, f.deadline, f.peer, f.bytes);
    REQUIRE_EQ(f.gate->withdraw(), Gate::Result::withdrawn);
    REQUIRE_EQ(lease->submit(*job).status, Lease::Status::fenced);
    REQUIRE_EQ(lease->submit(*other_job).status, Lease::Status::submitted);
    REQUIRE(Lease::acquire(f.channel));
}
TEST(ag1_job_bounds_and_move_preserve_owned_authority)
{
    Fixture f;
    std::array<std::byte, 1501> oversized {};
    REQUIRE(!Ag1InitialRlJob::create(f.gate, {1, 0}, f.deadline, f.peer, {}));
    REQUIRE(!Ag1InitialRlJob::create(
        f.gate, {1, 0}, f.deadline, f.peer, oversized));
    REQUIRE(
        !Ag1InitialRlJob::create(nullptr, {1, 0}, f.deadline, f.peer, f.bytes));
    REQUIRE(
        !Ag1InitialRlJob::create(f.gate, {0, 0}, f.deadline, f.peer, f.bytes));
    REQUIRE(
        !Ag1InitialRlJob::create(f.gate, {1, 2}, f.deadline, f.peer, f.bytes));
    auto job = f.job();
    auto moved = std::move(*job);
    auto lease = Lease::acquire(f.channel);
    std::weak_ptr<Gate> weak = f.gate;
    f.gate.reset();
    REQUIRE(!weak.expired());
    REQUIRE_EQ(lease->submit(*job).status, Lease::Status::stale);
    const auto result = lease->submit(moved);
    REQUIRE_EQ(result.status, Lease::Status::submitted);
    REQUIRE_EQ(result.submit_attempt, 1U);
}

TEST(ag1_initial_rl_permits_T_and_preserves_ordinary_media_send)
{
    Fixture f;
    auto job = f.job();
    std::optional<Lease> lease;
    Lease::Result result {Lease::Status::not_submitted};
    UdpIoResult ordinary;
    lks::Mutex<lks::Kind::runtime> t;
    {
        std::lock_guard held(t);
        auto acquired = Lease::acquire(f.channel);
        REQUIRE(acquired);
        lease.emplace(std::move(*acquired));
        result = lease->submit(*job);
        ordinary = f.channel->send_datagram(f.bytes, f.peer);
    }
    REQUIRE_EQ(result.status, Lease::Status::submitted);
    REQUIRE_EQ(result.io.error, Error::none);
    REQUIRE_EQ(result.submit_attempt, 1U);
    REQUIRE_EQ(ordinary.error, Error::none);
    lks::no_locks();
}
