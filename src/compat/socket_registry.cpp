#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/hybrid/hybrid_setup.hpp"
#include "compat/socket_registry.hpp"
#include "compat/group_prepared_admission.hpp"
#ifdef ROBOTWEAX_SRT_REGISTRY_TEST_HOOKS
#include "compat/socket_registry_test_hooks.hpp"
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#include "compat/ag1_live_prepared.hpp"
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "compat/ag1_observer.hpp"
#endif
#include "compat/thread_name.hpp"
#include "compat/process_owned.hpp"
#include "compat/logging.hpp"
#include "compat/connect_callback_executor.hpp"

#include "compat/connect_handshake_operation.hpp"
#include "compat/connection.hpp"
#include "compat/epoll.hpp"
#include "compat/group_registry.hpp"
#include "compat/random_identity.hpp"
#include "compat/readiness.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/standby_rtt_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <chrono>
#include <algorithm>
#include <condition_variable>
#include <limits>
#include <new>
#include <thread>
#include <utility>
#include <vector>

namespace robotweax::srt::compat {
namespace {

constexpr auto deferred_close_poll_interval =
    std::chrono::milliseconds{10};
// Leave room for a 400 ms Live TSBPD tail and its playout grace without
// making final cleanup depend on user-configured linger deadlines.
constexpr auto cleanup_live_linger_budget = std::chrono::milliseconds {500};

struct RuntimeLifecycle {
    ::robotweax::srt::compat::lks::Mutex<> mutex;
    ::robotweax::srt::compat::lks::ConditionVariable changed;
    std::uint32_t startup_count = 0;
    bool cleaning = false;
    // A late srt_cleanup() from an application destructor still locks this.
    void retire_at_exit() noexcept { }
};

thread_local std::uint32_t callback_depth = 0;
thread_local bool cleanup_worker_thread = false;
thread_local bool creation_blocked_by_cleanup = false;

[[nodiscard]] RuntimeLifecycle& runtime_lifecycle()
{
    return ProcessOwned<RuntimeLifecycle>::get();
}

struct DeferredClose {
    std::shared_ptr<SocketRecord> record;
    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<ConnectionRuntime> runtime;
    std::uint32_t protocol_socket_id = 0;
    std::chrono::steady_clock::time_point deadline{};
    bool live_linger = false;
    bool retire_idle_channel = false;
    std::uint64_t close_generation = 0;
    RetiredGroupMemberStatistics group_statistics;
    std::size_t payload_capacity = 0;
};

void retire_idle_channel(const std::shared_ptr<DatagramChannel>& channel,
    std::chrono::steady_clock::time_point deadline,
    std::uint64_t generation) noexcept;

void publish_group_state(
    const std::shared_ptr<SocketRecord>& record,
    bool broken_connection = false) noexcept
{
    SRTSOCKET group = SRT_INVALID_SOCK;
    SRTSOCKET socket = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    std::uint64_t member_generation = 0;
    SRT_SOCKSTATUS state = SRTS_NONEXIST;
    int result = SRT_SUCCESS;
    {
        std::lock_guard lock(record->mutex);
        group = record->group_id;
        group_generation = record->group_generation;
        member_generation = record->member_generation;
        socket = static_cast<SRTSOCKET>(
            record->protocol_socket_id);
        state = record->state;
        result = state == SRTS_CONNECTED
            ? SRT_SUCCESS
            : record->connect_error != SRT_SUCCESS
                ? record->connect_error
                : state == SRTS_BROKEN
                    ? SRT_ECONNLOST : SRT_ESCLOSED;
    }
    if (group != SRT_INVALID_SOCK
        && member_generation != 0U) {
        GroupRegistry::instance().update_member(
            group, group_generation, socket,
            member_generation, state, result,
            broken_connection);
    }
}

void finish_close(DeferredClose close) noexcept
{
    if (close.runtime != nullptr) {
        close_connection_runtime(close.runtime, {}, close.group_statistics);
    }
    if (close.channel != nullptr
        && close.runtime != nullptr) {
        close.channel->unregister_connection(
            close.protocol_socket_id);
        if (close.retire_idle_channel) {
            if (const auto deadline =
                    close.runtime->idle_retirement_deadline()) {
                retire_idle_channel(
                    close.channel, *deadline, close.close_generation);
            }
        }
    }
    bool retire_now = true;
    if (close.record != nullptr) {
        std::lock_guard lock(close.record->mutex);
        close.record->state = SRTS_CLOSED;
        if (close.record->callback_retire_deferred) {
            retire_now = false;
        } else {
            close.record->break_callback.reset();
            close.record->retiring_break_callback.reset();
            close.record->connect_handshake_operation.reset();
        }
    }
    if (close.record != nullptr) {
        publish_group_state(close.record);
        if (retire_now) {
            SocketRegistry::instance().retire_closed(close.record);
        }
    }
    ReadinessSignal::notify();
}

class DeferredCloseManager {
public:
    // Bound asynchronous ownership separately from passive channel retirement.
    // The byte charge is configured payload storage, not a process RSS metric;
    // the count limit also bounds per-runtime metadata and crypto ownership.
    static constexpr std::size_t maximum_deferred_closes = 256;
    static constexpr std::size_t maximum_payload_capacity =
        256U * 1024U * 1024U;

    // Bound distinct native channels, not sockets/runtimes/crypto sessions.
    // Resource exhaustion falls back to the existing immediate retirement.
    static constexpr std::size_t maximum_retired_channels = 256;

    [[nodiscard]] bool retain_channel(
        const std::shared_ptr<DatagramChannel>& channel,
        std::chrono::steady_clock::time_point deadline,
        std::uint64_t generation) noexcept
    {
        std::lock_guard lock(mutex_);
        if (!accepting_ || stopping_ || generation == 0U
            || generation != generation_
            || deadline <= std::chrono::steady_clock::now()) {
            return false;
        }
        RetiredChannel* vacant = nullptr;
        for (auto& entry : retired_channels_) {
            if (entry.channel == channel) {
                entry.deadline = std::max(entry.deadline, deadline);
                changed_.notify_one();
                return true;
            }
            if (entry.channel == nullptr && vacant == nullptr) {
                vacant = &entry;
            }
        }
        if (vacant == nullptr || !start_worker_locked()) {
            return false;
        }
        *vacant = {channel, deadline};
        ++retired_channel_count_;
        changed_.notify_one();
        return true;
    }

    [[nodiscard]] std::size_t retired_channel_count() noexcept
    {
        std::lock_guard lock(mutex_);
        return retired_channel_count_;
    }

    [[nodiscard]] std::uint64_t admission_generation() noexcept
    {
        std::lock_guard lock(mutex_);
        return accepting_ && !stopping_ ? generation_ : 0U;
    }

    void retire_at_exit() noexcept
    {
        {
            std::lock_guard lock(mutex_);
            stopping_ = true;
            accepting_ = false;
        }
        changed_.notify_all();
        if (worker_.joinable()) {
            worker_.join();
        }
        finish_all();
    }

    [[nodiscard]] bool schedule(
        DeferredClose& close) noexcept
    {
        close.payload_capacity = close.runtime != nullptr
            ? close.runtime->retained_payload_capacity()
            : 0U;
        {
            std::lock_guard lock(mutex_);
            if (closes_.size() >= close_limit_
                || close.payload_capacity > payload_limit_ - payload_capacity_
                || !accepting_ || stopping_ || close.close_generation == 0U
                || close.close_generation != generation_) {
                return false;
            }
            if (!start_worker_locked()) {
                return false;
            }
            try {
                closes_.push_back(std::move(close));
                payload_capacity_ += closes_.back().payload_capacity;
            } catch (...) {
                return false;
            }
        }
        changed_.notify_one();
        return true;
    }

    [[nodiscard]] std::size_t service(
        std::chrono::steady_clock::time_point now) noexcept
    {
        std::lock_guard service_lock(service_mutex_);
        release_channels(now, false);
        std::size_t completed = 0;
        for (;;) {
            DeferredClose close;
            bool found = false;
            bool became_empty = false;
            {
                std::lock_guard lock(mutex_);
                for (auto entry = closes_.begin();
                     entry != closes_.end(); ++entry) {
                    if (now >= entry->deadline || entry->runtime == nullptr
                        || entry->runtime->terminal()
                        || entry->runtime->linger_drain_ready(now)) {
                        payload_capacity_ -= entry->payload_capacity;
                        close = std::move(*entry);
                        closes_.erase(entry);
                        found = true;
                        became_empty = closes_.empty();
                        break;
                    }
                }
            }
            if (!found) {
                return completed;
            }
            finish_close(std::move(close));
            if (became_empty) {
                changed_.notify_all();
            }
            ++completed;
        }
    }

    void pause() noexcept
    {
        std::lock_guard lock(mutex_);
        accepting_ = false;
        ++generation_;
    }

    void resume() noexcept
    {
        std::lock_guard lock(mutex_);
        if (!stopping_) {
            accepting_ = true;
        }
    }

    void finish_all() noexcept
    {
        std::lock_guard service_lock(service_mutex_);
        release_channels({}, true);
        for (;;) {
            DeferredClose close;
            {
                std::lock_guard lock(mutex_);
                if (closes_.empty()) {
                    return;
                }
                payload_capacity_ -= closes_.back().payload_capacity;
                close = std::move(closes_.back());
                closes_.pop_back();
            }
            finish_close(std::move(close));
        }
    }

    void drain_live_and_finish_all() noexcept
    {
        using Clock = std::chrono::steady_clock;
        const auto cutoff = Clock::now() + cleanup_live_linger_budget;
        for (;;) {
            const auto now = Clock::now();
            if (now >= cutoff)
                break;
            (void)service(now);
            std::unique_lock lock(mutex_);
            if (stopping_
                || std::none_of(closes_.begin(), closes_.end(),
                    [](const DeferredClose& entry) {
                        return entry.live_linger;
                    })) {
                break;
            }
            auto next_wake =
                std::min(cutoff, now + deferred_close_poll_interval);
            for (const auto& entry : closes_) {
                if (entry.live_linger && entry.deadline < next_wake) {
                    next_wake = entry.deadline;
                }
            }
            (void)changed_.wait_until(lock, next_wake, [this] {
                return stopping_ || closes_.empty();
            });
        }
        finish_all();
    }

    [[nodiscard]] bool set_limits_for_testing(
        std::size_t count, std::size_t bytes) noexcept
    {
        std::lock_guard lock(mutex_);
        if (!closes_.empty())
            return false;
        close_limit_ = count;
        payload_limit_ = bytes;
        return true;
    }

    [[nodiscard]] std::array<std::size_t, 2> usage_for_testing() noexcept
    {
        std::lock_guard lock(mutex_);
        return {closes_.size(), payload_capacity_};
    }

private:
    struct RetiredChannel {
        std::shared_ptr<DatagramChannel> channel;
        std::chrono::steady_clock::time_point deadline {};
    };

    [[nodiscard]] bool start_worker_locked() noexcept
    {
        if (!worker_.joinable()) {
            try {
                worker_ = std::thread([this] {
                    name_current_thread("rwx-close");
                    run();
                });
            } catch (...) {
                return false;
            }
        }
        return true;
    }

    void release_channels(
        std::chrono::steady_clock::time_point now, bool all) noexcept
    {
        {
            std::lock_guard lock(mutex_);
            if (retired_channel_count_ == 0U) {
                return;
            }
        }
        for (std::size_t i = 0; i < retired_channels_.size(); ++i) {
            std::shared_ptr<DatagramChannel> channel;
            {
                std::lock_guard lock(mutex_);
                auto& entry = retired_channels_[i];
                if (entry.channel != nullptr
                    && (all || now >= entry.deadline)) {
                    channel = std::move(entry.channel);
                    --retired_channel_count_;
                }
            }
            // Channel teardown may await scheduler work; never hold the
            // admission mutex while dropping the final native socket owner.
            channel.reset();
        }
    }

    void run() noexcept
    {
        std::unique_lock lock(mutex_);
        while (!stopping_) {
            if (closes_.empty() && retired_channel_count_ == 0U) {
                changed_.wait(lock, [this] {
                    return stopping_ || !closes_.empty()
                        || retired_channel_count_ != 0U;
                });
            } else if (closes_.empty()) {
                auto deadline = std::chrono::steady_clock::time_point::max();
                for (const auto& entry : retired_channels_) {
                    if (entry.channel != nullptr) {
                        deadline = std::min(deadline, entry.deadline);
                    }
                }
                changed_.wait_until(lock, deadline);
            } else {
                (void)changed_.wait_for(
                    lock, deferred_close_poll_interval,
                    [this] { return stopping_; });
            }
            if (stopping_) {
                break;
            }
            lock.unlock();
            (void)service(
                std::chrono::steady_clock::now());
            lock.lock();
        }
    }

    ::robotweax::srt::compat::lks::Mutex<> mutex_;
    ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::close_service>
        service_mutex_;
    ::robotweax::srt::compat::lks::ConditionVariable changed_;
    std::vector<DeferredClose> closes_;
    std::size_t payload_capacity_ = 0;
    std::size_t close_limit_ = maximum_deferred_closes;
    std::size_t payload_limit_ = maximum_payload_capacity;
    std::array<RetiredChannel, maximum_retired_channels> retired_channels_ {};
    std::size_t retired_channel_count_ = 0;
    std::thread worker_;
    bool accepting_ = true;
    bool stopping_ = false;
    std::uint64_t generation_ = 1;
};

DeferredCloseManager& deferred_close_manager()
{
    return ProcessOwned<DeferredCloseManager>::get();
}

void retire_idle_channel(const std::shared_ptr<DatagramChannel>& channel,
    std::chrono::steady_clock::time_point deadline,
    std::uint64_t generation) noexcept
{
    (void)deferred_close_manager().retain_channel(
        channel, deadline, generation);
}

void shutdown_record(
    const std::shared_ptr<SocketRecord>& record,
    bool honor_linger, bool broken_connection) noexcept
{
    // Capture before moving ownership out of the record. Cleanup invalidates
    // this admission even if an in-flight close finishes after the next start.
    const auto close_generation =
        deferred_close_manager().admission_generation();
    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<DatagramChannel> multicast_transmitter;
    std::shared_ptr<ConnectionRuntime> runtime;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::shared_ptr<hybrid::StartupSession> startup;
    std::shared_ptr<const hybrid::StartupOptions> startup_options;
#endif
    std::shared_ptr<CryptoSession> crypto;
    std::shared_ptr<HandshakeInbox> listener_inbox;
    std::shared_ptr<ListenerRuntime> listener_runtime;
    std::shared_ptr<ConnectHandshakeOperation> connect_handshake_operation;
    std::shared_ptr<ConnectionBreakCallback> break_callback;
    std::shared_ptr<ConnectionBreakCallback> retiring_break_callback;
    std::thread connect_worker;
    std::uint32_t protocol_socket_id = 0;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    std::shared_ptr<ag1::ListenerObserver> ag1_observer;
    std::shared_ptr<const ag1::ListenerConfiguration> ag1_configuration;
    std::shared_ptr<GroupAdmissionWatch> group_admission_watch;
    std::shared_ptr<PreparedGroupMember> group_prepared_member;
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    std::shared_ptr<ag1::PreparedWatch> live_ag1_watch;
    std::shared_ptr<ag1::PreparedMember> live_ag1_member;
#endif
    bool synchronous_linger = false;
    bool asynchronous_linger = false;
    bool live_linger = false;
    std::int32_t linger_seconds = 0;
    bool wait_only = false;
    {
        std::lock_guard lock(record->mutex);
        if (record->state == SRTS_CLOSING
            || record->state == SRTS_CLOSED) {
            break_callback = record->break_callback;
            retiring_break_callback = record->retiring_break_callback;
            connect_handshake_operation = record->connect_handshake_operation;
            wait_only = true;
        } else {
            synchronous_linger = record->state == SRTS_CONNECTED
                && record->public_options.send_synchronous
                && record->public_options.linger_enabled;
            asynchronous_linger = record->state == SRTS_CONNECTED
                && !record->public_options.send_synchronous
                && record->public_options.linger_enabled;
            linger_seconds = record->public_options.linger_seconds;
            live_linger = record->public_options.transmission_type == SRTT_LIVE;
            // Publish a receive-only prefix before this socket disappears from
            // group resolution. The registry rechecks group/member generations;
            // no group metadata lock is held across the bounded runtime copy.
            if (record->group_id != SRT_INVALID_SOCK
                && record->member_generation != 0U) {
                GroupRegistry::instance().retain_member_receive(
                    record->group_id, record->group_generation,
                    static_cast<SRTSOCKET>(record->protocol_socket_id),
                    record->member_generation, record->runtime,
                    static_cast<std::size_t>(
                        record->public_options.maximum_payload_size));
            }
            record->state = SRTS_CLOSING;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            live_ag1_watch = std::move(record->live_ag1_listener_watch);
            live_ag1_member = std::move(record->live_ag1_prepared);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            group_admission_watch = std::move(record->group_admission_watch);
            group_prepared_member = std::move(record->group_prepared_member);
            ag1_configuration = std::move(record->ag1_configuration);
            ag1_observer = std::move(record->ag1_observer);
            if (ag1_observer)
                ag1_observer->close(); // atomic-only invalidation under X
            if (record->peer_setup_fixture) {
                auto& observation = *record->peer_setup_fixture;
                // A proof-only child closes immediately after verified M3.
                observation = {
                    .selected = {},
                    .exchange = {},
                    .crypto = {},
                    .gone = true,
                    .private_m3_verified = observation.private_m3_verified,
                    .private_changed_m1_refused =
                        observation.private_changed_m1_refused,
                };
            }
#endif
            protocol_socket_id = record->protocol_socket_id;
            channel = std::move(record->channel);
            multicast_transmitter =
                std::move(record->multicast_transmit_channel);
            record->multicast_transmit_source = {};
            runtime = std::move(record->runtime);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
            startup = std::move(record->hybrid_startup_session);
            startup_options = std::move(record->hybrid_startup_options);
#endif
            crypto = std::move(record->crypto);
            listener_inbox = std::move(record->listener_inbox);
            listener_runtime = std::move(record->listener_runtime);
            connect_handshake_operation = record->connect_handshake_operation;
            default_crypto_provider().secure_erase(
                record->listener_cookie_secret);
            break_callback = record->break_callback;
            retiring_break_callback = record->retiring_break_callback;
            if ((break_callback && break_callback->running_on_current_thread())
                || (retiring_break_callback
                    && retiring_break_callback->running_on_current_thread())
                || (connect_handshake_operation
                    && connect_handshake_operation
                        ->running_on_current_thread())) {
                record->callback_retire_deferred = true;
            }
            connect_worker = std::move(record->connect_worker);
            record->pending_accepts.store(0U, std::memory_order_release);
        }
    }
    const auto wait_for_break_callbacks = [&] {
        if (break_callback)
            break_callback->cancel_and_wait();
        if (retiring_break_callback)
            retiring_break_callback->cancel_and_wait();
    };
    if (wait_only) {
        wait_for_break_callbacks();
        if (connect_handshake_operation != nullptr
            && !connect_handshake_operation->running_on_current_thread()) {
            connect_handshake_operation->wait();
        }
        return;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_member) {
        (void)live_ag1_member->cancel();
        GroupRegistry::instance().remove_live_member(
            live_ag1_member->reservation());
    }
    if (live_ag1_watch)
        live_ag1_watch->stop();
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (group_prepared_member) {
        (void)group_prepared_member->end(
            ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY);
    }
    if (group_admission_watch) {
        group_admission_watch->stop();
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (startup)
        startup->close();
#endif
    wait_for_break_callbacks();
    publish_group_state(record, broken_connection);
    // A closed socket is no longer a member, even while its runtime lingers.
    // Publish failure first so UPDATE remains observable for surviving paths.
    SRTSOCKET group_id = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    std::uint64_t member_generation = 0;
    {
        std::lock_guard lock(record->mutex);
        group_id = record->group_id;
        group_generation = record->group_generation;
        member_generation = record->member_generation;
    }
    RetiredGroupMemberStatistics group_statistics;
    if (group_id != SRT_INVALID_SOCK && member_generation != 0U) {
        // Fold the current prefix, then atomically transfer its baseline
        // when removing the member. The runtime owns final-delta accounting.
        if (runtime != nullptr) {
            GroupRegistry::instance().note_member_retransmitted(group_id,
                group_generation, static_cast<SRTSOCKET>(protocol_socket_id),
                member_generation,
                runtime->statistics(false, false).total.sent_retransmitted);
        }
        GroupRegistry::instance().remove_member(group_id, group_generation,
            static_cast<SRTSOCKET>(protocol_socket_id), member_generation,
            &group_statistics);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (group_prepared_member && !group_prepared_member->is_committed()
            && group_prepared_member->snapshot().first_member != 0U) {
            GroupRegistry::instance().release_empty_mirror(
                group_id, group_generation);
        }
#endif
    }
    if (group_id != SRT_INVALID_SOCK && runtime != nullptr) {
        GroupRegistry::instance().release_dispatch_owner(group_id, runtime);
    }

    if (listener_inbox != nullptr) {
        listener_inbox->close();
    }
    if (channel != nullptr && listener_inbox != nullptr) {
        channel->clear_listener_inbox(listener_inbox);
    }
    if (listener_runtime != nullptr) {
        listener_runtime->close();
        GroupRegistry::instance().forget_listener(
            static_cast<SRTSOCKET>(protocol_socket_id));
    }
    if (connect_handshake_operation != nullptr) {
        connect_handshake_operation->close();
        if (!connect_handshake_operation->running_on_current_thread()) {
            connect_handshake_operation->wait();
        }
    }
    if (connect_worker.joinable()) {
        if (connect_worker.get_id()
            == std::this_thread::get_id()) {
            connect_worker.detach();
        } else {
            connect_worker.join();
        }
    }
    {
        // Setup workers have been cancelled/joined (or this is their own
        // terminal callback). Established runtimes own their crypto state;
        // asynchronous linger does not need the configured passphrase.
        std::lock_guard lock(record->mutex);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        record->native_options.clear_peer_authentication();
        record->has_authenticated_peer = false;
        record->authenticated_peer = {};
        record->has_incoming_peer_authentication = false;
        record->incoming_peer_authentication = {};
#endif
        (void)record->native_options.set_passphrase({});
    }
    if (honor_linger
        && runtime != nullptr && synchronous_linger
        && linger_seconds > 0) {
        (void)runtime->wait_for_linger_drain(
            std::chrono::seconds {linger_seconds});
    }
    if (honor_linger && runtime != nullptr && asynchronous_linger
        && !runtime->terminal() && linger_seconds > 0
        && !runtime->linger_drain_ready(std::chrono::steady_clock::now())) {
        DeferredClose close {
            .record = record,
            .channel = channel,
            .runtime = runtime,
            .protocol_socket_id = protocol_socket_id,
            .deadline = std::chrono::steady_clock::now()
                + std::chrono::seconds {linger_seconds},
            .live_linger = live_linger,
            .retire_idle_channel = broken_connection,
            .close_generation = close_generation,
            .group_statistics = group_statistics,
        };
        if (deferred_close_manager().schedule(close)) {
            ReadinessSignal::notify();
            return;
        }
    }
    finish_close({
        .record = record,
        .channel = std::move(channel),
        .runtime = std::move(runtime),
        .protocol_socket_id = protocol_socket_id,
        .retire_idle_channel = broken_connection,
        .close_generation = close_generation,
        .group_statistics = group_statistics,
    });
}

} // namespace

bool set_deferred_close_limits_for_testing(
    std::size_t count, std::size_t bytes) noexcept
{
    return deferred_close_manager().set_limits_for_testing(count, bytes);
}

std::array<std::size_t, 2> deferred_close_usage_for_testing() noexcept
{
    return deferred_close_manager().usage_for_testing();
}

SocketRecord::SocketRecord(Purpose purpose)
    : readiness_source(purpose == Purpose::transport
              ? std::make_shared<ReadinessSource>()
              : nullptr)
{
    (void)native_options.set(
        SocketOption::maximum_payload_size, SRT_LIVE_DEF_PLSIZE);
}

SocketRegistry::SocketRegistry()
{
    // Construct teardown dependencies before the registry. Function-local
    // statics are destroyed in reverse construction order, so the registry
    // can close workers, encrypted sessions, and poll records safely during
    // normal process exit even when the application omits srt_cleanup().
    // The crypto provider comes first so that it outlives everything that
    // holds provider objects, including the socket identity generator.
    (void)prepare_random_identity();
    (void)deferred_close_manager();
    prepare_standby_rtt_service();
    prepare_runtime_scheduler_service();
    prepare_runtime_work_executor_service();
    prepare_connect_callback_executor();
    epoll_initialize();
    (void)GroupRegistry::instance();
}

SocketRegistry& SocketRegistry::instance() noexcept
{
    return ProcessOwned<SocketRegistry>::get();
}

void SocketRegistry::retire_at_exit() noexcept
{
    clear();
}

SRTSOCKET SocketRegistry::create() noexcept
{
    if (clearing_.load(std::memory_order_acquire) || process_state_retiring()) {
        return SRT_INVALID_SOCK;
    }
    try {
        auto record = std::make_shared<SocketRecord>();
        const auto initial_sequence = random_initial_sequence();
        if (!initial_sequence) {
            return SRT_INVALID_SOCK;
        }
        record->connection_initial_sequence = *initial_sequence;
        record->peer_connection_initial_sequence = *initial_sequence;
        // The permutation never repeats a handle; the shard lookup only guards
        // the registry invariant without holding two locks simultaneously.
        for (;;) {
            SRTSOCKET candidate = SRT_INVALID_SOCK;
            {
                std::lock_guard handle_lock(handle_mutex_);
                candidate = next_registry_handle(
                    HandleSpace::socket, next_socket_index_);
            }
            if (candidate == SRT_INVALID_SOCK) {
                return SRT_INVALID_SOCK;
            }
            Shard& shard = shard_for(candidate);
            std::lock_guard lock(shard.mutex);
            if (shard.clearing || clearing_.load(std::memory_order_acquire)
                || process_state_retiring()) {
                return SRT_INVALID_SOCK;
            }
            if (shard.sockets.find(candidate) != shard.sockets.end()) {
                continue;
            }
            record->protocol_socket_id = static_cast<std::uint32_t>(candidate);
            shard.sockets.emplace(candidate, std::move(record));
            active_count_.fetch_add(1U, std::memory_order_release);
            return candidate;
        }
    } catch (const std::bad_alloc&) {
        return SRT_INVALID_SOCK;
    } catch (...) {
        return SRT_INVALID_SOCK;
    }
}

std::shared_ptr<SocketRecord> SocketRegistry::find(SRTSOCKET socket) noexcept
{
    if (socket <= 0) {
        return nullptr;
    }
    Shard& shard = shard_for(socket);
    std::lock_guard lock(shard.mutex);
    const auto entry = shard.sockets.find(socket);
    return entry == shard.sockets.end() ? nullptr : entry->second;
}

std::size_t SocketRegistry::size() noexcept
{
    return active_count_.load(std::memory_order_acquire);
}

SRT_SOCKSTATUS SocketRegistry::state(SRTSOCKET socket) noexcept
{
    if (socket <= 0) {
        return SRTS_NONEXIST;
    }
    std::shared_ptr<SocketRecord> record;
    std::uint64_t epoch = 0;
    {
        Shard& shard = shard_for(socket);
        std::lock_guard lock(shard.mutex);
        const auto entry = shard.sockets.find(socket);
        if (entry != shard.sockets.end()) {
            record = entry->second;
        } else {
            epoch = clear_epoch_.load(std::memory_order_acquire);
        }
    }
    if (record == nullptr) {
        std::lock_guard lock(closed_mutex_);
        return closed_epoch_ == epoch && closed_handles_.contains(socket)
            ? SRTS_CLOSED
            : SRTS_NONEXIST;
    }
    return refresh_state(record);
}

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
void SocketRecord::observe_live_ag1_publication() noexcept
{
    if (state == SRTS_CONNECTING && runtime && live_ag1_prepared
        && live_ag1_prepared->published_generation() != 0)
        state = SRTS_CONNECTED;
}
#endif

SRT_SOCKSTATUS SocketRegistry::refresh_state(
    const std::shared_ptr<SocketRecord>& record) noexcept
{
    if (record == nullptr) {
        return SRTS_NONEXIST;
    }
    SRT_SOCKSTATUS state = SRTS_NONEXIST;
    bool changed = false;
    SRTSOCKET group = SRT_INVALID_SOCK;
    SRTSOCKET socket = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    std::uint64_t member_generation = 0;
    {
        std::lock_guard lock(record->mutex);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        record->observe_live_ag1_publication();
#endif
        if (record->state == SRTS_CONNECTED && record->runtime != nullptr
            && record->runtime->terminal()) {
            record->state = SRTS_BROKEN;
            changed = true;
        }
        state = record->state;
        if (state == SRTS_CONNECTED && record->runtime != nullptr
            && record->group_id != SRT_INVALID_SOCK
            && record->member_generation != 0U
            && record->receive_activity_reported_generation.load(
                   std::memory_order_acquire)
                != record->member_generation
            && record->runtime->has_received_data()) {
            group = record->group_id;
            socket = static_cast<SRTSOCKET>(record->protocol_socket_id);
            group_generation = record->group_generation;
            member_generation = record->member_generation;
        }
    }
    if (changed) {
        publish_group_state(record, true);
    }
    // No runtime or socket lock is held while publishing group metadata.
    if (group != SRT_INVALID_SOCK && member_generation != 0U) {
        if (GroupRegistry::instance().note_receive_activity(
                group, group_generation, socket, member_generation)) {
            record->receive_activity_reported_generation.store(
                member_generation, std::memory_order_release);
        }
    }
    return state;
}

void SocketRegistry::close(SRTSOCKET socket) noexcept
{
    const auto record = find(socket);
    if (record == nullptr) {
        return;
    }
    shutdown_record(record, true, false);
}

void SocketRegistry::close_failed(SRTSOCKET socket) noexcept
{
    const auto record = find(socket);
    if (record == nullptr) {
        return;
    }
    shutdown_record(record, true, true);
}

void SocketRegistry::clear(bool drain_live_linger) noexcept
{
    auto& close_manager = deferred_close_manager();
    close_manager.pause();
    clearing_.store(true, std::memory_order_release);
    std::array<std::unordered_map<SRTSOCKET, std::shared_ptr<SocketRecord>>,
        shard_count>
        drained;
#ifdef ROBOTWEAX_SRT_REGISTRY_TEST_HOOKS
    if (registry_test::before_shard_drain) {
        registry_test::before_shard_drain->wait();
    }
#endif
    for (std::size_t i = 0; i < shard_count; ++i) {
        std::lock_guard lock(shards_[i].mutex);
        shards_[i].clearing = true;
        const std::size_t removed = shards_[i].sockets.size();
        drained[i].swap(shards_[i].sockets);
        if (removed != 0U) {
            active_count_.fetch_sub(removed, std::memory_order_release);
        }
    }
    {
        std::lock_guard lock(closed_mutex_);
        // Advance only after detaching every record. A close that found an
        // old record under its shard lock must have sampled the old epoch.
        closed_epoch_ =
            clear_epoch_.fetch_add(1U, std::memory_order_acq_rel) + 1U;
        closed_handles_.clear();
    }
    for (const auto& bucket : drained) {
        for (const auto& entry : bucket) {
            shutdown_record(entry.second, false, false);
        }
    }
    if (drain_live_linger) {
        close_manager.drain_live_and_finish_all();
    } else {
        close_manager.finish_all();
    }
    for (std::size_t i = 0; i < shard_count; ++i) {
        std::lock_guard lock(shards_[i].mutex);
        shards_[i].clearing = false;
    }
    clearing_.store(false, std::memory_order_release);
    close_manager.resume();
    epoll_clear_all();
}

void SocketRegistry::complete_deferred_callback_retire(
    SRTSOCKET socket) noexcept
{
    const auto record = find(socket);
    if (record == nullptr) {
        return;
    }
    bool should_retire = false;
    {
        std::lock_guard lock(record->mutex);
        if (record->retiring_break_callback
            && !record->retiring_break_callback->running())
            record->retiring_break_callback.reset();
        if (record->state == SRTS_CLOSED && record->callback_retire_deferred
            && !record->retiring_break_callback
            && (!record->break_callback || !record->break_callback->running())
            && (!record->connect_handshake_operation
                || !record->connect_handshake_operation->callback_running())) {
            record->callback_retire_deferred = false;
            record->break_callback.reset();
            record->connect_handshake_operation.reset();
            should_retire = true;
        }
    }
    if (should_retire) {
        retire_closed(record);
    }
}

void SocketRegistry::retire_closed(
    const std::shared_ptr<SocketRecord>& record) noexcept
{
    {
        std::lock_guard lock(record->mutex);
        if (record->state != SRTS_CLOSED) {
            return;
        }
    }
    const auto handle = static_cast<SRTSOCKET>(record->protocol_socket_id);
    if (handle <= 0) {
        return;
    }
    Shard& shard = shard_for(handle);
    std::uint64_t epoch = 0;
    {
        std::lock_guard lock(shard.mutex);
        const auto entry = shard.sockets.find(handle);
        if (entry == shard.sockets.end() || entry->second != record) {
            return;
        }
        epoch = clear_epoch_.load(std::memory_order_acquire);
    }
#ifdef ROBOTWEAX_SRT_REGISTRY_TEST_HOOKS
    if (registry_test::before_history_write) {
        registry_test::before_history_write->wait();
    }
#endif
    // Record the closed tombstone before erasing from the shard so concurrent
    // state() queries never observe a transient SRTS_NONEXIST gap, without
    // nesting shard and closed-history locks.
    {
        std::lock_guard lock(closed_mutex_);
        if (closed_epoch_ == epoch) {
            closed_handles_.remember(handle);
        }
    }
    std::lock_guard lock(shard.mutex);
    const auto entry = shard.sockets.find(handle);
    // Final cleanup may already have removed this generation. A delayed
    // completion must not resurrect its status in the next generation.
    if (entry != shard.sockets.end() && entry->second == record) {
        shard.sockets.erase(entry);
        active_count_.fetch_sub(1U, std::memory_order_release);
    }
}

std::size_t service_deferred_closes(
    std::chrono::steady_clock::time_point now) noexcept
{
    return deferred_close_manager().service(now);
}

std::size_t retired_datagram_channels_for_testing() noexcept
{
    return deferred_close_manager().retired_channel_count();
}

RuntimeCallbackScope::RuntimeCallbackScope() noexcept
{
    ++callback_depth;
}

RuntimeCallbackScope::~RuntimeCallbackScope()
{
    --callback_depth;
}

void mark_runtime_cleanup_worker_thread() noexcept
{
    cleanup_worker_thread = true;
}

bool runtime_creation_blocked_by_cleanup() noexcept
{
    const bool blocked = creation_blocked_by_cleanup;
    creation_blocked_by_cleanup = false;
    return blocked;
}

bool runtime_start() noexcept
{
    auto& lifecycle = runtime_lifecycle();
    // Finish constructing cleanup dependencies before an application RAII
    // owner finishes its constructor. Creating the first socket later must
    // not register those destructors after the owner's cleanup destructor.
    // These owners are dormant: no socket or worker is started here.
    (void)SocketRegistry::instance();
    std::unique_lock lifecycle_lock(lifecycle.mutex);
    if (lifecycle.cleaning
        && (callback_depth != 0U || cleanup_worker_thread
            || in_log_handler())) {
        return false;
    }
    lifecycle.changed.wait(lifecycle_lock, [&] {
        return !lifecycle.cleaning;
    });
    if (lifecycle.startup_count
        != std::numeric_limits<std::uint32_t>::max()) {
        ++lifecycle.startup_count;
    }
    return true;
}

SRTSOCKET runtime_create_socket() noexcept
{
    creation_blocked_by_cleanup = false;
    auto& lifecycle = runtime_lifecycle();
    std::unique_lock lifecycle_lock(lifecycle.mutex);
    if (lifecycle.cleaning
        && (callback_depth != 0U || cleanup_worker_thread
            || in_log_handler())) {
        creation_blocked_by_cleanup = true;
        return SRT_INVALID_SOCK;
    }
    lifecycle.changed.wait(lifecycle_lock, [&] {
        return !lifecycle.cleaning;
    });
    if (lifecycle.startup_count == 0U) {
        lifecycle.startup_count = 1U;
    }
    return SocketRegistry::instance().create();
}

SRTSOCKET runtime_create_group(SRT_GROUP_TYPE type) noexcept
{
    creation_blocked_by_cleanup = false;
    auto& lifecycle = runtime_lifecycle();
    (void)SocketRegistry::instance();
    std::unique_lock lifecycle_lock(lifecycle.mutex);
    if (lifecycle.cleaning
        && (callback_depth != 0U || cleanup_worker_thread
            || in_log_handler())) {
        creation_blocked_by_cleanup = true;
        return SRT_INVALID_SOCK;
    }
    lifecycle.changed.wait(lifecycle_lock, [&] {
        return !lifecycle.cleaning;
    });
    if (lifecycle.startup_count == 0U) {
        lifecycle.startup_count = 1U;
    }
    return GroupRegistry::instance().create(type);
}

int runtime_create_epoll() noexcept
{
    creation_blocked_by_cleanup = false;
    auto& lifecycle = runtime_lifecycle();
    (void)SocketRegistry::instance();
    std::unique_lock lifecycle_lock(lifecycle.mutex);
    if (lifecycle.cleaning
        && (callback_depth != 0U || cleanup_worker_thread
            || in_log_handler())) {
        creation_blocked_by_cleanup = true;
        return SRT_ERROR;
    }
    lifecycle.changed.wait(lifecycle_lock, [&] {
        return !lifecycle.cleaning;
    });
    if (lifecycle.startup_count == 0U) {
        lifecycle.startup_count = 1U;
    }
    return epoll_create();
}

namespace {
void finish_runtime_cleanup() noexcept
{
    auto& lifecycle = runtime_lifecycle();
    // The handoff is published while holding this lock.
    {
        std::lock_guard lock(lifecycle.mutex);
    }
    GroupRegistry::instance().clear();
    SocketRegistry::instance().clear(true);
    stop_runtime_work_executor();
    stop_runtime_scheduler();
    clear_standby_rtt_service();
    // Retiring callback workers may enter SRT from their TLS destructors.
    // Reopen admission and detach their executor under the lifecycle lock,
    // then join outside it so a new generation cannot inherit the old pool.
    std::unique_lock lock(lifecycle.mutex);
    lifecycle.cleaning = false;
    auto retired_callbacks = retire_connect_callback_executor();
    lock.unlock();
    lifecycle.changed.notify_all();
    if (retired_callbacks)
        retired_callbacks->stop();
}
} // namespace

bool runtime_cleanup() noexcept
{
    auto& lifecycle = runtime_lifecycle();
    std::unique_lock lock(lifecycle.mutex);
    if (lifecycle.cleaning || lifecycle.startup_count == 0U)
        return true;
    if (lifecycle.startup_count > 1U) {
        --lifecycle.startup_count;
        return true;
    }
    if (in_log_handler()) {
        // Never join a protocol worker from its synchronous log handler or
        // join a worker waiting for the handler's registration lock. Reserve
        // a bounded callback worker before consuming the final reference.
        const auto executor = acquire_connect_callback_executor();
        if (!executor
            || !executor->submit({
                .function =
                    [](void*, int) noexcept {
                        finish_runtime_cleanup();
                    },
                .context = executor,
            }))
            return false;
        lifecycle.startup_count = 0U;
        lifecycle.cleaning = true;
        return true;
    }
    lifecycle.startup_count = 0U;
    lifecycle.cleaning = true;
    lock.unlock();
    finish_runtime_cleanup();
    return true;
}

} // namespace robotweax::srt::compat
