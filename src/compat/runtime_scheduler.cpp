#include "compat/runtime_scheduler.hpp"
#include "compat/thread_name.hpp"
#include "compat/socket_registry.hpp"
#include "compat/socket_readiness.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace robotweax::srt::compat {

namespace {

constexpr std::size_t invalid_timer_position =
    std::numeric_limits<std::size_t>::max();

thread_local bool scheduler_worker_thread = false;

// Tokens must not alias a slot in a later scheduler instance. Scope exhaustion
// fails service-enabled startup instead of wrapping into a previous lifetime.
std::atomic<std::uint64_t> next_service_scope {0};
std::uint64_t acquire_service_scope() noexcept
{
    auto previous = next_service_scope.load(std::memory_order_relaxed);
    while (previous != (std::numeric_limits<std::uint64_t>::max)()) {
        if (next_service_scope.compare_exchange_weak(
                previous, previous + 1U, std::memory_order_relaxed))
            return previous + 1U;
    }
    return 0;
}

struct SchedulerStopScope;
thread_local SchedulerStopScope* active_stop = nullptr;
struct SchedulerStopScope {
    RuntimeScheduler* owner;
    SchedulerStopScope* previous = active_stop;
    explicit SchedulerStopScope(RuntimeScheduler* scheduler) noexcept
        : owner(scheduler)
    {
        active_stop = this;
    }
    ~SchedulerStopScope()
    {
        active_stop = previous;
    }
};

struct SchedulerWorkerScope {
    bool previous = scheduler_worker_thread;

    SchedulerWorkerScope() noexcept
    {
        scheduler_worker_thread = true;
    }
    ~SchedulerWorkerScope()
    {
        scheduler_worker_thread = previous;
    }
};

} // namespace

RuntimeScheduler::Shard::Shard(std::size_t queue_capacity,
    std::size_t timer_capacity, std::size_t service_capacity)
    : entries(queue_capacity)
    , timer_slots(timer_capacity)
    , service_slots(service_capacity)
{
    timer_heap.reserve(timer_capacity);
    free_timer_slots.reserve(timer_capacity);
    for (std::size_t index = timer_capacity; index != 0U; --index) {
        free_timer_slots.push_back(index - 1U);
        timer_slots[index - 1U].heap_position = invalid_timer_position;
    }
}

bool RuntimeScheduler::Shard::timer_less(
    std::size_t left_slot, std::size_t right_slot) const noexcept
{
    const TimerSlot& left = timer_slots[left_slot];
    const TimerSlot& right = timer_slots[right_slot];
    return left.deadline < right.deadline
        || (left.deadline == right.deadline && left.order < right.order);
}

void RuntimeScheduler::Shard::timer_heap_swap(
    std::size_t left, std::size_t right) noexcept
{
    std::swap(timer_heap[left], timer_heap[right]);
    timer_slots[timer_heap[left]].heap_position = left;
    timer_slots[timer_heap[right]].heap_position = right;
}

void RuntimeScheduler::Shard::timer_sift_up(std::size_t position) noexcept
{
    while (position != 0U) {
        const std::size_t parent = (position - 1U) / 2U;
        if (!timer_less(timer_heap[position], timer_heap[parent])) {
            return;
        }
        timer_heap_swap(position, parent);
        position = parent;
    }
}

void RuntimeScheduler::Shard::timer_sift_down(std::size_t position) noexcept
{
    for (;;) {
        const std::size_t left = position * 2U + 1U;
        if (left >= timer_heap.size()) {
            return;
        }
        const std::size_t right = left + 1U;
        std::size_t smallest = left;
        if (right < timer_heap.size()
            && timer_less(timer_heap[right], timer_heap[left])) {
            smallest = right;
        }
        if (!timer_less(timer_heap[smallest], timer_heap[position])) {
            return;
        }
        timer_heap_swap(position, smallest);
        position = smallest;
    }
}

std::size_t RuntimeScheduler::Shard::add_timer(
    Task task, std::chrono::steady_clock::time_point deadline) noexcept
{
    const std::size_t slot_index = free_timer_slots.back();
    free_timer_slots.pop_back();
    TimerSlot& slot = timer_slots[slot_index];
    slot.task = std::move(task);
    slot.deadline = deadline;
    ++slot.generation;
    if (slot.generation == 0U) {
        ++slot.generation;
    }
    slot.order = next_timer_order++;
    if (next_timer_order == 0U) {
        next_timer_order = 1U;
    }
    slot.active = true;
    slot.heap_position = timer_heap.size();
    timer_heap.push_back(slot_index);
    timer_sift_up(slot.heap_position);
    return slot_index;
}

RuntimeScheduler::Task RuntimeScheduler::Shard::remove_timer(
    std::size_t position) noexcept
{
    const std::size_t slot_index = timer_heap[position];
    const std::size_t last = timer_heap.size() - 1U;
    if (position != last) {
        timer_heap_swap(position, last);
    }
    timer_heap.pop_back();
    if (position < timer_heap.size()) {
        if (position != 0U
            && timer_less(
                timer_heap[position], timer_heap[(position - 1U) / 2U])) {
            timer_sift_up(position);
        } else {
            timer_sift_down(position);
        }
    }

    TimerSlot& slot = timer_slots[slot_index];
    Task task = std::move(slot.task);
    slot.task = {};
    slot.active = false;
    slot.heap_position = invalid_timer_position;
    free_timer_slots.push_back(slot_index);
    return task;
}

RuntimeScheduler::RuntimeScheduler(Configuration configuration)
    : configuration_(configuration)
{
    if (configuration_.timer_capacity_per_shard == 0U) {
        configuration_.timer_capacity_per_shard =
            configuration_.queue_capacity_per_shard;
    }
    if (configuration_.service_capacity_per_shard != 0U) {
        const auto maximum = (std::numeric_limits<std::size_t>::max)();
        if (configuration_.shard_count
                > maximum / configuration_.service_capacity_per_shard
            || configuration_.shard_count
                    * configuration_.service_capacity_per_shard
                > maximum / sizeof(Shard::ServiceSlot))
            throw std::length_error {"scheduler service storage size overflow"};
        service_scope_ = acquire_service_scope();
    }
    shards_.reserve(configuration_.shard_count);
    for (std::size_t index = 0; index < configuration_.shard_count; ++index) {
        shards_.push_back(
            std::make_unique<Shard>(configuration_.queue_capacity_per_shard,
                configuration_.timer_capacity_per_shard,
                configuration_.service_capacity_per_shard));
    }
}

RuntimeScheduler::~RuntimeScheduler()
{
    stop();
}

bool RuntimeScheduler::start() noexcept
{
    std::lock_guard lifecycle_lock(lifecycle_mutex_);
    if (accepting_.load(std::memory_order_acquire)) {
        return true;
    }
    if (start_attempted_ || shards_.empty()
        || configuration_.queue_capacity_per_shard == 0U
        || (configuration_.service_capacity_per_shard != 0U
            && service_scope_ == 0U)) {
        return false;
    }
    start_attempted_ = true;

    try {
        for (std::size_t index = 0; index < shards_.size(); ++index) {
            shards_[index]->worker = std::thread([this, index] {
                name_current_thread("rwx-shard-", index);
                mark_runtime_cleanup_worker_thread();
                run(index);
            });
        }
    } catch (...) {
        for (const auto& shard : shards_) {
            {
                std::lock_guard lock(shard->mutex);
                shard->stop_requested = true;
            }
            shard->ready.notify_all();
        }
        for (const auto& shard : shards_) {
            if (shard->worker.joinable()) {
                shard->worker.join();
            }
        }
        return false;
    }

    accepting_.store(true, std::memory_order_release);
    return true;
}

RuntimeScheduler::SubmitStatus RuntimeScheduler::submit(
    std::uint64_t affinity, Task task) noexcept
{
    if (task.function == nullptr) {
        rejected_invalid_.fetch_add(1U, std::memory_order_relaxed);
        return SubmitStatus::invalid;
    }
    if (!accepting_.load(std::memory_order_acquire)) {
        rejected_stopped_.fetch_add(1U, std::memory_order_relaxed);
        return SubmitStatus::stopped;
    }

    Shard& shard = *shards_[shard_for(affinity)];
    bool should_notify = false;
    {
        std::lock_guard lock(shard.mutex);
        if (!accepting_.load(std::memory_order_relaxed)
            || shard.stop_requested) {
            rejected_stopped_.fetch_add(1U, std::memory_order_relaxed);
            return SubmitStatus::stopped;
        }
        const std::size_t capacity = shard.entries.size();
        if (shard.size == capacity) {
            ++shard.rejected_full;
            return SubmitStatus::full;
        }
        const std::size_t sum = shard.head + shard.size;
        const std::size_t tail = sum >= capacity ? sum - capacity : sum;
        shard.entries[tail] = std::move(task);
        ++shard.size;
        ++shard.accepted;
        should_notify = shard.waiting;
    }
    if (should_notify) {
        shard.ready.notify_one();
    }
    return SubmitStatus::accepted;
}

RuntimeScheduler::ScheduleResult RuntimeScheduler::schedule_at(
    std::uint64_t affinity, std::chrono::steady_clock::time_point deadline,
    Task task) noexcept
{
    if (task.function == nullptr) {
        rejected_invalid_.fetch_add(1U, std::memory_order_relaxed);
        return {.status = SubmitStatus::invalid};
    }
    if (!accepting_.load(std::memory_order_acquire)) {
        rejected_stopped_.fetch_add(1U, std::memory_order_relaxed);
        return {.status = SubmitStatus::stopped};
    }

    const std::size_t shard_index = shard_for(affinity);
    Shard& shard = *shards_[shard_index];
    TimerToken token;
    bool should_notify = false;
    {
        std::lock_guard lock(shard.mutex);
        if (!accepting_.load(std::memory_order_relaxed)
            || shard.stop_requested) {
            rejected_stopped_.fetch_add(1U, std::memory_order_relaxed);
            return {.status = SubmitStatus::stopped};
        }
        if (shard.free_timer_slots.empty()) {
            ++shard.rejected_full;
            return {.status = SubmitStatus::full};
        }
        const std::size_t slot = shard.add_timer(std::move(task), deadline);
        token = {
            .shard = shard_index,
            .slot = slot,
            .generation = shard.timer_slots[slot].generation,
        };
        ++shard.accepted;
        ++shard.timers_scheduled;
        should_notify = shard.waiting
            && (!shard.waiting_deadline.has_value()
                || deadline < *shard.waiting_deadline);
    }
    if (should_notify) {
        shard.ready.notify_one();
    }
    return {
        .status = SubmitStatus::accepted,
        .token = token,
    };
}

bool RuntimeScheduler::cancel_timer(TimerToken token) noexcept
{
    if (!token.valid() || token.shard >= shards_.size()) {
        return false;
    }
    Shard& shard = *shards_[token.shard];
    Task canceled;
    {
        std::lock_guard lock(shard.mutex);
        if (token.slot >= shard.timer_slots.size()) {
            return false;
        }
        const Shard::TimerSlot& slot = shard.timer_slots[token.slot];
        if (!slot.active || slot.generation != token.generation) {
            return false;
        }
        canceled = shard.remove_timer(slot.heap_position);
        ++shard.timers_canceled;
    }
    // Removing a timer cannot make the next deadline earlier. A worker
    // sleeping until the old deadline may wake early, but cannot miss work.
    // New tasks/timers and stop still signal under their own protocols. In
    // particular, cancel-then-submit must not wake the worker before the new
    // task has even been queued. Keep canceled-context destruction outside
    // the shard lock, as before.
    return true;
}

std::shared_ptr<SocketReadiness>
RuntimeScheduler::acquire_socket_readiness() noexcept
{
    std::lock_guard lock(lifecycle_mutex_);
    if (!accepting_.load(std::memory_order_acquire)) {
        return {};
    }
    if (socket_readiness_ == nullptr) {
        try {
            auto watcher =
                std::make_shared<SocketReadiness>(configuration_.shard_count
                    * configuration_.queue_capacity_per_shard);
            if (!watcher->start()) {
                return {};
            }
            socket_readiness_ = std::move(watcher);
        } catch (...) {
            return {};
        }
    }
    return socket_readiness_;
}

RuntimeScheduler::ServiceResult RuntimeScheduler::reserve_service(
    std::uint64_t affinity, Task task) noexcept
{
    if (task.function == nullptr)
        return {.status = SubmitStatus::invalid};
    if (!accepting_.load(std::memory_order_acquire))
        return {.status = SubmitStatus::stopped};
    const auto shard_index = shard_for(affinity);
    auto& shard = *shards_[shard_index];
    std::lock_guard lock(shard.mutex);
    if (!accepting_.load(std::memory_order_relaxed) || shard.stop_requested)
        return {.status = SubmitStatus::stopped};
    for (std::size_t index = 0; index < shard.service_slots.size(); ++index) {
        auto& slot = shard.service_slots[index];
        if (slot.reserved || slot.executing
            || slot.generation == (std::numeric_limits<std::uint64_t>::max)())
            continue;
        slot.task = std::move(task);
        ++slot.generation;
        slot.reserved = true;
        return {.status = SubmitStatus::accepted,
            .token = {service_scope_, shard_index, index, slot.generation}};
    }
    return {.status = SubmitStatus::full};
}

RuntimeScheduler::SubmitStatus RuntimeScheduler::notify_service(
    ServiceToken token) noexcept
{
    if (!token.valid() || token.scope != service_scope_
        || token.shard >= shards_.size())
        return SubmitStatus::invalid;
    if (!accepting_.load(std::memory_order_acquire))
        return SubmitStatus::stopped;
    auto& shard = *shards_[token.shard];
    bool should_notify = false;
    {
        std::lock_guard lock(shard.mutex);
        if (!accepting_.load(std::memory_order_relaxed) || shard.stop_requested)
            return SubmitStatus::stopped;
        if (token.slot >= shard.service_slots.size())
            return SubmitStatus::invalid;
        auto& slot = shard.service_slots[token.slot];
        if (!slot.reserved || slot.generation != token.generation)
            return SubmitStatus::invalid;
        ++shard.service_wakes;
        if (slot.pending)
            ++shard.service_coalesced;
        else {
            slot.pending = true;
            ++shard.service_pending;
            should_notify = shard.waiting;
        }
    }
    if (should_notify) {
        shard.ready.notify_one();
    }
    return SubmitStatus::accepted;
}

RuntimeScheduler::SubmitStatus RuntimeScheduler::schedule_service_at(
    ServiceToken token, std::chrono::steady_clock::time_point deadline) noexcept
{
    if (!token.valid() || token.scope != service_scope_
        || token.shard >= shards_.size())
        return SubmitStatus::invalid;
    if (!accepting_.load(std::memory_order_acquire))
        return SubmitStatus::stopped;
    auto& shard = *shards_[token.shard];
    bool should_notify = false;
    {
        std::lock_guard lock(shard.mutex);
        if (!accepting_.load(std::memory_order_relaxed) || shard.stop_requested)
            return SubmitStatus::stopped;
        if (token.slot >= shard.service_slots.size())
            return SubmitStatus::invalid;
        auto& slot = shard.service_slots[token.slot];
        if (!slot.reserved || slot.generation != token.generation)
            return SubmitStatus::invalid;
        if (!slot.deadline.has_value()) {
            ++shard.service_timer_count;
        }
        slot.deadline = deadline;
        should_notify = shard.waiting
            && (!shard.waiting_deadline.has_value()
                || deadline < *shard.waiting_deadline);
    }
    if (should_notify) {
        shard.ready.notify_one();
    }
    return SubmitStatus::accepted;
}

bool RuntimeScheduler::cancel_service_timer(ServiceToken token) noexcept
{
    if (!token.valid() || token.scope != service_scope_
        || token.shard >= shards_.size())
        return false;
    auto& shard = *shards_[token.shard];
    std::lock_guard lock(shard.mutex);
    if (token.slot >= shard.service_slots.size())
        return false;
    auto& slot = shard.service_slots[token.slot];
    if (!slot.reserved || slot.generation != token.generation
        || !slot.deadline.has_value())
        return false;
    slot.deadline.reset();
    --shard.service_timer_count;
    // Cancellation cannot advance a deadline; an early clock wake is harmless.
    return true;
}

bool RuntimeScheduler::release_service(ServiceToken token) noexcept
{
    if (!token.valid() || token.scope != service_scope_
        || token.shard >= shards_.size())
        return false;
    auto& shard = *shards_[token.shard];
    Task retired;
    {
        std::lock_guard lock(shard.mutex);
        if (token.slot >= shard.service_slots.size())
            return false;
        auto& slot = shard.service_slots[token.slot];
        if (!slot.reserved || slot.generation != token.generation)
            return false;
        slot.reserved = false;
        if (slot.deadline.has_value()) {
            slot.deadline.reset();
            --shard.service_timer_count;
        }
        if (slot.pending) {
            slot.pending = false;
            --shard.service_pending;
        }
        if (!slot.executing) {
            retired = std::move(slot.task);
            slot.task = {};
        }
    }
    // Context destructors may call back into scheduler APIs.
    return true;
}

bool RuntimeScheduler::service_quiescent(ServiceToken token) const noexcept
{
    if (!token.valid() || token.scope != service_scope_
        || token.shard >= shards_.size())
        return false;
    const auto& shard = *shards_[token.shard];
    std::lock_guard lock(shard.mutex);
    if (token.slot >= shard.service_slots.size())
        return false;
    const auto& slot = shard.service_slots[token.slot];
    return slot.generation != token.generation
        || (!slot.reserved && !slot.executing);
}

void RuntimeScheduler::stop() noexcept
{
    // A context destructor can reenter stop on this same thread. The outer
    // stop still owns completion; recursively waiting would wait on itself.
    for (auto* scope = active_stop; scope != nullptr; scope = scope->previous)
        if (scope->owner == this)
            return;
    const SchedulerStopScope stop_scope {this};
    std::unique_lock lifecycle_lock(lifecycle_mutex_);
    lifecycle_changed_.wait(lifecycle_lock, [this] {
        return !stop_in_progress_;
    });
    if (stop_complete_)
        return;
    stop_in_progress_ = true;
    start_attempted_ = true;
    accepting_.store(false, std::memory_order_release);
    const auto readiness = socket_readiness_;
    lifecycle_lock.unlock();
    // Joining and context destruction must not hold the lifecycle mutex:
    // callbacks/destructors can take it to observe fail-closed startup.
    if (readiness != nullptr)
        readiness->stop();
    for (const auto& shard : shards_) {
        std::unique_lock lock(shard->mutex);
        shard->stop_requested = true;
        // Admission closes immediately. Future service turns are canceled;
        // executing callbacks retain their copied context until return.
        for (auto& slot : shard->service_slots) {
            slot.reserved = false;
            slot.pending = false;
            slot.deadline.reset();
        }
        shard->service_pending = 0;
        shard->service_timer_count = 0;
        while (!shard->timer_heap.empty()) {
            Task canceled = shard->remove_timer(0U);
            ++shard->timers_canceled;
            lock.unlock();
            canceled = {};
            lock.lock();
        }
        lock.unlock();
        shard->ready.notify_all();
    }
    for (const auto& shard : shards_) {
        if (shard->worker.joinable()) {
            shard->worker.join();
        }
    }
    for (const auto& shard : shards_) {
        for (std::size_t index = 0; index < shard->service_slots.size();
            ++index) {
            Task retired;
            {
                std::lock_guard lock(shard->mutex);
                retired = std::move(shard->service_slots[index].task);
                shard->service_slots[index].task = {};
            }
        }
    }
    lifecycle_lock.lock();
    stop_complete_ = true;
    stop_in_progress_ = false;
    lifecycle_lock.unlock();
    lifecycle_changed_.notify_all();
}

std::size_t RuntimeScheduler::shard_for(std::uint64_t affinity) const noexcept
{
    if (shards_.empty()) {
        return 0U;
    }
    return static_cast<std::size_t>(
        affinity % static_cast<std::uint64_t>(shards_.size()));
}

RuntimeScheduler::Snapshot RuntimeScheduler::snapshot() const noexcept
{
    Snapshot result {
        .shard_count = configuration_.shard_count,
        .queue_capacity = configuration_.shard_count
            * configuration_.queue_capacity_per_shard,
        .timer_capacity = configuration_.shard_count
            * configuration_.timer_capacity_per_shard,
        .rejected_stopped = rejected_stopped_.load(std::memory_order_relaxed),
        .rejected_invalid = rejected_invalid_.load(std::memory_order_relaxed),
        .accepting = accepting_.load(std::memory_order_acquire),
        .service_capacity = configuration_.shard_count
            * configuration_.service_capacity_per_shard,
        .service_storage_bytes = configuration_.shard_count
            * configuration_.service_capacity_per_shard
            * sizeof(Shard::ServiceSlot),
    };
    for (const auto& shard : shards_) {
        std::lock_guard lock(shard->mutex);
        result.queued += shard->size;
        result.timers += shard->timer_heap.size();
        result.executing += shard->executing ? 1U : 0U;
        result.accepted += shard->accepted;
        result.completed += shard->completed;
        result.rejected_full += shard->rejected_full;
        result.timers_scheduled += shard->timers_scheduled;
        result.timers_canceled += shard->timers_canceled;
        result.service_wakes += shard->service_wakes;
        result.service_coalesced += shard->service_coalesced;
        result.service_runs += shard->service_runs;
        for (const auto& slot : shard->service_slots) {
            result.services_reserved += slot.reserved ? 1U : 0U;
            result.services_pending += slot.pending ? 1U : 0U;
            result.services_executing += slot.executing ? 1U : 0U;
            result.service_timers += slot.deadline.has_value() ? 1U : 0U;
        }
    }
    return result;
}

bool RuntimeScheduler::on_worker_thread() noexcept
{
    return scheduler_worker_thread;
}

void RuntimeScheduler::run(std::size_t shard_index) noexcept
{
    const SchedulerWorkerScope worker_scope;
    Shard& shard = *shards_[shard_index];
    std::optional<std::chrono::steady_clock::time_point> idle_timer_wake;
    std::uint64_t idle_timer_order_limit = 0;
    Task previous_task;
    bool had_previous = false;
    std::optional<std::size_t> previous_service;
    for (;;) {
        Task task;
        Task retired;
        bool timer_dispatch = false;
        std::optional<std::size_t> service_dispatch;
        std::optional<std::chrono::steady_clock::time_point> timer_wake;
        {
            std::unique_lock lock(shard.mutex);
            if (had_previous) {
                shard.executing = false;
                if (previous_service.has_value()) {
                    auto& slot = shard.service_slots[*previous_service];
                    slot.executing = false;
                    if (!slot.reserved) {
                        retired = std::move(slot.task);
                        slot.task = {};
                    }
                    ++shard.service_runs;
                } else {
                    ++shard.completed;
                }
                had_previous = false;
                previous_service.reset();
            }
            for (;;) {
                std::optional<std::chrono::steady_clock::time_point>
                    wake_deadline;
                std::optional<std::chrono::steady_clock::time_point> now_cache;
                const auto current_now = [&]() noexcept {
                    if (!now_cache.has_value()) {
                        now_cache = std::chrono::steady_clock::now();
                    }
                    return *now_cache;
                };
                if (shard.service_timer_count != 0U) {
                    std::size_t remaining_timers = shard.service_timer_count;
                    const auto now = current_now();
                    for (auto& slot : shard.service_slots) {
                        if (!slot.deadline.has_value()) {
                            continue;
                        }
                        if (now >= *slot.deadline) {
                            slot.deadline.reset();
                            --shard.service_timer_count;
                            if (!slot.pending) {
                                slot.pending = true;
                                ++shard.service_pending;
                            }
                        } else if (!wake_deadline.has_value()
                            || *slot.deadline < *wake_deadline) {
                            wake_deadline = slot.deadline;
                        }
                        if (--remaining_timers == 0U) {
                            break;
                        }
                    }
                }
                const bool timer_due = shard.service_pending != 0U
                    && !shard.timer_heap.empty()
                    && current_now()
                        >= shard.timer_slots[shard.timer_heap.front()].deadline;
                // Alternate services with ordinary work. Ordinary turns also
                // alternate due timers and FIFO jobs, so a rearming timer
                // cannot indefinitely postpone queued close/completion work.
                if (shard.service_pending != 0U
                    && (shard.service_turn
                        || (!timer_due && shard.size == 0U))) {
                    const std::size_t slot_count = shard.service_slots.size();
                    for (std::size_t count = 0; count < slot_count; ++count) {
                        const auto index = shard.next_service;
                        shard.next_service =
                            index + 1U == slot_count ? 0U : index + 1U;
                        auto& slot = shard.service_slots[index];
                        if (!slot.pending)
                            continue;
                        slot.pending = false;
                        slot.executing = true;
                        --shard.service_pending;
                        task = slot.task;
                        service_dispatch = index;
                        shard.service_turn = false;
                        idle_timer_wake.reset();
                        break;
                    }
                    break;
                }
                if (!shard.timer_heap.empty()) {
                    const std::size_t timer_slot = shard.timer_heap.front();
                    const auto deadline =
                        shard.timer_slots[timer_slot].deadline;
                    if (current_now() >= deadline
                        && (shard.timer_turn || shard.size == 0U)) {
                        // Reuse the same idle wake for the timers already due
                        // at that wake. Time spent in preceding callbacks is
                        // not a measurement of the host timer resolution.
                        if (idle_timer_wake.has_value()
                            && deadline <= *idle_timer_wake
                            && shard.timer_slots[timer_slot].order
                                < idle_timer_order_limit
                            && shard.next_timer_order
                                >= idle_timer_order_limit) {
                            timer_wake = idle_timer_wake;
                        } else {
                            idle_timer_wake.reset();
                        }
                        task = shard.remove_timer(0U);
                        shard.service_turn = true;
                        shard.timer_turn = false;
                        timer_dispatch = true;
                        break;
                    }
                }
                if (shard.size != 0U) {
                    idle_timer_wake.reset();
                    task = std::move(shard.entries[shard.head]);
                    shard.entries[shard.head] = {};
                    const std::size_t next_head = shard.head + 1U;
                    shard.head =
                        next_head == shard.entries.size() ? 0U : next_head;
                    --shard.size;
                    shard.service_turn = true;
                    shard.timer_turn = true;
                    break;
                }
                // Release finished/retired task contexts strictly outside
                // shard.mutex before exiting or parking on the CV.
                if (previous_task.context != nullptr
                    || retired.context != nullptr) {
                    lock.unlock();
                    retired = {};
                    previous_task = {};
                    lock.lock();
                    continue;
                }
                if (shard.stop_requested) {
                    return;
                }
                if (!shard.timer_heap.empty()) {
                    const auto deadline =
                        shard.timer_slots[shard.timer_heap.front()].deadline;
                    if (!wake_deadline.has_value() || deadline < *wake_deadline)
                        wake_deadline = deadline;
                }
                if (!wake_deadline.has_value()) {
                    idle_timer_wake.reset();
                    shard.waiting = true;
                    shard.waiting_deadline.reset();
                    shard.ready.wait(lock);
                    shard.waiting = false;
                    continue;
                }
                shard.waiting = true;
                shard.waiting_deadline = *wake_deadline;
                shard.ready.wait_until(lock, *wake_deadline);
                shard.waiting = false;
                shard.waiting_deadline.reset();
                const auto woke_at = std::chrono::steady_clock::now();
                idle_timer_wake = woke_at >= *wake_deadline
                    ? std::optional {woke_at}
                    : std::nullopt;
                // A callback can install an already overdue timer. That new
                // timer was not present at this wake and must not inherit it.
                // Counter wrap conservatively invalidates the observation.
                idle_timer_order_limit = shard.next_timer_order;
            }
            shard.executing = true;
        }
        // Destroy finished/retired task contexts outside shard.mutex before
        // running the newly picked callback.
        retired = {};
        previous_task = {};

        if (timer_dispatch && task.timer_function != nullptr) {
            task.timer_function(task.context.get(), timer_wake);
        } else {
            task.function(task.context.get());
        }
        previous_task = std::move(task);
        previous_service = service_dispatch;
        had_previous = true;
    }
}

} // namespace robotweax::srt::compat
