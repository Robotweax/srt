#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/runtime_work_executor.hpp"
#include "compat/thread_name.hpp"
#include "compat/socket_registry.hpp"

#include <condition_variable>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace robotweax::srt::compat {

namespace {

thread_local const void* current_executor_state = nullptr;

} // namespace

struct RuntimeWorkExecutor::State {
    explicit State(Configuration requested)
        : configuration(requested)
        , entries(requested.queue_capacity)
    {
        workers.reserve(requested.worker_count);
    }

    ~State()
    {
        while (coalesced_head != nullptr) {
            CoalescedNode* const node = coalesced_head;
            coalesced_head = node->next;
            node->previous = nullptr;
            node->next = nullptr;
            node->queued = false;
            node->task = {};
        }
        coalesced_tail = nullptr;
        coalesced_size = 0;
    }

    Configuration configuration;
    std::vector<Task> entries;
    std::vector<std::thread> workers;
    mutable ::robotweax::srt::compat::lks::Mutex<> mutex;
    ::robotweax::srt::compat::lks::Mutex<> lifecycle_mutex;
    ::robotweax::srt::compat::lks::ConditionVariable ready;
    ::robotweax::srt::compat::lks::ConditionVariable stopped;
    CoalescedNode* coalesced_head = nullptr;
    CoalescedNode* coalesced_tail = nullptr;
    std::size_t coalesced_size = 0;
    std::size_t active_workers = 0;
    std::size_t head = 0;
    std::size_t size = 0;
    std::size_t executing = 0;
    std::uint64_t accepted = 0;
    std::uint64_t completed = 0;
    std::uint64_t rejected_full = 0;
    std::uint64_t rejected_stopped = 0;
    std::uint64_t rejected_invalid = 0;
    bool coalesced_turn = false;
    bool start_attempted = false;
    bool accepting = false;
    bool stop_requested = false;
};

RuntimeWorkExecutor::RuntimeWorkExecutor(Configuration configuration)
    : state_(std::make_shared<State>(configuration))
{
}

RuntimeWorkExecutor::~RuntimeWorkExecutor()
{
    stop();
}

bool RuntimeWorkExecutor::start() noexcept
{
    const std::shared_ptr<State> state = state_;
    if (state == nullptr) {
        return false;
    }
    std::lock_guard lifecycle_lock(state->lifecycle_mutex);
    {
        std::lock_guard lock(state->mutex);
        if (state->start_attempted || state->stop_requested
            || state->configuration.worker_count == 0U
            || state->configuration.queue_capacity == 0U) {
            return false;
        }
        state->start_attempted = true;
        state->accepting = true;
    }

    try {
        for (std::size_t index = 0; index < state->configuration.worker_count;
            ++index) {
            {
                std::lock_guard lock(state->mutex);
                ++state->active_workers;
            }
            try {
                state->workers.emplace_back([state, index] {
                    name_current_thread("rwx-worker-", index);
                    mark_runtime_cleanup_worker_thread();
                    run(state);
                });
            } catch (...) {
                {
                    std::lock_guard lock(state->mutex);
                    --state->active_workers;
                    if (state->active_workers == 0U) {
                        state->stopped.notify_all();
                    }
                }
                throw;
            }
        }
        return true;
    } catch (...) {
        {
            std::lock_guard lock(state->mutex);
            state->accepting = false;
            state->stop_requested = true;
        }
        state->ready.notify_all();
        for (auto& worker : state->workers) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        return false;
    }
}

RuntimeWorkExecutor::SubmitStatus RuntimeWorkExecutor::submit(
    Task task) noexcept
{
    const std::shared_ptr<State> state = state_;
    if (state == nullptr) {
        return SubmitStatus::stopped;
    }
    {
        std::lock_guard lock(state->mutex);
        if (task.function == nullptr || task.context == nullptr) {
            ++state->rejected_invalid;
            return SubmitStatus::invalid;
        }
        if (!state->accepting || state->stop_requested) {
            ++state->rejected_stopped;
            return SubmitStatus::stopped;
        }
        if (state->size == state->entries.size()) {
            ++state->rejected_full;
            return SubmitStatus::full;
        }
        state->entries[(state->head + state->size) % state->entries.size()] =
            std::move(task);
        ++state->size;
        ++state->accepted;
    }
    state->ready.notify_one();
    return SubmitStatus::accepted;
}

RuntimeWorkExecutor::SubmitStatus RuntimeWorkExecutor::submit_coalesced(
    CoalescedNode& node, Task task) noexcept
{
    const std::shared_ptr<State> state = state_;
    if (state == nullptr) {
        return SubmitStatus::stopped;
    }
    {
        std::lock_guard lock(state->mutex);
        if (task.function == nullptr || task.context == nullptr) {
            ++state->rejected_invalid;
            return SubmitStatus::invalid;
        }
        if (!state->accepting || state->stop_requested) {
            ++state->rejected_stopped;
            return SubmitStatus::stopped;
        }
        if (node.queued) {
            return SubmitStatus::accepted;
        }
        node.task = std::move(task);
        node.previous = state->coalesced_tail;
        node.next = nullptr;
        if (state->coalesced_tail != nullptr) {
            state->coalesced_tail->next = &node;
        } else {
            state->coalesced_head = &node;
        }
        state->coalesced_tail = &node;
        node.queued = true;
        ++state->coalesced_size;
        ++state->accepted;
    }
    state->ready.notify_one();
    return SubmitStatus::accepted;
}

bool RuntimeWorkExecutor::cancel_coalesced(CoalescedNode& node) noexcept
{
    const std::shared_ptr<State> state = state_;
    if (state == nullptr) {
        return false;
    }
    Task cancelled;
    {
        std::lock_guard lock(state->mutex);
        if (!node.queued) {
            return false;
        }
        if (node.previous != nullptr) {
            node.previous->next = node.next;
        } else {
            state->coalesced_head = node.next;
        }
        if (node.next != nullptr) {
            node.next->previous = node.previous;
        } else {
            state->coalesced_tail = node.previous;
        }
        node.previous = nullptr;
        node.next = nullptr;
        node.queued = false;
        --state->coalesced_size;
        cancelled = std::move(node.task);
    }
    cancelled.context.reset();
    return true;
}

void RuntimeWorkExecutor::stop() noexcept
{
    const std::shared_ptr<State> state = state_;
    if (state == nullptr) {
        return;
    }
    std::vector<std::thread> workers;
    {
        std::lock_guard lifecycle_lock(state->lifecycle_mutex);
        {
            std::lock_guard lock(state->mutex);
            state->accepting = false;
            state->stop_requested = true;
        }
        workers.swap(state->workers);
    }
    state->ready.notify_all();
    const std::thread::id current = std::this_thread::get_id();
    for (auto& worker : workers) {
        if (!worker.joinable()) {
            continue;
        }
        if (worker.get_id() == current) {
            worker.detach();
        } else {
            worker.join();
        }
    }
    if (current_executor_state == state.get()) {
        return;
    }
    {
        std::unique_lock lock(state->mutex);
        state->stopped.wait(lock, [&state] {
            return state->active_workers == 0U;
        });
    }
    for (;;) {
        Task abandoned;
        {
            std::lock_guard lock(state->mutex);
            if (state->coalesced_head == nullptr) {
                break;
            }
            CoalescedNode* const node = state->coalesced_head;
            state->coalesced_head = node->next;
            if (state->coalesced_head != nullptr) {
                state->coalesced_head->previous = nullptr;
            } else {
                state->coalesced_tail = nullptr;
            }
            node->previous = nullptr;
            node->next = nullptr;
            node->queued = false;
            --state->coalesced_size;
            abandoned = std::move(node->task);
        }
        abandoned.context.reset();
    }
}

RuntimeWorkExecutor::Snapshot RuntimeWorkExecutor::snapshot() const noexcept
{
    const std::shared_ptr<State> state = state_;
    if (state == nullptr) {
        return {};
    }
    std::lock_guard lock(state->mutex);
    return {
        .worker_count = state->configuration.worker_count,
        .queue_capacity = state->configuration.queue_capacity,
        .queued = state->size + state->coalesced_size,
        .executing = state->executing,
        .accepted = state->accepted,
        .completed = state->completed,
        .rejected_full = state->rejected_full,
        .rejected_stopped = state->rejected_stopped,
        .rejected_invalid = state->rejected_invalid,
        .accepting = state->accepting,
        .coalesced_queued = state->coalesced_size,
    };
}

void RuntimeWorkExecutor::run(std::shared_ptr<State> state) noexcept
{
    struct CurrentWorkerScope {
        const void* previous;
        explicit CurrentWorkerScope(const void* active) noexcept
            : previous(current_executor_state)
        {
            current_executor_state = active;
        }
        ~CurrentWorkerScope()
        {
            current_executor_state = previous;
        }
    } worker_scope {state.get()};

    for (;;) {
        Task task;
        {
            std::unique_lock lock(state->mutex);
            state->ready.wait(lock, [&state] {
                return state->stop_requested || state->size != 0U
                    || state->coalesced_head != nullptr;
            });
            if (state->size == 0U && state->coalesced_head == nullptr) {
                if (state->stop_requested) {
                    --state->active_workers;
                    const bool last_worker = state->active_workers == 0U;
                    lock.unlock();
                    if (last_worker) {
                        state->stopped.notify_all();
                    }
                    return;
                }
                continue;
            }
            const bool take_coalesced = state->coalesced_head != nullptr
                && (state->size == 0U || state->coalesced_turn);
            if (take_coalesced) {
                CoalescedNode* const node = state->coalesced_head;
                state->coalesced_head = node->next;
                if (state->coalesced_head != nullptr) {
                    state->coalesced_head->previous = nullptr;
                } else {
                    state->coalesced_tail = nullptr;
                }
                node->previous = nullptr;
                node->next = nullptr;
                node->queued = false;
                --state->coalesced_size;
                state->coalesced_turn = false;
                task = std::move(node->task);
            } else {
                task = std::move(state->entries[state->head]);
                state->entries[state->head] = {};
                state->head = (state->head + 1U) % state->entries.size();
                --state->size;
                if (state->coalesced_head != nullptr) {
                    state->coalesced_turn = true;
                }
            }
            ++state->executing;
        }

        task.function(task.context.get());
        task.context.reset();

        {
            std::lock_guard lock(state->mutex);
            --state->executing;
            ++state->completed;
        }
    }
}

} // namespace robotweax::srt::compat
