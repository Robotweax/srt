#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/connect_callback_executor.hpp"
#include "compat/thread_name.hpp"
#include "compat/process_owned.hpp"

#include "compat/error_state.hpp"
#include "compat/socket_registry.hpp"

#include <condition_variable>
#include <list>
#include <mutex>
#include <thread>
#include <stdexcept>
#include <utility>

namespace robotweax::srt::compat {

struct ConnectCallbackExecutor::Worker {
    Task task;
    std::thread thread;
    ::robotweax::srt::compat::lks::ConditionVariable ready;
    bool idle = false;
    bool joining = false;
};

struct ConnectCallbackExecutor::State {
    explicit State(std::size_t limit)
        : maximum_workers(limit)
    {
    }
    const std::size_t maximum_workers;
    ::robotweax::srt::compat::lks::Mutex<> mutex;
    std::list<std::shared_ptr<Worker>> workers;
    std::list<Task> pending;
    std::size_t idle = 0;
    std::uint64_t created = 0;
    std::uint64_t reused = 0;
    std::uint64_t completed = 0;
    bool stopping = false;
};

ConnectCallbackExecutor::ConnectCallbackExecutor(std::size_t maximum_workers)
    : state_(std::make_shared<State>(maximum_workers))
{
}

ConnectCallbackExecutor::~ConnectCallbackExecutor()
{
    stop();
}

bool ConnectCallbackExecutor::submit(Task task) noexcept
{
    if (task.function == nullptr || task.context == nullptr)
        return false;
    const auto state = state_;
    std::lock_guard lock(state->mutex);
    return submit_locked(std::move(task));
}

bool ConnectCallbackExecutor::submit_locked(Task task) noexcept
{
    const auto& state = state_;
    if (state->stopping)
        return false;
    for (const auto& worker : state->workers) {
        if (!worker->idle)
            continue;
        worker->idle = false;
        --state->idle;
        worker->task = std::move(task);
        ++state->reused;
        worker->ready.notify_one();
        return true;
    }
    if (state->workers.size() >= state->maximum_workers)
        return false;
    return start_worker_locked(std::move(task));
}

bool ConnectCallbackExecutor::start_worker_locked(Task task) noexcept
{
    const auto& state = state_;
    try {
        auto worker = std::make_shared<Worker>();
        worker->task = task;
        state->workers.push_back(worker);
        try {
            worker->thread = std::thread([state, worker] {
                run(state, worker);
            });
        } catch (...) {
            state->workers.pop_back();
            return false;
        }
        ++state->created;
        return true;
    } catch (...) {
        return false;
    }
}

void ConnectCallbackExecutor::prepare_deferred()
{
    std::lock_guard lock(state_->mutex);
    if (state_->stopping
        || (state_->workers.empty() && !start_worker_locked({})))
        throw std::runtime_error("callback worker unavailable");
}

void ConnectCallbackExecutor::submit_deferred(
    std::list<Task>& prepared) noexcept
{
    std::lock_guard lock(state_->mutex);
    if (!prepared.empty() && !submit_locked(prepared.front())
        && !state_->stopping)
        state_->pending.splice(state_->pending.end(), prepared);
    prepared.clear();
}

void ConnectCallbackExecutor::run(
    std::shared_ptr<State> state, std::shared_ptr<Worker> worker) noexcept
{
    name_current_thread("rwx-callback");
    mark_runtime_cleanup_worker_thread();
    std::unique_lock lock(state->mutex);
    for (;;) {
        Task task = std::move(worker->task);
        worker->task = {};
        lock.unlock();
        // A reused worker must not expose a previous callback's SRT error.
        const bool ran = task.function != nullptr;
        if (ran) {
            clear_last_error();
            task.function(task.context.get(), task.error_code);
            task.context.reset();
        }
        lock.lock();
        if (ran)
            ++state->completed;
        if (!state->pending.empty()) {
            worker->task = std::move(state->pending.front());
            state->pending.pop_front();
            continue;
        }
        if (state->stopping)
            break;
        worker->idle = true;
        ++state->idle;
        worker->ready.wait(lock, [&] {
            return state->stopping || worker->task.function != nullptr;
        });
        if (worker->idle) {
            worker->idle = false;
            --state->idle;
        }
        // A handoff already accepted before stop must still run.
        if (worker->task.function == nullptr)
            break;
    }
    if (!worker->joining) {
        // Match the existing callback-worker self-retirement. Never join a
        // retiring thread on the protocol shard or under this mutex: user
        // thread-local destructors can invoke SRT again.
        worker->thread.detach();
        state->workers.remove(worker);
    }
}

void ConnectCallbackExecutor::request_stop() noexcept
{
    const auto state = state_;
    std::lock_guard lock(state->mutex);
    state->stopping = true;
    for (const auto& worker : state->workers) {
        // Keep ownership until stop() joins, including TLS destruction.
        worker->joining = true;
        worker->ready.notify_one();
    }
}

void ConnectCallbackExecutor::stop() noexcept
{
    request_stop();
    const auto state = state_;
    std::list<std::shared_ptr<Worker>> workers;
    {
        std::lock_guard lock(state->mutex);
        workers.swap(state->workers);
    }
    for (const auto& worker : workers) {
        if (worker->thread.get_id() == std::this_thread::get_id()) {
            worker->thread.detach();
        } else if (worker->thread.joinable()) {
            worker->thread.join();
        }
    }
}

ConnectCallbackExecutor::Snapshot
ConnectCallbackExecutor::snapshot() const noexcept
{
    std::lock_guard lock(state_->mutex);
    return {state_->workers.size(), state_->idle, state_->created,
        state_->reused, state_->completed, state_->stopping};
}

struct ConnectionBreakCallback::Invocation {
    explicit Invocation(ConnectCallbackExecutor::Task value,
        void (*after)(std::uint32_t) noexcept, std::uint32_t handle)
        : callback(std::move(value))
        , after_complete(after)
        , socket_handle(handle)
    {
    }
    ConnectCallbackExecutor::Task callback;
    void (*after_complete)(std::uint32_t) noexcept = nullptr;
    std::uint32_t socket_handle = 0;
    lks::Mutex<> mutex;
    lks::ConditionVariable completed;
    std::thread::id thread;
    bool cancelled = false;

    static void run(void* context, int) noexcept
    {
        auto& self = *static_cast<Invocation*>(context);
        int error = 0;
        {
            std::lock_guard lock(self.mutex);
            if (self.cancelled)
                return;
            self.thread = std::this_thread::get_id();
            error = self.callback.error_code;
        }
        self.callback.function(self.callback.context.get(), error);
        {
            std::lock_guard lock(self.mutex);
            self.thread = {};
        }
        self.completed.notify_all();
        if (self.after_complete != nullptr)
            self.after_complete(self.socket_handle);
    }
};

ConnectionBreakCallback::ConnectionBreakCallback(
    ConnectCallbackExecutor::Task callback,
    void (*after_complete)(std::uint32_t) noexcept, std::uint32_t socket_handle)
    : invocation_(std::make_shared<Invocation>(
          std::move(callback), after_complete, socket_handle))
    , executor_(acquire_connect_callback_executor())
{
    if (!executor_)
        throw std::runtime_error("callback executor unavailable");
    prepared_.push_back({Invocation::run, invocation_, 0});
    executor_->prepare_deferred();
}

void ConnectionBreakCallback::notify() noexcept
{
    executor_->submit_deferred(prepared_);
}

void ConnectionBreakCallback::notify_with_error(int error_code) noexcept
{
    {
        std::lock_guard lock(invocation_->mutex);
        invocation_->callback.error_code = error_code;
    }
    executor_->submit_deferred(prepared_);
}

bool ConnectionBreakCallback::cancel() noexcept
{
    std::lock_guard lock(invocation_->mutex);
    invocation_->cancelled = true;
    return invocation_->thread != std::thread::id {};
}

bool ConnectionBreakCallback::running() const noexcept
{
    std::lock_guard lock(invocation_->mutex);
    return invocation_->thread != std::thread::id {};
}

void ConnectionBreakCallback::cancel_and_wait() noexcept
{
    std::unique_lock lock(invocation_->mutex);
    invocation_->cancelled = true;
    if (invocation_->thread != std::this_thread::get_id())
        invocation_->completed.wait(lock, [this] {
            return invocation_->thread == std::thread::id {};
        });
}

bool ConnectionBreakCallback::running_on_current_thread() const noexcept
{
    std::lock_guard lock(invocation_->mutex);
    return invocation_->thread == std::this_thread::get_id();
}

namespace {
class Service {
public:
    void retire_at_exit() noexcept
    {
        const auto executor = retire();
        if (executor)
            executor->stop();
    }
    std::shared_ptr<ConnectCallbackExecutor> acquire() noexcept
    {
        std::lock_guard lock(mutex_);
        if (!executor_) {
            if (process_state_retiring())
                return {};
            try {
                executor_ = std::make_shared<ConnectCallbackExecutor>(64);
            } catch (...) {
                return {};
            }
        }
        return executor_;
    }
    std::shared_ptr<ConnectCallbackExecutor> retire() noexcept
    {
        std::lock_guard lock(mutex_);
        auto executor = std::move(executor_);
        if (executor)
            executor->request_stop();
        return executor;
    }

private:
    ::robotweax::srt::compat::lks::Mutex<> mutex_;
    std::shared_ptr<ConnectCallbackExecutor> executor_;
};
Service& service() noexcept
{
    return ProcessOwned<Service>::get();
}
} // namespace

void prepare_connect_callback_executor() noexcept
{
    (void)service();
}
std::shared_ptr<ConnectCallbackExecutor>
acquire_connect_callback_executor() noexcept
{
    return service().acquire();
}
std::shared_ptr<ConnectCallbackExecutor>
retire_connect_callback_executor() noexcept
{
    return service().retire();
}

} // namespace robotweax::srt::compat
