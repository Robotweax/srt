#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <list>

namespace robotweax::srt::compat {

// A bounded, direct-handoff pool. Admission fails when every worker is busy;
// handshake callbacks never queue behind other callbacks. Workers remain until shutdown
// so application TLS destruction cannot escape the live-thread bound.
class ConnectCallbackExecutor {
public:
    struct Task {
        void (*function)(void*, int) noexcept = nullptr;
        std::shared_ptr<void> context;
        int error_code = 0;
    };
    struct Snapshot {
        std::size_t workers = 0;
        std::size_t idle = 0;
        std::uint64_t created = 0;
        std::uint64_t reused = 0;
        std::uint64_t completed = 0;
        bool stopping = false;
    };

    explicit ConnectCallbackExecutor(std::size_t maximum_workers);
    ~ConnectCallbackExecutor();
    ConnectCallbackExecutor(const ConnectCallbackExecutor&) = delete;
    ConnectCallbackExecutor& operator=(const ConnectCallbackExecutor&) = delete;

    [[nodiscard]] bool submit(Task task) noexcept;
    // Reserve delivery storage at connection setup. Terminal notifications
    // may then wait for a worker without blocking the protocol thread.
    void prepare_deferred();
    void submit_deferred(std::list<Task>& prepared) noexcept;
    // Retire admission without waiting for application TLS destructors.
    // The owner must subsequently stop/join outside runtime lifecycle locks.
    void request_stop() noexcept;
    void stop() noexcept;
    [[nodiscard]] Snapshot snapshot() const noexcept;

private:
    struct Worker;
    struct State;
    bool submit_locked(Task task) noexcept;
    bool start_worker_locked(Task task) noexcept;
    static void run(
        std::shared_ptr<State> state, std::shared_ptr<Worker> worker) noexcept;
    std::shared_ptr<State> state_;
};

class ConnectionBreakCallback {
public:
    explicit ConnectionBreakCallback(ConnectCallbackExecutor::Task callback,
        void (*after_complete)(std::uint32_t) noexcept = nullptr,
        std::uint32_t socket_handle = 0);
    // Serialized by the connection mutex. Called once when the published
    // connection breaks, or at publication if it already broke.
    void notify() noexcept;
    void notify_with_error(int error_code) noexcept;
    // Cancel a queued invocation and report whether user code is still running.
    [[nodiscard]] bool cancel() noexcept;
    // External close joins running user code without holding the socket lock.
    void cancel_and_wait() noexcept;
    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] bool running_on_current_thread() const noexcept;

private:
    struct Invocation;
    std::shared_ptr<Invocation> invocation_;
    std::shared_ptr<ConnectCallbackExecutor> executor_;
    std::list<ConnectCallbackExecutor::Task> prepared_;
};

void prepare_connect_callback_executor() noexcept;
[[nodiscard]] std::shared_ptr<ConnectCallbackExecutor>
acquire_connect_callback_executor() noexcept;
[[nodiscard]] std::shared_ptr<ConnectCallbackExecutor>
retire_connect_callback_executor() noexcept;

} // namespace robotweax::srt::compat
