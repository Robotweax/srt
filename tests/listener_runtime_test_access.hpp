// SPDX-License-Identifier: MIT
#pragma once

#include "compat/connection.hpp"
#include "compat/error_state.hpp"
#include "compat/listener_connection_setup_sources.hpp"
#include "compat/listener_handshake_sources.hpp"
#include "test.hpp"

#include <chrono>
#include <cstddef>
#include <memory>
#include <mutex>
#include <thread>

namespace robotweax::srt::compat {

// Drive the production post-cookie boundary and consume its real actor results
// explicitly, so admission budgets and ordering races can be tested
// deterministically.
struct ListenerRuntimeTestAccess {
    static std::size_t accept_capacity(ListenerRuntime& runtime)
    {
        return runtime.accepts_.snapshot().capacity;
    }

    static bool pause_results(ListenerRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        if (runtime.result_work_active_ || runtime.result_work_scheduled_
            || !runtime.active_setups_.empty())
            return false;
        runtime.result_work_scheduled_ = true;
        return true;
    }

    static bool pause_results_with_active_setups(ListenerRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        if (runtime.result_work_active_ || runtime.result_work_scheduled_)
            return false;
        runtime.result_work_scheduled_ = true;
        return true;
    }

    static void resume_results(ListenerRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        runtime.result_work_scheduled_ = false;
        runtime.result_work_pending_ = false;
    }

    static void kick_results(ListenerRuntime& runtime)
    {
        {
            std::lock_guard lock(runtime.mutex_);
            runtime.result_work_scheduled_ = false;
        }
        runtime.request_result_work();
    }

    static SRTSOCKET admit(ListenerRuntime& runtime,
        const std::shared_ptr<SocketRecord>& listener,
        const ListenerHandshakeAdmission& admission,
        std::chrono::steady_clock::time_point time)
    {
        return runtime.start_admitted_socket(listener, admission, time);
    }

    static auto actor(ListenerRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.active_setups_.empty()
            ? std::shared_ptr<ListenerConnectionSetupActor> {}
            : runtime.active_setups_.front().actor;
    }

    static auto handshake_actor(ListenerRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.handshake_actor_;
    }

    static std::size_t active_setup_count(ListenerRuntime& runtime)
    {
        std::lock_guard lock(runtime.mutex_);
        return runtime.active_setups_.size();
    }

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    static void set_front_unauthenticated_bytes_sent(
        ListenerRuntime& runtime, std::size_t bytes)
    {
        while (!pause_results_with_active_setups(runtime)) {
            std::this_thread::yield();
        }
        runtime.set_front_unauthenticated_bytes_sent_for_testing(bytes);
        kick_results(runtime);
    }
#endif

    static SRT_ERRNO complete(ListenerRuntime& runtime,
        const ListenerConnectionSetupActorResult& result)
    {
        auto context = [&] {
            std::lock_guard lock(runtime.mutex_);
            return runtime.active_setups_.empty()
                ? std::shared_ptr<ListenerRuntime::SetupContext> {}
                : runtime.active_setups_.front().context;
        }();
        REQUIRE(context);
        clear_last_error();
        (void)runtime.process_setup_result(context, result);
        return static_cast<SRT_ERRNO>(last_error().code);
    }

    static void close_accepts(ListenerRuntime& runtime)
    {
        runtime.accepts_.close();
    }
};

} // namespace robotweax::srt::compat
