#include "test.hpp"
#include "compat/group_registry.hpp"
#include "compat/message_io.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "compat/transport_runtime.hpp"
#include "compat/socket_registry.hpp"
#include "srt/srt.h"

#include <array>
#include <chrono>
#include <string_view>
#include <thread>
#include <vector>

// TSan owns the global new/delete interceptors. Keep the independent allocation
// probe available in ordinary/ASan builds without replacing those interceptors.
#if defined(__SANITIZE_THREAD__)
#define ROBOTWEAX_SRT_ALLOCATION_PROBE_TSAN 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define ROBOTWEAX_SRT_ALLOCATION_PROBE_TSAN 1
#endif
#endif

#if defined(ROBOTWEAX_SRT_ALLOCATION_PROBE_TSAN)
TEST(connection_publication_allocation_probe_requires_non_tsan)
{
    SKIP_UNLESS(
        false, "global allocation probe requires a separate non-TSan build");
}
#else
// Allocation interception belongs only to this isolated test executable.
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <new>
#ifdef _WIN32
#include <malloc.h>
#endif

namespace robotweax::srt::test {
std::atomic<unsigned> runtime_allocations_until_pause {0};
std::atomic<unsigned> runtime_allocations_observed {0};
std::atomic_size_t fail_allocation_minimum {0};
thread_local bool fail_all_allocations_on_thread = false;
bool fail_allocation(std::size_t bytes) noexcept
{
    if (fail_all_allocations_on_thread)
        return true;
    auto minimum = fail_allocation_minimum.load();
    return minimum != 0 && bytes >= minimum && bytes <= minimum + 256
        && fail_allocation_minimum.compare_exchange_strong(minimum, 0);
}
std::atomic_bool runtime_allocation_paused {false};
std::atomic_bool runtime_allocation_released {false};
void pause_runtime_allocation(std::size_t bytes) noexcept
{
    // Match the runtime object plus bounded shared-ownership bookkeeping,
    // without depending on a particular standard library's control-block size.
    if (bytes < sizeof(compat::ConnectionRuntime)
        || bytes > sizeof(compat::ConnectionRuntime) + 256)
        return;
    ++runtime_allocations_observed;
    auto remaining = runtime_allocations_until_pause.load();
    while (remaining != 0
        && !runtime_allocations_until_pause.compare_exchange_weak(
            remaining, remaining - 1)) {
    }
    if (remaining != 1)
        return;
    runtime_allocation_paused = true;
    while (!runtime_allocation_released.load())
        runtime_allocation_released.wait(false);
}
}

void* operator new(std::size_t size)
{
    if (robotweax::srt::test::fail_allocation(size))
        throw std::bad_alloc {};
    if (auto* memory = std::malloc(size == 0 ? 1 : size)) {
        robotweax::srt::test::pause_runtime_allocation(size);
        return memory;
    }
    throw std::bad_alloc {};
}
void* operator new[](std::size_t size)
{
    return ::operator new(size);
}
void operator delete(void* memory) noexcept
{
    std::free(memory);
}
void operator delete[](void* memory) noexcept
{
    std::free(memory);
}
void operator delete(void* memory, std::size_t) noexcept
{
    std::free(memory);
}
void operator delete[](void* memory, std::size_t) noexcept
{
    std::free(memory);
}

void* operator new(std::size_t size, std::align_val_t alignment)
{
    if (robotweax::srt::test::fail_allocation(size))
        throw std::bad_alloc {};
    void* memory = nullptr;
#ifdef _WIN32
    memory = _aligned_malloc(
        size == 0 ? 1 : size, static_cast<std::size_t>(alignment));
    if (memory == nullptr)
        throw std::bad_alloc {};
#else
    if (posix_memalign(
            &memory, static_cast<std::size_t>(alignment), size == 0 ? 1 : size)
        != 0)
        throw std::bad_alloc {};
#endif
    robotweax::srt::test::pause_runtime_allocation(size);
    return memory;
}
void* operator new[](std::size_t size, std::align_val_t alignment)
{
    return ::operator new(size, alignment);
}
void operator delete(void* memory, std::align_val_t) noexcept
{
#ifdef _WIN32
    _aligned_free(memory);
#else
    std::free(memory);
#endif
}
void operator delete[](void* memory, std::align_val_t alignment) noexcept
{
    ::operator delete(memory, alignment);
}
void operator delete(
    void* memory, std::size_t, std::align_val_t alignment) noexcept
{
    ::operator delete(memory, alignment);
}
void operator delete[](
    void* memory, std::size_t, std::align_val_t alignment) noexcept
{
    ::operator delete(memory, alignment);
}

// Runtime buffers also use nothrow allocation. Route every standard form
// through the same allocator so ASan sees matching allocation/deallocation.
void* operator new(std::size_t size, const std::nothrow_t&) noexcept
{
    try {
        return ::operator new(size);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept
{
    try {
        return ::operator new[](size);
    } catch (...) {
        return nullptr;
    }
}
void operator delete(void* memory, const std::nothrow_t&) noexcept
{
    ::operator delete(memory);
}
void operator delete[](void* memory, const std::nothrow_t&) noexcept
{
    ::operator delete[](memory);
}
void* operator new(std::size_t size, std::align_val_t alignment,
    const std::nothrow_t&) noexcept
{
    try {
        return ::operator new(size, alignment);
    } catch (...) {
        return nullptr;
    }
}
void* operator new[](std::size_t size, std::align_val_t alignment,
    const std::nothrow_t&) noexcept
{
    try {
        return ::operator new[](size, alignment);
    } catch (...) {
        return nullptr;
    }
}
void operator delete(
    void* memory, std::align_val_t alignment, const std::nothrow_t&) noexcept
{
    ::operator delete(memory, alignment);
}
void operator delete[](
    void* memory, std::align_val_t alignment, const std::nothrow_t&) noexcept
{
    ::operator delete[](memory, alignment);
}

namespace {
using namespace robotweax::srt;
using namespace robotweax::srt::compat;
using namespace std::chrono_literals;
struct Sockets {
    SRTSOCKET listener = srt_create_socket();
    SRTSOCKET caller = srt_create_socket();
    SRTSOCKET accepted = SRT_INVALID_SOCK;
    ~Sockets()
    {
        srt_close(accepted);
        srt_close(caller);
        srt_close(listener);
        srt_cleanup();
    }
};
struct ReleaseAllocation {
    ~ReleaseAllocation()
    {
        release();
    }
    void release()
    {
        test::runtime_allocations_until_pause = 0;
        test::fail_allocation_minimum = 0;
        test::runtime_allocation_released = true;
        test::runtime_allocation_released.notify_all();
    }
};
void publication_waits_for_runtime(unsigned allocation)
{
    REQUIRE_EQ(srt_startup(), 0);
    // Callback context outlives socket cleanup, including assertion failure.
    std::atomic<SRTSOCKET> incoming {SRT_INVALID_SOCK};
    Sockets sockets;
    // Release the paused allocation before socket cleanup on failure.
    ReleaseAllocation release;
    REQUIRE_EQ(srt_listen_callback(
                   sockets.listener,
                   [](void* context, SRTSOCKET socket, int, const sockaddr*,
                       const char*) -> int {
                       static_cast<std::atomic<SRTSOCKET>*>(context)->store(
                           socket);
                       return 0;
                   },
                   &incoming),
        0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(sockets.listener, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    int size = sizeof(address);
    REQUIRE_EQ(srt_getsockname(sockets.listener,
                   reinterpret_cast<sockaddr*>(&address), &size),
        0);
    REQUIRE_EQ(srt_listen(sockets.listener, 1), 0);
    const bool synchronous = false;
    REQUIRE_EQ(srt_setsockflag(sockets.caller, SRTO_RCVSYN, &synchronous,
                   sizeof(synchronous)),
        0);
    const int timeout = 2000;
    REQUIRE_EQ(srt_setsockflag(
                   sockets.caller, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   sockets.listener, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
        0);
    test::runtime_allocation_released = false;
    test::runtime_allocation_paused = false;
    test::runtime_allocations_until_pause = allocation;
    REQUIRE_EQ(srt_connect(sockets.caller,
                   reinterpret_cast<sockaddr*>(&address), sizeof(address)),
        0);
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!test::runtime_allocation_paused
        && std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    REQUIRE(test::runtime_allocation_paused.load());
    const auto accepted_id = incoming.load();
    REQUIRE(accepted_id != SRT_INVALID_SOCK);
    const auto paused_id = allocation == 1 ? accepted_id : sockets.caller;
    const auto paused = SocketRegistry::instance().find(paused_id);
    REQUIRE(paused);
    {
        std::lock_guard lock(paused->mutex);
        // Verify that this allocation gate hit the intended setup boundary.
        REQUIRE(paused->runtime == nullptr);
        REQUIRE(paused->peer_protocol_socket_id != 0);
    }
    REQUIRE_EQ(srt_getsockstate(paused_id), SRTS_CONNECTING);
    if (allocation == 2) {
        const auto listener_peer = SocketRegistry::instance().find(accepted_id);
        REQUIRE(listener_peer);
        std::lock_guard lock(listener_peer->mutex);
        REQUIRE(listener_peer->runtime != nullptr);
    }
    release.release();
    const auto connected_deadline = std::chrono::steady_clock::now() + 2s;
    while (srt_getsockstate(sockets.caller) == SRTS_CONNECTING
        && std::chrono::steady_clock::now() < connected_deadline)
        std::this_thread::yield();
    REQUIRE_EQ(srt_getsockstate(sockets.caller), SRTS_CONNECTED);
    const auto caller = SocketRegistry::instance().find(sockets.caller);
    REQUIRE(caller);
    {
        std::lock_guard lock(caller->mutex);
        REQUIRE(caller->runtime != nullptr);
    }
    sockets.accepted = srt_accept(sockets.listener, nullptr, nullptr);
    REQUIRE_EQ(sockets.accepted, accepted_id);
    REQUIRE_EQ(srt_sendmsg(sockets.caller, "ready", 5, -1, 1), 5);
    std::array<char, SRT_LIVE_MAX_PLSIZE> received {};
    REQUIRE_EQ(
        srt_recvmsg(sockets.accepted, received.data(), received.size()), 5);
    REQUIRE_EQ(std::string_view(received.data(), 5), "ready");
}
}
TEST(connection_listener_stays_connecting_until_runtime_is_attached)
{
    publication_waits_for_runtime(1);
}
TEST(connection_async_caller_stays_connecting_until_runtime_is_attached)
{
    publication_waits_for_runtime(2);
}
TEST(connection_full_backlog_rejects_before_callback_and_runtime_allocation)
{
    REQUIRE_EQ(srt_startup(), 0);
    std::atomic<unsigned> calls {0};
    struct Cleanup {
        std::vector<SRTSOCKET> sockets;
        ~Cleanup()
        {
            for (const auto socket : sockets)
                srt_close(socket);
            srt_cleanup();
        }
        SRTSOCKET keep(SRTSOCKET socket)
        {
            REQUIRE(socket != SRT_INVALID_SOCK);
            sockets.push_back(socket);
            return socket;
        }
    } cleanup;
    const auto listener = cleanup.keep(srt_create_socket());
    REQUIRE_EQ(srt_listen_callback(
                   listener,
                   [](void* opaque, SRTSOCKET, int, const sockaddr*,
                       const char*) -> int {
                       ++*static_cast<std::atomic<unsigned>*>(opaque);
                       return 0;
                   },
                   &calls),
        0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    int length = sizeof(address);
    REQUIRE_EQ(srt_getsockname(
                   listener, reinterpret_cast<sockaddr*>(&address), &length),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    const auto first = cleanup.keep(srt_create_socket());
    REQUIRE_EQ(srt_connect(first, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    const auto record = SocketRegistry::instance().find(listener);
    REQUIRE(record);
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    while (record->pending_accepts.load() != 1
        && std::chrono::steady_clock::now() < deadline)
        std::this_thread::yield();
    REQUIRE_EQ(record->pending_accepts.load(), 1U);
    const auto baseline = SocketRegistry::instance().size();
    const auto allocations = test::runtime_allocations_observed.load();
    REQUIRE_EQ(calls.load(), 1U);
    for (int attempt = 0; attempt < 3; ++attempt) {
        const auto caller = cleanup.keep(srt_create_socket());
        const int timeout = 150;
        REQUIRE_EQ(
            srt_setsockflag(caller, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(srt_connect(caller, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOSERVER);
        REQUIRE_EQ(srt_getrejectreason(caller), SRT_REJ_TIMEOUT);
        REQUIRE_EQ(calls.load(), 1U);
        REQUIRE_EQ(test::runtime_allocations_observed.load(), allocations);
        REQUIRE_EQ(record->pending_accepts.load(), 1U);
        REQUIRE_EQ(SocketRegistry::instance().size(), baseline + 1U);
        REQUIRE_EQ(srt_close(caller), 0);
    }
    cleanup.keep(srt_accept(listener, nullptr, nullptr));
    REQUIRE_EQ(record->pending_accepts.load(), 0U);
    const auto next = cleanup.keep(srt_create_socket());
    REQUIRE_EQ(srt_connect(next, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    cleanup.keep(srt_accept(listener, nullptr, nullptr));
    REQUIRE_EQ(calls.load(), 2U);
}
namespace {
void listener_recovers_after_allocation_failure(bool setup_inbox)
{
    REQUIRE_EQ(srt_startup(), 0);
    struct Observation {
        std::atomic<unsigned> calls {0};
        bool fail_setup_inbox = false;
    } observation;
    observation.fail_setup_inbox = setup_inbox;
    Sockets sockets;
    ReleaseAllocation reset;
    REQUIRE_EQ(srt_listen_callback(
                   sockets.listener,
                   [](void* opaque, SRTSOCKET, int, const sockaddr*,
                       const char*) -> int {
                       auto& observed = *static_cast<Observation*>(opaque);
                       if (observed.calls.fetch_add(1) == 0
                           && observed.fail_setup_inbox)
                           test::fail_allocation_minimum =
                               sizeof(DatagramInbox);
                       return 0;
                   },
                   &observation),
        0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(sockets.listener, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    int length = sizeof(address);
    REQUIRE_EQ(srt_getsockname(sockets.listener,
                   reinterpret_cast<sockaddr*>(&address), &length),
        0);
    REQUIRE_EQ(srt_listen(sockets.listener, 1), 0);
    // Finish this attempt before the caller's 250 ms automatic retry.
    const int timeout = 100;
    REQUIRE_EQ(srt_setsockflag(
                   sockets.caller, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
        0);
    if (!setup_inbox)
        test::fail_allocation_minimum = sizeof(ConnectionRuntime);
    REQUIRE_EQ(srt_connect(sockets.caller,
                   reinterpret_cast<sockaddr*>(&address), sizeof(address)),
        SRT_ERROR);
    REQUIRE_EQ(test::fail_allocation_minimum.load(), 0U);
    REQUIRE_EQ(observation.calls.load(), 1U);
    REQUIRE_EQ(srt_close(sockets.caller), 0);
    sockets.caller = srt_create_socket();
    REQUIRE(sockets.caller != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_connect(sockets.caller,
                   reinterpret_cast<sockaddr*>(&address), sizeof(address)),
        0);
    sockets.accepted = srt_accept(sockets.listener, nullptr, nullptr);
    REQUIRE(sockets.accepted != SRT_INVALID_SOCK);
    REQUIRE_EQ(observation.calls.load(), 2U);
}
}
TEST(
    connection_listener_releases_accept_reservation_after_inbox_allocation_failure)
{
    listener_recovers_after_allocation_failure(true);
}
TEST(
    connection_listener_releases_accept_reservation_after_runtime_allocation_failure)
{
    listener_recovers_after_allocation_failure(false);
}

TEST(backup_recheck_survives_allocation_failure_without_terminating)
{
    REQUIRE_EQ(srt_startup(), 0);
    // Warm the scheduler and work executor before injecting OOM on this thread.
    REQUIRE(acquire_runtime_scheduler() != nullptr);
    REQUIRE(acquire_runtime_work_executor() != nullptr);

    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, IpEndpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BACKUP);
    REQUIRE(group != SRT_INVALID_SOCK);
    struct Cleanup {
        SRTSOCKET group;
        ~Cleanup()
        {
            test::fail_all_allocations_on_thread = false;
            (void)srt_close(group);
            (void)srt_cleanup();
        }
    } cleanup {group};

    const auto group_record = GroupRegistry::instance().find(group);
    REQUIRE(group_record != nullptr);
    const SequenceNumber initial {group_record->initial_sequence};
    std::atomic<std::uint64_t> now_us {1'000U};

    // Attach 18 members (> GroupIoSnapshotBuffer::inline_capacity == 16) so
    // both recheck_backup_group's overflow snapshot and schedule_backup_recheck
    // exercise their noexcept OOM boundaries.
    for (unsigned index = 0; index < 18U; ++index) {
        const SRTSOCKET member = srt_create_socket();
        REQUIRE(member != SRT_INVALID_SOCK);
        const auto socket = SocketRegistry::instance().find(member);
        REQUIRE(socket != nullptr);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .group = group_record,
                .peer = IpEndpoint::loopback(
                    static_cast<std::uint16_t>(10'000 + index)),
                .local_socket_id = static_cast<std::uint32_t>(member),
                .peer_socket_id = 800U + index,
                .initial_sequence = initial,
                .flow_window_packets = 256,
                .options = socket->native_options,
                .negotiated_options =
                    {
                        .peer_receive_delay_milliseconds = 20,
                    },
                .origin = ConnectionRuntime::Clock::now(),
                .now_function =
                    [](void* ctx) noexcept {
                        return static_cast<std::atomic<std::uint64_t>*>(ctx)
                            ->load(std::memory_order_relaxed);
                    },
                .now_context = &now_us,
            });
        sockaddr_storage peer_addr {};
        peer_addr.ss_family = AF_INET;
        std::uint64_t group_gen = 0;
        std::uint64_t member_gen = 0;
        const auto weight = static_cast<std::uint16_t>(100U - index);
        REQUIRE(GroupRegistry::instance().add_member(
            group, member, peer_addr, weight, -1, group_gen, member_gen));
        GroupRegistry::instance().update_member(
            group, group_gen, member, member_gen, SRTS_CONNECTED, SRT_SUCCESS);
        GroupRegistry::instance().mark_opened(group, group_gen);
        std::lock_guard lock(socket->mutex);
        socket->channel = channel;
        socket->runtime = runtime;
        socket->state = SRTS_CONNECTED;
        socket->group_id = group;
        socket->group_generation = group_gen;
        socket->member_generation = member_gen;
        socket->group_type = SRT_GTYPE_BACKUP;
        socket->group_weight = weight;
    }

    // Send one message normally so the active member has an unacknowledged
    // packet, then cancel the initial scheduled flag to test OOM re-scheduling.
    constexpr char payload[] = "oom probe";
    REQUIRE_EQ(srt_send(group, payload, static_cast<int>(sizeof(payload))),
        static_cast<int>(sizeof(payload)));
    {
        std::lock_guard lock(group_record->mutex);
        group_record->backup_recheck_scheduled = false;
    }

    // 1. recheck_backup_group(>16 members) under OOM must not std::terminate().
    test::fail_all_allocations_on_thread = true;
    recheck_backup_group(group_record);
    test::fail_all_allocations_on_thread = false;
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(!group_record->backup_recheck_scheduled);
    }

    // 2. recheck_backup_group with 2 members reaches schedule_backup_recheck;
    // fail BackupRecheckContext allocation and verify backup_recheck_scheduled
    // resets cleanly to false instead of terminating or sticking true.
    {
        std::lock_guard lock(group_record->mutex);
        while (group_record->members.size() > 2U) {
            group_record->members.pop_back();
        }
    }
    test::fail_all_allocations_on_thread = true;
    recheck_backup_group(group_record);
    test::fail_all_allocations_on_thread = false;
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(!group_record->backup_recheck_scheduled);
    }
}
#endif
