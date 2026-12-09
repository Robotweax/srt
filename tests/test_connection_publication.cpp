#include "test.hpp"
#include "compat/connection.hpp"
#include "compat/connect_handshake_operation.hpp"
#include "compat/group_registry.hpp"
#include "compat/group_io_snapshot_buffer.hpp"
#include "compat/group_send_coordinator.hpp"
#include "compat/message_io.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "compat/transport_runtime.hpp"
#include "compat/socket_registry.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
#include "compat/hybrid/hybrid_setup.hpp"
#endif
#include "robotweax/srt/handshake.hpp"
#include "srt/srt.h"

#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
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
TEST(connection_callback_failed_registration_preserves_the_previous_hook)
{
    REQUIRE_EQ(srt_startup(), 0);
    Sockets sockets;
    struct PendingSetup final : ConnectHandshakeOperation {
        void close() noexcept override { }
        void wait() noexcept override { }
        [[nodiscard]] bool running_on_current_thread() const noexcept override
        {
            return false;
        }
    };
    const auto record = SocketRegistry::instance().find(sockets.caller);
    REQUIRE(record);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_CONNECTING;
        record->connect_handshake_operation = std::make_shared<PendingSetup>();
    }
    const auto original = +[](void*, SRTSOCKET, int, const sockaddr*, int) { };
    const auto replacement =
        +[](void*, SRTSOCKET, int, const sockaddr*, int) { };
    int original_context = 0;
    int replacement_context = 0;
    REQUIRE_EQ(
        srt_connect_callback(sockets.caller, original, &original_context), 0);
    std::shared_ptr<ConnectionBreakCallback> original_invocation;
    {
        std::lock_guard lock(record->mutex);
        original_invocation = record->break_callback;
    }
    REQUIRE(original_invocation);
    test::fail_all_allocations_on_thread = true;
    const int result =
        srt_connect_callback(sockets.caller, replacement, &replacement_context);
    test::fail_all_allocations_on_thread = false;
    REQUIRE_EQ(result, SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ENOBUF);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE_EQ(record->connect_callback, original);
        REQUIRE_EQ(record->connect_callback_opaque, &original_context);
        REQUIRE_EQ(record->break_callback, original_invocation);
    }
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

TEST(coordinated_group_send_reports_encoder_allocation_failure_and_can_retry)
{
    const auto channel = std::make_shared<DatagramChannel>();
    const auto origin = GroupSendCoordinator::Clock::now();
    const SequenceNumber first {71};
    auto group = std::make_shared<GroupRecord>();
    group->handle = group_handle_mask | 101;
    group->category = GroupCategory::dispatch;
    group->dispatch = std::make_unique<DispatchGroupState>();
    group->dispatch->sender = true;
    group->timestamp_origin = origin;
    group->opened = true;
    group->send_timeout_milliseconds = 100;
    const auto coordinator = GroupSendCoordinator::create_for_testing(
        {.source = {.channel = channel,
             .destination = {.address = {239, 255, 1, 1}, .port = 6000},
             .group_id = static_cast<std::uint32_t>(group->handle),
             .generation = 1,
             .initial_sequence = first,
             .capacity = 2,
             .wire_bytes_per_second = 1'000'000},
            .timestamp_origin = origin});
    REQUIRE(coordinator);
    group->dispatch->coordinator = coordinator;
    auto runtime = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.channel = channel,
            .peer = IpEndpoint::loopback(6001),
            .peer_socket_id = 1,
            .initial_sequence = first,
            .origin = origin});
    REQUIRE(coordinator->add_member(runtime));

    for (const bool blocking : {false, true}) {
        group->send_synchronous = blocking;
        test::fail_allocation_minimum = sizeof(GroupPacketEncoder::Packet);
        const auto result = send_group_message(group, "x", 1, nullptr);
        const auto error = srt_getlasterror(nullptr);
        REQUIRE_EQ(test::fail_allocation_minimum.exchange(0), 0U);
        REQUIRE_EQ(result, SRT_ERROR);
        REQUIRE_EQ(error, SRT_ENOBUF);
        REQUIRE_EQ(coordinator->snapshot().next_sequence, first);
        REQUIRE(coordinator->snapshot().writable);
    }
    REQUIRE_EQ(send_group_message(group, "x", 1, nullptr), 1);
    REQUIRE_EQ(coordinator->snapshot().next_sequence, first.next());
}

TEST(group_io_snapshot_constructs_and_moves_without_allocating)
{
    using Buffer = GroupIoSnapshotBuffer<int>;
    Buffer spilled;
    for (std::size_t index = 0; index <= Buffer::inline_capacity; ++index)
        spilled.push_back(42);

    test::fail_all_allocations_on_thread = true;
    Buffer local;
    local.push_back(7);
    Buffer moved(std::move(spilled));
    local = std::move(moved);
    test::fail_all_allocations_on_thread = false;

    REQUIRE(spilled.empty());
    REQUIRE(moved.empty());
    REQUIRE_EQ(local.size(), Buffer::inline_capacity + 1U);
    REQUIRE_EQ(local.view().back(), 42);
}

TEST(backup_recheck_survives_allocation_failure_without_terminating)
{
    using namespace std::chrono_literals;

    const auto phase = [](const char* description) {
        std::fprintf(stderr, "[backup recheck] %s\n", description);
        std::fflush(stderr);
    };
    phase("start scheduler and work executor");
    REQUIRE_EQ(srt_startup(), 0);
    // Warm the scheduler and work executor before injecting OOM on this thread.
    const auto scheduler = acquire_runtime_scheduler();
    REQUIRE(scheduler != nullptr);
    const auto executor = acquire_runtime_work_executor();
    REQUIRE(executor != nullptr);

    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, IpEndpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BACKUP);
    REQUIRE(group != SRT_INVALID_SOCK);
    // The test runtimes borrow these clocks through now_context. Keep both
    // alive until Cleanup has closed the groups and joined the workers.
    std::atomic<std::uint64_t> now_us {1'000U};
    std::atomic<std::uint64_t> closing_now_us {1'000U};
    struct Cleanup {
        SRTSOCKET group;
        std::vector<SRTSOCKET> handles;
        ~Cleanup()
        {
            test::fail_all_allocations_on_thread = false;
            for (const SRTSOCKET handle : handles) {
                (void)srt_close(handle);
            }
            (void)srt_close(group);
            (void)srt_cleanup();
        }
    } cleanup {group, {}};

    const auto attach_backup_member =
        [&](SRTSOCKET target_group, const std::shared_ptr<GroupRecord>& record,
            std::atomic<std::uint64_t>& clock_us, unsigned index) -> SRTSOCKET {
        const SRTSOCKET member = srt_create_socket();
        REQUIRE(member != SRT_INVALID_SOCK);
        cleanup.handles.push_back(member);
        const auto socket = SocketRegistry::instance().find(member);
        REQUIRE(socket != nullptr);
        auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .group = record,
                .peer = IpEndpoint::loopback(
                    static_cast<std::uint16_t>(10'000 + index)),
                .local_socket_id = static_cast<std::uint32_t>(member),
                .peer_socket_id = 800U + index,
                .initial_sequence = SequenceNumber {record->initial_sequence},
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
                .now_context = &clock_us,
            });
        sockaddr_storage peer_addr {};
        peer_addr.ss_family = AF_INET;
        std::uint64_t group_gen = 0;
        std::uint64_t member_gen = 0;
        const auto weight = static_cast<std::uint16_t>(100U - index);
        REQUIRE(GroupRegistry::instance().add_member(target_group, member,
            peer_addr, weight, -1, group_gen, member_gen));
        GroupRegistry::instance().update_member(target_group, group_gen, member,
            member_gen, SRTS_CONNECTED, SRT_SUCCESS);
        GroupRegistry::instance().mark_opened(target_group, group_gen);
        std::lock_guard lock(socket->mutex);
        socket->channel = channel;
        socket->runtime = runtime;
        socket->state = SRTS_CONNECTED;
        socket->group_id = target_group;
        socket->group_generation = group_gen;
        socket->member_generation = member_gen;
        socket->group_type = SRT_GTYPE_BACKUP;
        socket->group_weight = weight;
        return member;
    };

    const auto group_record = GroupRegistry::instance().find(group);
    REQUIRE(group_record != nullptr);

    phase("attach overflow group members");
    // Attach 18 members (> GroupIoSnapshotBuffer::inline_capacity == 16) so
    // both recheck_backup_group's overflow snapshot and schedule_backup_recheck
    // exercise their noexcept OOM boundaries.
    std::vector<SRTSOCKET> members;
    members.reserve(18U);
    for (unsigned index = 0; index < 18U; ++index) {
        members.push_back(
            attach_backup_member(group, group_record, now_us, index));
    }

    // Send one message at t = 1ms (stability deadline = 41ms), keeping
    // backup_recheck_scheduled pre-set during srt_send so we control timer
    // scheduling explicitly below.
    {
        std::lock_guard lock(group_record->mutex);
        group_record->backup_recheck_scheduled = true;
        group_record->send_timeout_milliseconds = 1'000;
    }
    phase("queue initial backup payload");
    constexpr char payload[] = "oom probe";
    REQUIRE_EQ(srt_send(group, payload, static_cast<int>(sizeof(payload))),
        static_cast<int>(sizeof(payload)));

    // 1. At t = 10ms (< 41ms deadline), backup_recheck_delay is 32ms (> 0).
    // With >16 members under OOM, recheck_backup_group catches std::bad_alloc
    // without terminating; once OOM clears, the exact same state schedules a
    // recheck (proving delay != 0).
    phase("exercise overflow allocation failure");
    now_us.store(10'000U, std::memory_order_relaxed);
    {
        std::lock_guard lock(group_record->mutex);
        group_record->backup_recheck_scheduled = false;
    }
    test::fail_all_allocations_on_thread = true;
    recheck_backup_group(group_record);
    test::fail_all_allocations_on_thread = false;
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(!group_record->backup_recheck_scheduled);
    }
    recheck_backup_group(group_record);
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(group_record->backup_recheck_scheduled);
    }

    // 2. Close excess members through srt_close so 2 members remain (inline
    // snapshot, no heap allocation in group_members). With delay == 32ms > 0,
    // failing BackupRecheckContext allocation resets backup_recheck_scheduled
    // to false; clearing OOM schedules it cleanly.
    phase("close excess members and exercise timer allocation failure");
    for (std::size_t index = 2U; index < members.size(); ++index) {
        REQUIRE_EQ(srt_close(members[index]), 0);
    }
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE_EQ(group_record->members.size(), 2U);
        group_record->backup_recheck_scheduled = false;
    }
    test::fail_all_allocations_on_thread = true;
    recheck_backup_group(group_record);
    test::fail_all_allocations_on_thread = false;
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(!group_record->backup_recheck_scheduled);
    }
    recheck_backup_group(group_record);
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(group_record->backup_recheck_scheduled);
        group_record->backup_recheck_scheduled = false;
    }

    // Past the 41ms stability deadline, recheck_backup_group starts the probe.
    phase("start the replacement probe");
    now_us.store(50'000U, std::memory_order_relaxed);
    recheck_backup_group(group_record);
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE_EQ(group_record->probe_send_member, members[1]);
    }

    // 3. Verify BackupRecheckContext lifetime across group close and GroupRecord
    // destruction: arm a 32ms recheck timer, close the group and its members
    // immediately before it fires, and verify scheduler/executor drain cleanly.
    phase("arm recheck for a closing group");
    const SRTSOCKET closing_group = srt_create_group(SRT_GTYPE_BACKUP);
    REQUIRE(closing_group != SRT_INVALID_SOCK);
    cleanup.handles.push_back(closing_group);
    auto closing_record = GroupRegistry::instance().find(closing_group);
    REQUIRE(closing_record != nullptr);
    const SRTSOCKET closing_a =
        attach_backup_member(closing_group, closing_record, closing_now_us, 30);
    const SRTSOCKET closing_b =
        attach_backup_member(closing_group, closing_record, closing_now_us, 31);
    {
        std::lock_guard lock(closing_record->mutex);
        closing_record->backup_recheck_scheduled = true;
        closing_record->send_timeout_milliseconds = 1'000;
    }
    REQUIRE_EQ(
        srt_send(closing_group, payload, static_cast<int>(sizeof(payload))),
        static_cast<int>(sizeof(payload)));
    closing_now_us.store(10'000U, std::memory_order_relaxed);
    const auto timers_before = scheduler->snapshot().timers_scheduled;
    {
        std::lock_guard lock(closing_record->mutex);
        closing_record->backup_recheck_scheduled = false;
    }
    recheck_backup_group(closing_record);
    REQUIRE(scheduler->snapshot().timers_scheduled > timers_before);

    phase("close groups and drain pending rechecks");
    const std::weak_ptr<GroupRecord> weak_closing = closing_record;
    closing_record.reset();
    REQUIRE_EQ(srt_close(closing_a), 0);
    REQUIRE_EQ(srt_close(closing_b), 0);
    REQUIRE_EQ(srt_close(closing_group), 0);
    REQUIRE(GroupRegistry::instance().find(closing_group) == nullptr);
    REQUIRE_EQ(srt_close(members[0]), 0);
    REQUIRE_EQ(srt_close(members[1]), 0);
    REQUIRE_EQ(srt_close(group), 0);

    // A recheck already dispatched may own the record until it returns.
    const auto drain_deadline = std::chrono::steady_clock::now() + 5s;
    for (;;) {
        const auto sched = scheduler->snapshot();
        const auto exec = executor->snapshot();
        if (sched.timers == 0U && sched.queued == 0U && sched.executing == 0U
            && exec.queued == 0U && exec.executing == 0U
            && weak_closing.expired()) {
            break;
        }
        REQUIRE(std::chrono::steady_clock::now() < drain_deadline);
        std::this_thread::sleep_for(1ms);
    }
    phase("release runtime services");
}
#endif

namespace {

void run_multicast_receiver_clobber_case(int mode)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;
    using namespace std::chrono_literals;

    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        std::vector<SRTSOCKET> handles;
        ~Cleanup()
        {
            for (const SRTSOCKET handle : handles) {
                (void)srt_close(handle);
            }
            (void)srt_cleanup();
        }
        SRTSOCKET keep(SRTSOCKET handle)
        {
            REQUIRE(handle != SRT_INVALID_SOCK);
            handles.push_back(handle);
            return handle;
        }
    } cleanup;

    const auto accept_datagram = [](std::span<const std::byte> bytes,
                                     IpEndpoint,
                                     void*) noexcept -> UdpIoResult {
        return {.bytes_transferred = bytes.size()};
    };

    const SRTSOCKET group =
        cleanup.keep(srt_create_group(ROBOTWEAX_SRT_GTYPE_MULTICAST));
    const bool independent = true;
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_MCAST_INDEPENDENT,
                   &independent, sizeof(independent)),
        0);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (mode != 0) {
        hybrid::StartupOptions startup {};
        startup.native.owner = std::make_shared<std::byte>();
        startup.native.resolve = [](void*, const hybrid::CredentialRequest&,
                                     hybrid::Authorization&,
                                     std::span<std::byte, 32>) noexcept {
            return false;
        };
        startup.native.revalidate = [](void*, const hybrid::CredentialRequest&,
                                        const hybrid::Authorization&,
                                        hybrid::Authorization&) noexcept {
            return false;
        };
        startup.native.enroll = [](void*, const hybrid::Context&,
                                    const hybrid::Authorization&,
                                    std::uint64_t) noexcept {
            return false;
        };
        startup.native.policy.supported |=
            hybrid::startup_fallback | hybrid::policy_query;
        startup.native.policy.required |=
            hybrid::startup_fallback | hybrid::policy_query;
        startup.native.timeout_us = 100'000;
        startup.admission_timeout_us = 200'000;
        startup.poll_interval_us = 1'000;
        startup.membership = {IpEndpoint::any(), 2, 100'000, 10'000, 20'000};
        REQUIRE(hybrid::provision_startup(group, std::move(startup)));
    }
#endif

    const auto group_record = GroupRegistry::instance().find(group);
    REQUIRE(group_record != nullptr);

    // Establish Member A as the active connected owner of group_record->dispatch.
    constexpr std::uint32_t dispatch_group_id = 0x4000'7777U;
    const SRTSOCKET member_a = cleanup.keep(srt_create_socket());
    const auto socket_a = SocketRegistry::instance().find(member_a);
    REQUIRE(socket_a != nullptr);
    const auto control_a = std::make_shared<DatagramChannel>();
    const auto receive_a = std::make_shared<DatagramChannel>();
    control_a->set_send_hook_for_testing(accept_datagram, nullptr);
    receive_a->set_send_hook_for_testing(accept_datagram, nullptr);
    const auto runtime_a =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = control_a,
            .group = group_record,
            .peer = IpEndpoint::loopback(29'500),
            .local_socket_id = static_cast<std::uint32_t>(member_a),
            .peer_socket_id = 0x440010U,
            .initial_sequence = SequenceNumber {1'000U},
            .flow_window_packets = 256,
            .options = socket_a->native_options,
            .origin = ConnectionRuntime::Clock::now(),
        });
    REQUIRE(control_a->register_ingress_route(
        dispatch_group_id, runtime_a, PacketIngress::unicast_session));
    REQUIRE(receive_a->register_ingress_route(
        dispatch_group_id, runtime_a, PacketIngress::multicast_data));

    sockaddr_storage peer_a_storage {};
    peer_a_storage.ss_family = AF_INET;
    std::uint64_t group_gen = 0;
    std::uint64_t member_a_gen = 0;
    REQUIRE(GroupRegistry::instance().add_member(
        group, member_a, peer_a_storage, 0U, -1, group_gen, member_a_gen));
    GroupRegistry::instance().update_member(
        group, group_gen, member_a, member_a_gen, SRTS_CONNECTED, SRT_SUCCESS);
    GroupRegistry::instance().mark_opened(group, group_gen);
    {
        std::lock_guard lock(socket_a->mutex);
        socket_a->channel = control_a;
        socket_a->runtime = runtime_a;
        socket_a->state = SRTS_CONNECTED;
        socket_a->group_id = group;
        socket_a->group_generation = group_gen;
        socket_a->member_generation = member_a_gen;
        socket_a->group_type = ROBOTWEAX_SRT_GTYPE_MULTICAST;
    }
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(group_record->dispatch != nullptr);
        group_record->dispatch->receive_channel = receive_a;
        group_record->dispatch->control_channel = control_a;
        group_record->dispatch->owner_runtime = runtime_a;
        group_record->dispatch->ingress_group_id = dispatch_group_id;
        group_record->dispatch->joined = true;
    }

    // Drive Member B in the same receiver group through handshake completion so
    // it fails after attach_runtime and invokes detach_attached_runtime().
    const SRTSOCKET member_b = cleanup.keep(srt_create_socket());
    const auto socket_b = SocketRegistry::instance().find(member_b);
    REQUIRE(socket_b != nullptr);
    sockaddr_in local_b {};
    local_b.sin_family = AF_INET;
    local_b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(member_b, reinterpret_cast<const sockaddr*>(&local_b),
                   sizeof(local_b)),
        0);

    struct OutboundCapture {
        std::mutex mutex;
        std::vector<std::vector<std::byte>> datagrams;
    } outbound;
    std::shared_ptr<DatagramChannel> control_b;
    {
        std::lock_guard lock(socket_b->mutex);
        control_b = socket_b->channel;
    }
    REQUIRE(control_b != nullptr);
    control_b->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, IpEndpoint,
            void* opaque) noexcept -> UdpIoResult {
            auto& cap = *static_cast<OutboundCapture*>(opaque);
            std::lock_guard lock(cap.mutex);
            cap.datagrams.emplace_back(bytes.begin(), bytes.end());
            return {.bytes_transferred = bytes.size()};
        },
        &outbound);

    const IpEndpoint peer_b = IpEndpoint::loopback(29'501);
    sockaddr_in peer_b_addr {};
    peer_b_addr.sin_family = AF_INET;
    peer_b_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer_b_addr.sin_port = htons(peer_b.port);
    sockaddr_storage peer_b_storage {};
    std::memcpy(&peer_b_storage, &peer_b_addr, sizeof(peer_b_addr));
    std::uint64_t member_b_gen = 0;
    REQUIRE(GroupRegistry::instance().add_member(
        group, member_b, peer_b_storage, 0U, -1, group_gen, member_b_gen));

    GroupRegistry::ConnectDescription desc {};
    REQUIRE(GroupRegistry::instance().describe_connect(group, desc));
    {
        std::lock_guard lock(socket_b->mutex);
        socket_b->public_options.receive_synchronous = false;
        socket_b->public_options.connection_timeout_milliseconds = 500;
        if (mode != 1) {
            socket_b->public_options.multicast_independent = true;
            socket_b->group_id = group;
            socket_b->group_generation = group_gen;
            socket_b->member_generation = member_b_gen;
            socket_b->group_type = ROBOTWEAX_SRT_GTYPE_MULTICAST;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
            socket_b->hybrid_startup_options = desc.hybrid_startup_options;
#endif
        }
    }

    REQUIRE_EQ(connect_socket(socket_b,
                   reinterpret_cast<const sockaddr*>(&peer_b_addr),
                   sizeof(peer_b_addr)),
        0);

    const auto wait_for_outbound = [&](std::size_t count) {
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        for (;;) {
            {
                std::lock_guard lock(outbound.mutex);
                if (outbound.datagrams.size() >= count) {
                    return outbound.datagrams[count - 1];
                }
            }
            REQUIRE(std::chrono::steady_clock::now() < deadline);
            std::this_thread::yield();
        }
    };
    const auto inject_datagram = [&](std::span<const std::byte> wire) {
        bool delivered = false;
        auto receive =
            [&](std::span<std::byte> destination) noexcept -> UdpIoResult {
            if (delivered) {
                return {.error = Error::would_block};
            }
            delivered = true;
            std::memcpy(destination.data(), wire.data(), wire.size());
            return {.bytes_transferred = wire.size(), .peer = peer_b};
        };
        (void)control_b->run_once_for_testing(receive);
    };

    const auto induction = decode_handshake_datagram(wait_for_outbound(1));
    REQUIRE(induction);
    HandshakeAction induction_reply {};
    induction_reply.kind = HandshakeActionKind::send;
    induction_reply.packet = induction.message.packet;
    induction_reply.packet.version = handshake_version_5;
    induction_reply.packet.extension_field = handshake_srt_magic;
    induction_reply.packet.syn_cookie = 0x7788'99AAU;
    induction_reply.packet.socket_id = 0x440020U;
    std::array<std::byte, 512> wire {};
    auto encoded = encode_handshake_datagram(induction_reply,
        PacketTimestamp {100}, socket_b->protocol_socket_id, wire);
    REQUIRE(encoded);
    inject_datagram(std::span {wire}.first(encoded.bytes_written));

    const auto conclusion = decode_handshake_datagram(wait_for_outbound(2));
    REQUIRE(conclusion);
    HandshakeAction conclusion_reply {};
    conclusion_reply.kind = HandshakeActionKind::send;
    conclusion_reply.packet = conclusion.message.packet;
    conclusion_reply.packet.socket_id = 0x440020U;
    conclusion_reply.has_handshake_extension = true;
    conclusion_reply.extension_type =
        HandshakeExtensionType::handshake_response;
    conclusion_reply.extension_parameters =
        SocketOptions {}.handshake_parameters();
    if (mode != 1) {
        conclusion_reply.has_group_membership = true;
        conclusion_reply.group_membership = {
            .group_id = dispatch_group_id,
            .type = GroupType::multicast,
        };
        conclusion_reply.has_multicast_dispatch = true;
        conclusion_reply.multicast_dispatch.group_id = dispatch_group_id;
        conclusion_reply.multicast_dispatch.multicast_group.family =
            IpAddressFamily::ipv4;
        conclusion_reply.multicast_dispatch.multicast_group.address = {
            239, 255, 133, 18};
        conclusion_reply.multicast_dispatch.multicast_group.port = 21'510;
        conclusion_reply.multicast_dispatch.initial_sequence =
            conclusion.message.packet.initial_sequence.value();
        conclusion_reply.multicast_dispatch.time_to_live = 1;
        conclusion_reply.has_multicast_source = true;
        conclusion_reply.multicast_source.kind =
            MulticastSourceKind::announcement;
        conclusion_reply.multicast_source.group_id = dispatch_group_id;
        conclusion_reply.multicast_source.endpoint =
            IpEndpoint::loopback(29'502);
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (mode == 1) {
        // Attach Member B to the group + hybrid startup options right before
        // conclusion completion so attach_dispatch_receiver succeeds (no
        // multicast dispatch negotiated) and StartupSession::start fails after
        // attach_runtime, entering detach_attached_runtime() directly.
        std::lock_guard lock(socket_b->mutex);
        socket_b->group_id = group;
        socket_b->group_generation = group_gen;
        socket_b->member_generation = member_b_gen;
        socket_b->group_type = ROBOTWEAX_SRT_GTYPE_MULTICAST;
        socket_b->hybrid_startup_options = desc.hybrid_startup_options;
    }
#endif

    encoded = encode_handshake_datagram(conclusion_reply, PacketTimestamp {200},
        socket_b->protocol_socket_id, wire);
    REQUIRE(encoded);
    inject_datagram(std::span {wire}.first(encoded.bytes_written));

    const auto fail_deadline = std::chrono::steady_clock::now() + 5s;
    while (srt_getsockstate(member_b) == SRTS_CONNECTING
        && std::chrono::steady_clock::now() < fail_deadline) {
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE_EQ(srt_getsockstate(member_b), SRTS_BROKEN);

    // Member B is cleanly detached with no leftover runtime or ingress routes.
    {
        std::lock_guard lock(socket_b->mutex);
        REQUIRE(socket_b->runtime == nullptr);
    }
    REQUIRE(!control_b->has_ingress_route(
        dispatch_group_id, nullptr, PacketIngress::unicast_session));

    // Member A's dispatch channels, ownership, joined flag, and ingress routes
    // remain completely intact.
    REQUIRE_EQ(srt_getsockstate(member_a), SRTS_CONNECTED);
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(group_record->dispatch != nullptr);
        REQUIRE_EQ(group_record->dispatch->receive_channel, receive_a);
        REQUIRE_EQ(group_record->dispatch->control_channel.lock(), control_a);
        REQUIRE_EQ(group_record->dispatch->owner_runtime.lock(), runtime_a);
        REQUIRE_EQ(group_record->dispatch->ingress_group_id, dispatch_group_id);
        REQUIRE(group_record->dispatch->joined);
    }
    REQUIRE(receive_a->has_ingress_route(
        dispatch_group_id, runtime_a.get(), PacketIngress::multicast_data));
    REQUIRE(control_a->has_ingress_route(
        dispatch_group_id, runtime_a.get(), PacketIngress::unicast_session));

    control_b->set_send_hook_for_testing(accept_datagram, nullptr);
}

[[nodiscard]] bool loopback_multicast_join_available()
{
    using namespace robotweax::srt;
    UdpSocket probe;
    return probe.valid() && probe.set_reuse_address(true) == Error::none
        && probe.bind(IpEndpoint::any(0)) == Error::none
        && probe.join_multicast(
               {.address = {239, 255, 133, 19}}, IpEndpoint::loopback())
        == Error::none;
}

void run_multicast_receiver_replacement_case(bool close_first)
{
    using namespace robotweax::srt;
    using namespace robotweax::srt::compat;
    using namespace std::chrono_literals;

    REQUIRE_EQ(srt_startup(), 0);
    const auto executor = acquire_runtime_work_executor();
    REQUIRE(executor != nullptr);

    struct OutboundCapture {
        std::mutex mutex;
        std::vector<std::vector<std::byte>> datagrams;
    };
    struct Cleanup {
        std::vector<SRTSOCKET> handles;
        std::vector<std::shared_ptr<DatagramChannel>> hooked_channels;
        ~Cleanup()
        {
            const auto noop = [](std::span<const std::byte> bytes, IpEndpoint,
                                  void*) noexcept -> UdpIoResult {
                return {.bytes_transferred = bytes.size()};
            };
            for (const auto& channel : hooked_channels) {
                if (channel != nullptr) {
                    channel->set_send_hook_for_testing(noop, nullptr);
                }
            }
            for (const SRTSOCKET handle : handles) {
                (void)srt_close(handle);
            }
            (void)srt_cleanup();
        }
        SRTSOCKET keep(SRTSOCKET handle)
        {
            REQUIRE(handle != SRT_INVALID_SOCK);
            handles.push_back(handle);
            return handle;
        }
    } cleanup;

    const SRTSOCKET group =
        cleanup.keep(srt_create_group(ROBOTWEAX_SRT_GTYPE_MULTICAST));
    const bool independent = true;
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_MCAST_INDEPENDENT,
                   &independent, sizeof(independent)),
        0);
    sockaddr_in loopback_iface {};
    loopback_iface.sin_family = AF_INET;
    loopback_iface.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_MCAST_IFACE,
                   &loopback_iface, sizeof(loopback_iface)),
        0);

    const auto group_record = GroupRegistry::instance().find(group);
    REQUIRE(group_record != nullptr);

    constexpr std::uint32_t dispatch_group_id = 0x4000'8888U;
    constexpr std::uint16_t multicast_port = 21'525;

    const auto connect_member = [&](std::uint16_t peer_port,
                                    std::uint32_t peer_socket_id)
        -> std::pair<SRTSOCKET, std::shared_ptr<DatagramChannel>> {
        const SRTSOCKET member = cleanup.keep(srt_create_socket());
        const auto socket = SocketRegistry::instance().find(member);
        REQUIRE(socket != nullptr);

        sockaddr_in local_addr {};
        local_addr.sin_family = AF_INET;
        local_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(member, reinterpret_cast<const sockaddr*>(&local_addr),
                sizeof(local_addr)),
            0);

        auto capture = std::make_shared<OutboundCapture>();
        std::shared_ptr<DatagramChannel> control;
        {
            std::lock_guard lock(socket->mutex);
            control = socket->channel;
        }
        REQUIRE(control != nullptr);
        cleanup.hooked_channels.push_back(control);
        control->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint,
                void* opaque) noexcept -> UdpIoResult {
                auto& cap = *static_cast<OutboundCapture*>(opaque);
                std::lock_guard lock(cap.mutex);
                cap.datagrams.emplace_back(bytes.begin(), bytes.end());
                return {.bytes_transferred = bytes.size()};
            },
            capture.get());

        const IpEndpoint peer = IpEndpoint::loopback(peer_port);
        sockaddr_in peer_addr {};
        peer_addr.sin_family = AF_INET;
        peer_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        peer_addr.sin_port = htons(peer.port);
        sockaddr_storage peer_storage {};
        std::memcpy(&peer_storage, &peer_addr, sizeof(peer_addr));
        std::uint64_t group_gen = 0;
        std::uint64_t member_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(
            group, member, peer_storage, 0U, -1, group_gen, member_gen));

        GroupRegistry::ConnectDescription desc {};
        REQUIRE(GroupRegistry::instance().describe_connect(group, desc));
        (void)desc;
        {
            std::lock_guard lock(socket->mutex);
            socket->public_options.multicast_interface = IpEndpoint::loopback();
            socket->public_options.multicast_interface_set = true;
            socket->public_options.multicast_independent = true;
            socket->public_options.receive_synchronous = false;
            socket->public_options.connection_timeout_milliseconds = 1'000;
            socket->group_id = group;
            socket->group_generation = group_gen;
            socket->member_generation = member_gen;
            socket->group_type = ROBOTWEAX_SRT_GTYPE_MULTICAST;
        }

        REQUIRE_EQ(connect_socket(socket,
                       reinterpret_cast<const sockaddr*>(&peer_addr),
                       sizeof(peer_addr)),
            0);

        const auto wait_for_outbound = [&](std::size_t count) {
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            for (;;) {
                {
                    std::lock_guard lock(capture->mutex);
                    if (capture->datagrams.size() >= count) {
                        return capture->datagrams[count - 1];
                    }
                }
                REQUIRE(std::chrono::steady_clock::now() < deadline);
                std::this_thread::yield();
            }
        };
        const auto inject_datagram = [&](std::span<const std::byte> wire) {
            bool delivered = false;
            auto receive =
                [&](std::span<std::byte> destination) noexcept -> UdpIoResult {
                if (delivered) {
                    return {.error = Error::would_block};
                }
                delivered = true;
                std::memcpy(destination.data(), wire.data(), wire.size());
                return {.bytes_transferred = wire.size(), .peer = peer};
            };
            (void)control->run_once_for_testing(receive);
        };

        const auto induction = decode_handshake_datagram(wait_for_outbound(1));
        REQUIRE(induction);
        HandshakeAction induction_reply {};
        induction_reply.kind = HandshakeActionKind::send;
        induction_reply.packet = induction.message.packet;
        induction_reply.packet.version = handshake_version_5;
        induction_reply.packet.extension_field = handshake_srt_magic;
        induction_reply.packet.syn_cookie = 0x1122'3344U ^ peer_socket_id;
        induction_reply.packet.socket_id = peer_socket_id;
        std::array<std::byte, 512> wire {};
        auto encoded = encode_handshake_datagram(induction_reply,
            PacketTimestamp {100}, socket->protocol_socket_id, wire);
        REQUIRE(encoded);
        inject_datagram(std::span {wire}.first(encoded.bytes_written));

        const auto conclusion = decode_handshake_datagram(wait_for_outbound(2));
        REQUIRE(conclusion);
        HandshakeAction conclusion_reply {};
        conclusion_reply.kind = HandshakeActionKind::send;
        conclusion_reply.packet = conclusion.message.packet;
        conclusion_reply.packet.socket_id = peer_socket_id;
        conclusion_reply.has_handshake_extension = true;
        conclusion_reply.extension_type =
            HandshakeExtensionType::handshake_response;
        conclusion_reply.extension_parameters =
            SocketOptions {}.handshake_parameters();
        conclusion_reply.has_group_membership = true;
        conclusion_reply.group_membership = {
            .group_id = dispatch_group_id,
            .type = GroupType::multicast,
        };
        conclusion_reply.has_multicast_dispatch = true;
        conclusion_reply.multicast_dispatch.group_id = dispatch_group_id;
        conclusion_reply.multicast_dispatch.multicast_group.family =
            IpAddressFamily::ipv4;
        conclusion_reply.multicast_dispatch.multicast_group.address = {
            239, 255, 133, 19};
        conclusion_reply.multicast_dispatch.multicast_group.port =
            multicast_port;
        conclusion_reply.multicast_dispatch.initial_sequence =
            conclusion.message.packet.initial_sequence.value();
        conclusion_reply.multicast_dispatch.time_to_live = 1;
        conclusion_reply.has_multicast_source = true;
        conclusion_reply.multicast_source.kind =
            MulticastSourceKind::announcement;
        conclusion_reply.multicast_source.group_id = dispatch_group_id;
        conclusion_reply.multicast_source.endpoint =
            IpEndpoint::loopback(static_cast<std::uint16_t>(peer_port + 100));

        encoded = encode_handshake_datagram(conclusion_reply,
            PacketTimestamp {200}, socket->protocol_socket_id, wire);
        REQUIRE(encoded);
        inject_datagram(std::span {wire}.first(encoded.bytes_written));

        const auto ready_deadline = std::chrono::steady_clock::now() + 5s;
        while (srt_getsockstate(member) == SRTS_CONNECTING
            && std::chrono::steady_clock::now() < ready_deadline) {
            std::this_thread::sleep_for(1ms);
        }
        control->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint,
                void*) noexcept -> UdpIoResult {
                return {.bytes_transferred = bytes.size()};
            },
            nullptr);
        return {member, control};
    };

    const auto [member_a, control_a] = connect_member(29'601, 0x550001U);
    REQUIRE_EQ(srt_getsockstate(member_a), SRTS_CONNECTED);
    const auto socket_a = SocketRegistry::instance().find(member_a);
    REQUIRE(socket_a != nullptr);
    std::weak_ptr<ConnectionRuntime> weak_runtime_a;
    std::weak_ptr<DatagramChannel> weak_receive_a;
    {
        std::shared_ptr<ConnectionRuntime> runtime_a;
        {
            std::lock_guard lock(socket_a->mutex);
            runtime_a = socket_a->runtime;
        }
        REQUIRE(runtime_a != nullptr);
        weak_runtime_a = runtime_a;
        {
            std::lock_guard lock(group_record->mutex);
            REQUIRE(group_record->dispatch != nullptr);
            REQUIRE_EQ(group_record->dispatch->owner_runtime.lock(), runtime_a);
            REQUIRE(group_record->dispatch->receive_channel != nullptr);
            REQUIRE(group_record->dispatch->joined);
            weak_receive_a = group_record->dispatch->receive_channel;
        }
        if (!close_first) {
            runtime_a->mark_broken(0);
        }
    }

    const auto wait_executor_idle = [&] {
        const auto idle_deadline = std::chrono::steady_clock::now() + 5s;
        for (;;) {
            const auto snap = executor->snapshot();
            if (snap.queued == 0U && snap.executing == 0U) {
                break;
            }
            REQUIRE(std::chrono::steady_clock::now() < idle_deadline);
            std::this_thread::sleep_for(1ms);
        }
    };

    if (close_first) {
        REQUIRE_EQ(srt_close(member_a), 0);
        wait_executor_idle();
        REQUIRE(weak_receive_a.expired());
        REQUIRE(weak_runtime_a.expired());
        {
            std::lock_guard lock(group_record->mutex);
            REQUIRE(group_record->dispatch != nullptr);
            REQUIRE(group_record->dispatch->owner_runtime.expired());
            REQUIRE(group_record->dispatch->receive_channel == nullptr);
            REQUIRE(!group_record->dispatch->joined);
        }
    } else {
        REQUIRE_EQ(srt_getsockstate(member_a), SRTS_BROKEN);
    }

    // Replacement Member B connects into the same multicast receiver group and
    // installs fresh dispatch state instead of failing with SRT_ECONNSETUP.
    const auto [member_b, control_b] = connect_member(29'602, 0x550002U);
    REQUIRE_EQ(srt_getsockstate(member_b), SRTS_CONNECTED);
    REQUIRE(weak_receive_a.expired());
    REQUIRE(!control_a->has_ingress_route(
        dispatch_group_id, nullptr, PacketIngress::unicast_session));

    const auto socket_b = SocketRegistry::instance().find(member_b);
    REQUIRE(socket_b != nullptr);
    std::shared_ptr<ConnectionRuntime> runtime_b;
    {
        std::lock_guard lock(socket_b->mutex);
        runtime_b = socket_b->runtime;
    }
    REQUIRE(runtime_b != nullptr);
    std::shared_ptr<DatagramChannel> receive_b;
    {
        std::lock_guard lock(group_record->mutex);
        REQUIRE(group_record->dispatch != nullptr);
        REQUIRE_EQ(group_record->dispatch->owner_runtime.lock(), runtime_b);
        receive_b = group_record->dispatch->receive_channel;
        REQUIRE(receive_b != nullptr);
        REQUIRE_EQ(group_record->dispatch->control_channel.lock(), control_b);
        REQUIRE_EQ(group_record->dispatch->ingress_group_id, dispatch_group_id);
        REQUIRE(group_record->dispatch->joined);
    }
    REQUIRE(receive_b->has_ingress_route(
        dispatch_group_id, runtime_b.get(), PacketIngress::multicast_data));
    REQUIRE(control_b->has_ingress_route(
        dispatch_group_id, runtime_b.get(), PacketIngress::unicast_session));

    if (!close_first) {
        // Closing broken Member A after Member B already replaced it must leave
        // Member B's active dispatch state intact and release runtime_a.
        REQUIRE_EQ(srt_close(member_a), 0);
        wait_executor_idle();
        REQUIRE(weak_runtime_a.expired());
        {
            std::lock_guard lock(group_record->mutex);
            REQUIRE_EQ(group_record->dispatch->owner_runtime.lock(), runtime_b);
            REQUIRE_EQ(group_record->dispatch->receive_channel, receive_b);
            REQUIRE(group_record->dispatch->joined);
        }
        REQUIRE(receive_b->has_ingress_route(
            dispatch_group_id, runtime_b.get(), PacketIngress::multicast_data));
        REQUIRE(control_b->has_ingress_route(dispatch_group_id, runtime_b.get(),
            PacketIngress::unicast_session));
    }
}

} // namespace

TEST(multicast_receiver_post_attach_failure_preserves_existing_member_dispatch)
{
    run_multicast_receiver_clobber_case(0);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    run_multicast_receiver_clobber_case(1);
    run_multicast_receiver_clobber_case(2);
#endif
}

TEST(
    multicast_receiver_replacement_member_succeeds_after_owner_closes_or_breaks)
{
    SKIP_UNLESS(loopback_multicast_join_available(),
        "no loopback multicast join on this host");
    run_multicast_receiver_replacement_case(true);
    run_multicast_receiver_replacement_case(false);
}
