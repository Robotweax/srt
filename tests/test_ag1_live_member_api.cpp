// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_live_member_api.hpp"
#include "compat/group_registry.hpp"
#include "compat/socket_registry.hpp"
#include "compat/transport_runtime.hpp"

#include <arpa/inet.h>
#include <atomic>
#include <future>
#include <semaphore>
#include <poll.h>
#include <thread>

using namespace std::chrono_literals;
namespace compat = robotweax::srt::compat;
namespace ag1 = compat::ag1;

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
namespace robotweax::srt::compat {
struct Ag1MemberRemovalTestAccess {
    static void before_join_cancel(void (*hook)(void*) noexcept, void* context)
    {
        GroupRegistry::before_join_cancel_for_testing_ = hook;
        GroupRegistry::before_join_cancel_context_ = context;
    }
};
}
#endif

namespace {
struct Sockets {
    Sockets()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~Sockets()
    {
        (void)srt_cleanup();
    }
};

struct Watch {
    explicit Watch(SRTSOCKET listener)
    {
        REQUIRE_EQ(
            robotweax_srt_private_ag1_watch_open_v1(listener, &value, &fd),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    }
    ~Watch()
    {
        robotweax_srt_private_ag1_watch_release_v1(value);
    }
    robotweax_srt_private_ag1_watch_v1* value = nullptr;
    int32_t fd = -1;
};

robotweax_srt_private_ag1_selection_v1 selection(std::chrono::nanoseconds ttl)
{
    robotweax_srt_private_ag1_selection_v1 value {};
    value.relay_ticket_id = 1;
    value.relay_ticket_deadline_ns = robotweax_srt_private_ag1_now_ns_v1()
        + static_cast<std::uint64_t>(ttl.count());
    value.caller_group_id = SRTGROUP_MASK | 1U;
    value.listener_group_id = SRTGROUP_MASK | 2U;
    value.profile = 1;
    value.operation = 1;
    return value;
}

struct SelectedChild {
    explicit SelectedChild(SRTSOCKET listener, std::chrono::nanoseconds ttl)
    {
        handle = srt_create_socket();
        auto owner = compat::SocketRegistry::instance().find(listener);
        record = compat::SocketRegistry::instance().find(handle);
        REQUIRE(owner);
        REQUIRE(record);
        {
            std::lock_guard lock(record->mutex);
            record->state = SRTS_CONNECTING;
            record->listen_callback_active = true;
            record->live_ag1_setup_watch = owner->live_ag1_listener_watch;
        }
        const auto offer = selection(ttl);
        REQUIRE_EQ(
            robotweax_srt_private_ag1_select_v1(handle, &offer, sizeof(offer)),
            ROBOTWEAX_SRT_PRIVATE_AG1_INVALID);
        {
            ag1::LiveSelectionScope callback(handle);
            auto invalid = offer;
            invalid.reserved_tail[3] = 1;
            REQUIRE_EQ(robotweax_srt_private_ag1_select_v1(
                           handle, &invalid, sizeof(invalid)),
                ROBOTWEAX_SRT_PRIVATE_AG1_INVALID);
            REQUIRE_EQ(robotweax_srt_private_ag1_select_v1(
                           handle, &offer, sizeof(offer) - 1),
                ROBOTWEAX_SRT_PRIVATE_AG1_INVALID);
            REQUIRE_EQ(robotweax_srt_private_ag1_select_v1(
                           handle, &offer, sizeof(offer)),
                ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        }
        {
            std::lock_guard lock(record->mutex);
            record->listen_callback_active = false;
        }

        ag1::PreparedMember::Snapshot snapshot {};
        snapshot.member_socket = handle;
        snapshot.attempt_id = static_cast<std::uint64_t>(handle);
        snapshot.member_generation = 1;
        snapshot.relay_ticket_id = offer.relay_ticket_id;
        snapshot.caller_group_id = offer.caller_group_id;
        snapshot.listener_group_id = offer.listener_group_id;
        snapshot.operation = offer.operation;
        snapshot.verified_key_id[0] = 1;
        snapshot.creation_id[0] = 1;
        snapshot.incarnation[0] = 1;
        REQUIRE_EQ(ag1::stage_live_ag1_prepared(record, snapshot,
                       ag1::PreparedMember::Clock::now() + 5s),
            ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        REQUIRE_EQ(
            ag1::offer_live_ag1_prepared(record), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    }

    SRTSOCKET handle = SRT_INVALID_SOCK;
    std::shared_ptr<compat::SocketRecord> record;
};

void wait_closed(SRTSOCKET handle)
{
    const auto deadline = ag1::PreparedMember::Clock::now() + 2s;
    while (compat::SocketRegistry::instance().find(handle)
        && ag1::PreparedMember::Clock::now() < deadline)
        std::this_thread::sleep_for(1ms);
    REQUIRE(!compat::SocketRegistry::instance().find(handle));
}
}

TEST(ag1_live_api_socket_cancel_and_listener_close)
{
    Sockets sockets;
    const auto listener = srt_create_socket();
    Watch watch(listener);
    const SelectedChild first(listener, 5s), second(listener, 5s);

    robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
    ag1::PreparedMember::Snapshot snapshot {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   watch.value, &handle, &snapshot, sizeof(snapshot) - 1),
        ROBOTWEAX_SRT_PRIVATE_AG1_INVALID);
    REQUIRE(!handle);
    REQUIRE_EQ(snapshot.member_socket, 0);
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   watch.value, &handle, &snapshot, sizeof(snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(snapshot.member_socket, first.handle);
    REQUIRE_EQ(robotweax_srt_private_ag1_cancel_v1(handle),
        ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    wait_closed(first.handle);
    REQUIRE_EQ(robotweax_srt_private_ag1_commit_v1(handle),
        ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
    robotweax_srt_private_ag1_release_v1(handle);

    REQUIRE_EQ(srt_close(listener), 0);
    wait_closed(second.handle);
    pollfd descriptor {.fd = watch.fd, .events = POLLIN, .revents = 0};
    REQUIRE_EQ(::poll(&descriptor, 1, 0), 1);
    REQUIRE((descriptor.revents & POLLIN) != 0);
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   watch.value, &handle, &snapshot, sizeof(snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED);
}

TEST(ag1_live_api_expiry_retires_socket_without_polling)
{
    Sockets sockets;
    const auto listener = srt_create_socket();
    Watch watch(listener);
    const SelectedChild child(listener, 500ms);
    wait_closed(child.handle);
    robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
    ag1::PreparedMember::Snapshot snapshot {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   watch.value, &handle, &snapshot, sizeof(snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY);
    REQUIRE(!handle);
}

TEST(ag1_live_api_listener_selection_has_no_ordinary_fallback)
{
    Sockets sockets;
    const auto listener = srt_create_socket();
    Watch watch(listener);

    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), SRT_ERROR);
    std::atomic<int> selected {ROBOTWEAX_SRT_PRIVATE_AG1_INVALID};
    const auto callback = +[](void* context, SRTSOCKET child, int,
                               const sockaddr*, const char*) -> int {
        const auto chosen = selection(5s);
        const int result =
            robotweax_srt_private_ag1_select_v1(child, &chosen, sizeof(chosen));
        static_cast<std::atomic<int>*>(context)->store(result);
        return result;
    };
    REQUIRE_EQ(srt_listen_callback(listener, callback, &selected), 0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    int size = sizeof(address);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size),
        0);
    const auto caller = srt_create_socket();
    REQUIRE_EQ(
        srt_connect(caller, reinterpret_cast<const sockaddr*>(&address), size),
        SRT_ERROR);
    REQUIRE_EQ(selected.load(), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    robotweax_srt_private_ag1_prepared_v1* handle = nullptr;
    ag1::PreparedMember::Snapshot snapshot {};
    REQUIRE_EQ(robotweax_srt_private_ag1_take_prepared_v1(
                   watch.value, &handle, &snapshot, sizeof(snapshot)),
        ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY);
    REQUIRE_EQ(srt_close(caller), 0);
    REQUIRE_EQ(srt_close(listener), 0);
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
TEST(ag1_live_member_removal_preserves_replacement_after_unlocked_cancel)
{
    Sockets sockets;
    auto& registry = compat::GroupRegistry::instance();
    auto watch = ag1::PreparedWatch::open();
    REQUIRE(watch);
    const auto expiry = ag1::PreparedMember::Clock::now() + 30s;
    const auto reserve = [&](std::uint8_t slot, std::uint64_t generation,
                             std::uint8_t operation,
                             std::shared_ptr<ag1::PreparedMember>& member) {
        ag1::PreparedMember::Snapshot snapshot {};
        snapshot.slot = slot;
        snapshot.operation = operation;
        snapshot.attempt_id = generation;
        snapshot.member_generation = generation;
        snapshot.member_socket = static_cast<SRTSOCKET>(generation);
        SRT_SOCKGROUPDATA row {};
        row.id = snapshot.member_socket;
        return registry.reserve_live_member(
            77, snapshot, row, 100, 64, {}, expiry, nullptr, member);
    };
    const auto take = [&](const std::shared_ptr<ag1::PreparedMember>& member) {
        std::shared_ptr<ag1::PreparedMember> taken;
        ag1::PreparedMember::Snapshot snapshot {};
        const auto offered = watch->enqueue(member);
        return offered == ROBOTWEAX_SRT_PRIVATE_AG1_OK
            ? watch->take(taken, snapshot)
            : offered;
    };
    std::shared_ptr<ag1::PreparedMember> incumbent, joining, replacement;
    REQUIRE_EQ(reserve(0, 101, 1, incumbent), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(take(incumbent), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(incumbent->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(reserve(1, 102, 2, joining), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(take(joining), ROBOTWEAX_SRT_PRIVATE_AG1_OK);

    struct CancelGate {
        std::binary_semaphore unlocked {0};
        std::binary_semaphore resume {0};
    } gate;
    auto first = std::async(std::launch::async, [&] {
        compat::Ag1MemberRemovalTestAccess::before_join_cancel(
            [](void* context) noexcept {
                auto& gate = *static_cast<CancelGate*>(context);
                gate.unlocked.release();
                gate.resume.acquire();
            },
            &gate);
        registry.remove_live_member(incumbent->reservation());
        compat::Ag1MemberRemovalTestAccess::before_join_cancel(
            nullptr, nullptr);
    });
    const bool unlocked = gate.unlocked.try_acquire_for(5s);
    int joined = ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    int replaced = ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    int replacement_taken = ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    int replacement_committed = ROBOTWEAX_SRT_PRIVATE_AG1_INVALID;
    if (unlocked) {
        joined = joining->commit();
        registry.remove_live_member(incumbent->reservation());
        replaced = reserve(0, 103, 2, replacement);
        if (replaced == ROBOTWEAX_SRT_PRIVATE_AG1_OK) {
            replacement_taken = take(replacement);
            replacement_committed = replacement->commit();
        }
    }
    gate.resume.release();
    first.get();
    const auto group = incumbent->reservation().listener_group_socket;
    const auto view = registry.live_group_view(group);

    REQUIRE(unlocked);
    REQUIRE_EQ(joined, ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(replaced, ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(replacement_taken, ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(replacement_committed, ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE(view);
    REQUIRE_EQ(view->size, 2U);
    REQUIRE_EQ(view->members[0].id, replacement->reservation().member_socket);
    REQUIRE_EQ(view->members[1].id, joining->reservation().member_socket);
    registry.remove_live_member(replacement->reservation());
    registry.remove_live_member(joining->reservation());
    REQUIRE(!registry.live_group_view(group));
}
#endif

using namespace robotweax::srt;
using compat::ConnectionRuntime;
using compat::DatagramChannel;
using compat::MessageIoStatus;

namespace {
struct Ag1ReceiveRuntime {
    std::shared_ptr<ag1::PreparedWatch> watch;
    std::shared_ptr<ag1::PreparedMember> member;
    std::unique_ptr<ConnectionRuntime> runtime;

    ConnectionRuntime::Clock::time_point origin =
        ConnectionRuntime::Clock::now();

    explicit Ag1ReceiveRuntime(std::uint64_t* now = nullptr,
        const std::shared_ptr<DatagramChannel>& channel = {})
        : watch(ag1::PreparedWatch::open())
    {
        REQUIRE(watch);
        ag1::PreparedMember::Snapshot snapshot {};
        snapshot.attempt_id = 1;
        snapshot.member_generation = 2;
        member = ag1::PreparedMember::prepare(snapshot,
            ConnectionRuntime::Clock::now() + std::chrono::seconds {30});
        REQUIRE(member);
        member->bind_watch(watch);
        REQUIRE_EQ(watch->enqueue(member), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        std::shared_ptr<ag1::PreparedMember> taken;
        REQUIRE_EQ(watch->take(taken, snapshot), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
        runtime = std::make_unique<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = channel,
                .peer = Ipv4Endpoint::loopback(12'020),
                .origin = origin,
                .now_function = now ? read_clock : nullptr,
                .now_context = now,
                .live_ag1 = ConnectionRuntime::LiveAg1 {
                    .member = member, .end = ag1::make_live_end_state()}});
        REQUIRE_EQ(member->commit(), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    }

    static std::uint64_t read_clock(void* context) noexcept
    {
        return *static_cast<const std::uint64_t*>(context);
    }
};
}

TEST(ag1_live_readiness_omits_writable_for_receive_only_member)
{
    Ag1ReceiveRuntime fixture;
    REQUIRE(!fixture.runtime->writable());
    REQUIRE_EQ(
        fixture.runtime->readiness_snapshot(false).events & SRT_EPOLL_OUT, 0);
}

TEST(ag1_live_failed_peer_error_publication_flushes_ended_event)
{
    Ag1ReceiveRuntime fixture;
    // The vanished channel makes PEERERROR submission terminal.
    REQUIRE(!fixture.runtime->report_peer_error(SRT_EFILE));
    REQUIRE(fixture.runtime->broken());
    ag1::PreparedWatch::Ended ended {};
    REQUIRE_EQ(fixture.watch->take_ended(ended), ROBOTWEAX_SRT_PRIVATE_AG1_OK);
    REQUIRE_EQ(
        fixture.member->end_reason(), ROBOTWEAX_SRT_PRIVATE_AG1_END_ORDINARY);
    REQUIRE_EQ(
        fixture.watch->take_ended(ended), ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY);
}

#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
TEST(ag1_live_idle_expiry_counts_time_before_the_first_postcommit_poll)
{
    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, Ipv4Endpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    std::uint64_t now = 0;
    Ag1ReceiveRuntime fixture(&now, channel);
    const auto committed_at = fixture.member->committed_at();
    REQUIRE(committed_at);
    const auto committed_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            *committed_at - fixture.origin)
            .count());
    // Delay the first poll without sleeping or letting a worker poll early.
    now = committed_us + 4'000'000;
    (void)fixture.runtime->poll();
    REQUIRE(!fixture.runtime->broken());
    REQUIRE_EQ(fixture.runtime->response_health().last_response_microseconds,
        committed_us);

    // Cross the normal idle deadline, measured from commit.
    now = committed_us + 6'000'000;
    (void)fixture.runtime->poll();
    REQUIRE(fixture.runtime->broken());
}

namespace {
void exercise_ag1_sender_final_position_drop(bool ttl)
{
    struct Limits {
        Limits()
        {
            ag1_r6::key_lifetime_test_positions.store(2);
        }
        ~Limits()
        {
            ag1_r6::key_lifetime_test_positions.store(0);
        }
    } limits;
    const auto channel = std::make_shared<DatagramChannel>();
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, Ipv4Endpoint,
            void*) noexcept -> UdpIoResult {
            return {.bytes_transferred = bytes.size()};
        },
        nullptr);
    CryptoConfiguration config {
        .passphrase = "ag1-expired-final-position", .key_length = 32};
    auto crypto = std::make_shared<CryptoSession>(config);
    CryptoSession peer_crypto {config};
    REQUIRE_EQ(crypto->start_initiator(), Error::none);
    REQUIRE_EQ(
        peer_crypto.accept_key_material(crypto->pending_key_material(), true),
        Error::none);
    REQUIRE_EQ(crypto->acknowledge_key_material(
                   peer_crypto.key_material_response(), false),
        Error::none);
    REQUIRE(crypto->ready_to_send_data());
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::maximum_payload_size, 2), Error::none);
    std::uint64_t now = 1'000;
    auto end = ag1::make_live_end_state();
    REQUIRE(end);
    ConnectionRuntime runtime {{.channel = channel,
        .peer = Ipv4Endpoint::loopback(12'020),
        .peer_socket_id = 200,
        .initial_sequence = SequenceNumber {SequenceNumber::mask},
        .options = options,
        .negotiated_options = {.too_late_packet_drop = true,
            .sender_too_late_packet_drop = true},
        .origin = ConnectionRuntime::Clock::now(),
        .crypto = crypto,
        .now_function =
            [](void* context) noexcept {
                return *static_cast<const std::uint64_t*>(context);
            },
        .now_context = &now,
        .live_ag1 = ConnectionRuntime::LiveAg1 {.end = end}}};
    const std::array<std::byte, 4> payload {};
    REQUIRE_EQ(
        runtime.queue_message(payload, 0, true, false, -1, ttl ? 1 : -1).status,
        MessageIoStatus::success);
    if (!ttl) {
        std::size_t budget = 1;
        (void)runtime.poll(budget);
        REQUIRE_EQ(end->position.load(), 1U);
        REQUIRE(!runtime.broken());
        REQUIRE_EQ(budget, 0U);
        REQUIRE_EQ(runtime.statistics(false, true).total.sent.packets, 1U);
    }
    now += ttl ? 2'000U : 2'000'000U;
    (void)runtime.poll();
    const auto stats = runtime.statistics(false, true);
    if (ttl) {
        REQUIRE_EQ(stats.total.sender_message_ttl_dropped.packets, 2U);
    } else {
        REQUIRE_EQ(stats.total.sender_tlpktdrop_dropped.packets, 2U);
    }
    REQUIRE(runtime.broken());
    REQUIRE_EQ(end->position.load(), 2U);
    REQUIRE_EQ(end->reason.load(), ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME);
}
} // namespace

TEST(ag1_key_lifetime_sender_ends_when_final_position_expires)
{
    exercise_ag1_sender_final_position_drop(true);
}

TEST(ag1_key_lifetime_sender_ends_when_final_position_is_dropped_as_too_late)
{
    exercise_ag1_sender_final_position_drop(false);
}
#endif
