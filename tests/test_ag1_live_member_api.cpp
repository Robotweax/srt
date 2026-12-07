// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_live_member_api.hpp"
#include "compat/group_registry.hpp"
#include "compat/socket_registry.hpp"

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
