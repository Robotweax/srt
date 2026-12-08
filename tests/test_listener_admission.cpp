#include "test.hpp"
#include "listener_runtime_test_access.hpp"
#include "compat/group_registry.hpp"
#include "compat/connection.hpp"
#include "compat/hybrid/hybrid_setup.hpp"
#include "compat/listener_handshake_sources.hpp"
#include "compat/listener_connection_setup_sources.hpp"
#include "compat/error_state.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "compat/socket_registry.hpp"
#include "robotweax/srt/codec.hpp"
#include "srt/srt.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace {
using namespace robotweax::srt;
using namespace robotweax::srt::compat;
using namespace std::chrono_literals;

struct AdmissionFixture {
    std::atomic<unsigned> calls {0};
    std::atomic_bool reject_next {false};
    std::atomic_bool close_accepts_next {false};
    std::atomic<SRTSOCKET> last_admitted {SRT_INVALID_SOCK};
    std::vector<SRTSOCKET> sockets;
    SRTSOCKET listener = SRT_INVALID_SOCK;
    sockaddr_in address {};
    bool encrypted = false;
    static constexpr char passphrase[] = "local-admission-test-key";

    AdmissionFixture(
        bool groups = false, bool encryption = false, bool multicast = false)
        : encrypted(encryption)
    {
        REQUIRE_EQ(srt_startup(), 0);
        listener = keep(srt_create_socket());
        const int timeout = 300;
        REQUIRE_EQ(srt_setsockflag(
                       listener, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        if (groups) {
            const bool enabled = true;
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_GROUPCONNECT, &enabled,
                           sizeof(enabled)),
                0);
        }
        if (multicast) {
            sockaddr_in group_address {};
            group_address.sin_family = AF_INET;
            group_address.sin_port = htons(21000);
            group_address.sin_addr.s_addr = htonl(0xefff850eU);
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_MCAST_GROUP,
                           &group_address, sizeof(group_address)),
                0);
        }
        configure_key(listener);
        REQUIRE_EQ(
            srt_listen_callback(
                listener,
                [](void* opaque, SRTSOCKET socket, int, const sockaddr*,
                    const char*) -> int {
                    auto& fixture = *static_cast<AdmissionFixture*>(opaque);
                    ++fixture.calls;
                    fixture.last_admitted = socket;
                    if (fixture.close_accepts_next.exchange(false))
                        ListenerRuntimeTestAccess::close_accepts(
                            *fixture.listener_record()->listener_runtime);
                    if (fixture.reject_next.exchange(false))
                        return -1;
                    std::int32_t group_type = SRT_GTYPE_UNDEFINED;
                    int size = sizeof(group_type);
                    if (srt_getsockflag(
                            socket, SRTO_GROUPTYPE, &group_type, &size)
                        != 0)
                        return -1;
                    if (group_type != SRT_GTYPE_UNDEFINED) {
                        const std::uint64_t domain = 11;
                        return srt_setsockflag(socket,
                            SRTO_ROBOTWEAX_GROUPDOMAIN, &domain,
                            sizeof(domain));
                    }
                    return 0;
                },
                this),
            0);
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            0);
        int length = sizeof(address);
        REQUIRE_EQ(srt_getsockname(listener,
                       reinterpret_cast<sockaddr*>(&address), &length),
            0);
        REQUIRE_EQ(srt_listen(listener, 1), 0);
    }
    ~AdmissionFixture()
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
    void configure_key(SRTSOCKET socket)
    {
        if (encrypted)
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, passphrase,
                           sizeof(passphrase) - 1),
                0);
    }
    SRTSOCKET caller(bool correct_key = true)
    {
        const auto socket = keep(srt_create_socket());
        const int timeout = 300;
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        if (correct_key)
            configure_key(socket);
        return socket;
    }
    int connect(SRTSOCKET socket)
    {
        return srt_connect(
            socket, reinterpret_cast<sockaddr*>(&address), sizeof(address));
    }
    template <class Predicate> void wait(Predicate predicate)
    {
        const auto deadline = std::chrono::steady_clock::now() + 3s;
        bool ready = predicate();
        while (!ready && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::yield();
            ready = predicate();
        }
        REQUIRE(ready);
    }
    std::shared_ptr<SocketRecord> listener_record()
    {
        return SocketRegistry::instance().find(listener);
    }
};
}

TEST(listener_admission_callback_rejection_releases_accept_reservation)
{
    AdmissionFixture fixture;
    fixture.reject_next = true;
    REQUIRE_EQ(fixture.connect(fixture.caller()), SRT_ERROR);
    REQUIRE_EQ(fixture.calls.load(), 1U);
    REQUIRE_EQ(fixture.connect(fixture.caller()), 0);
    fixture.keep(srt_accept(fixture.listener, nullptr, nullptr));
    REQUIRE_EQ(fixture.calls.load(), 2U);
}

TEST(listener_admission_crypto_failure_releases_accept_reservation)
{
    AdmissionFixture fixture {false, true};
    REQUIRE_EQ(fixture.connect(fixture.caller(false)), SRT_ERROR);
    REQUIRE_EQ(fixture.connect(fixture.caller()), 0);
    fixture.keep(srt_accept(fixture.listener, nullptr, nullptr));
    REQUIRE_EQ(fixture.calls.load(), 2U);
}

TEST(listener_admission_full_backlog_preserves_existing_group_members)
{
    AdmissionFixture fixture {true};
    const auto group = fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    auto first = srt_prepare_endpoint(nullptr,
        reinterpret_cast<sockaddr*>(&fixture.address), sizeof(fixture.address));
    REQUIRE(srt_connect_group(group, &first, 1) != SRT_ERROR);
    const auto listener = fixture.listener_record();
    REQUIRE(listener);
    fixture.wait([&] {
        return listener->pending_accepts.load() == 1U;
    });
    auto second = srt_prepare_endpoint(nullptr,
        reinterpret_cast<sockaddr*>(&fixture.address), sizeof(fixture.address));
    REQUIRE(srt_connect_group(group, &second, 1) != SRT_ERROR);
    fixture.wait([&] {
        return srt_getsockstate(second.id) != SRTS_CONNECTING;
    });
    REQUIRE_EQ(srt_getsockstate(second.id), SRTS_CONNECTED);
    REQUIRE_EQ(listener->pending_accepts.load(), 1U);
    const auto mirror =
        fixture.keep(srt_accept(fixture.listener, nullptr, nullptr));
    const auto record = GroupRegistry::instance().find(mirror);
    REQUIRE(record);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE_EQ(record->members.size(), 2U);
    }
    REQUIRE_EQ(fixture.calls.load(), 2U);
    // Additional-member non-publication releases the capacity for a new group.
    const auto next = fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    auto endpoint = srt_prepare_endpoint(nullptr,
        reinterpret_cast<sockaddr*>(&fixture.address), sizeof(fixture.address));
    REQUIRE(srt_connect_group(next, &endpoint, 1) != SRT_ERROR);
    fixture.keep(srt_accept(fixture.listener, nullptr, nullptr));
}

TEST(listener_admission_full_backlog_rejects_first_member_of_another_group)
{
    AdmissionFixture fixture {true};
    const auto first = fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    auto endpoint = srt_prepare_endpoint(nullptr,
        reinterpret_cast<sockaddr*>(&fixture.address), sizeof(fixture.address));
    REQUIRE(srt_connect_group(first, &endpoint, 1) != SRT_ERROR);
    const auto listener = fixture.listener_record();
    REQUIRE(listener);
    fixture.wait([&] {
        return listener->pending_accepts.load() == 1U;
    });
    const auto second = fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    const int timeout = 300;
    REQUIRE_EQ(
        srt_setsockflag(second, SRTO_CONNTIMEO, &timeout, sizeof(timeout)), 0);
    auto excess = srt_prepare_endpoint(nullptr,
        reinterpret_cast<sockaddr*>(&fixture.address), sizeof(fixture.address));
    REQUIRE_EQ(srt_connect_group(second, &excess, 1), SRT_ERROR);
    REQUIRE_EQ(listener->pending_accepts.load(), 1U);
    REQUIRE_EQ(fixture.calls.load(), 1U);
    fixture.keep(srt_accept(fixture.listener, nullptr, nullptr));
    const auto next = fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    auto retry = srt_prepare_endpoint(nullptr,
        reinterpret_cast<sockaddr*>(&fixture.address), sizeof(fixture.address));
    REQUIRE(srt_connect_group(next, &retry, 1) != SRT_ERROR);
    fixture.keep(srt_accept(fixture.listener, nullptr, nullptr));
}

namespace {
struct FullListener {
    AdmissionFixture fixture;
    SRTSOCKET group = SRT_INVALID_SOCK;
    SRTSOCKET mirror = SRT_INVALID_SOCK;
    std::shared_ptr<SocketRecord> listener;
    std::shared_ptr<ListenerRuntime> runtime;
    std::shared_ptr<DatagramChannel> channel;
    std::uint32_t sequence = 0;
    bool dispatch = false;

    explicit FullListener(bool multicast = false, bool encrypted = false)
        : fixture(!multicast, encrypted, multicast)
        , dispatch(multicast)
    {
        group = fixture.keep(srt_create_group(
            multicast ? ROBOTWEAX_SRT_GTYPE_MULTICAST : SRT_GTYPE_BROADCAST));
        if (encrypted)
            fixture.configure_key(group);
        if (multicast) {
            REQUIRE_EQ(fixture.connect(fixture.caller()), 0);
        } else {
            auto endpoint = srt_prepare_endpoint(nullptr,
                reinterpret_cast<sockaddr*>(&fixture.address),
                sizeof(fixture.address));
            REQUIRE(srt_connect_group(group, &endpoint, 1) != SRT_ERROR);
        }
        listener = fixture.listener_record();
        REQUIRE(listener);
        fixture.wait([&] {
            return listener->pending_accepts.load() == 1U;
        });
        runtime = listener->listener_runtime;
        REQUIRE(runtime);
        fixture.wait([&] {
            return ListenerRuntimeTestAccess::pause_results(*runtime);
        });
        channel = listener->channel;
        REQUIRE(channel);
        // Synthetic post-cookie peers have no UDP receiver. Suppress their
        // replies so ICMP errors cannot affect the real listener on Windows.
        channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint peer,
                void* opaque) noexcept -> UdpIoResult {
                if (peer.port >= 10000 && peer.port <= 17000)
                    return {.bytes_transferred = bytes.size()};
                return static_cast<DatagramChannel*>(opaque)->socket.send_to(
                    bytes, peer);
            },
            channel.get());
        const auto member =
            SocketRegistry::instance().find(fixture.last_admitted.load());
        REQUIRE(member);
        {
            std::lock_guard lock(member->mutex);
            mirror = member->group_id;
        }
        const auto peer_group = GroupRegistry::instance().find(group);
        REQUIRE(peer_group);
        {
            std::lock_guard lock(peer_group->mutex);
            sequence = peer_group->initial_sequence;
        }
    }
    ~FullListener()
    {
        if (channel)
            channel->set_send_hook_for_testing(nullptr, nullptr);
        if (runtime)
            ListenerRuntimeTestAccess::resume_results(*runtime);
    }
    ListenerHandshakeAdmission proposal(IpEndpoint peer, SRTSOCKET peer_group,
        SRT_GROUP_TYPE type = SRT_GTYPE_BROADCAST)
    {
        StatelessListenerHandshakeRouter::Configuration configuration;
        {
            std::lock_guard lock(listener->mutex);
            configuration.listener_socket_id = listener->protocol_socket_id;
            configuration.cookie_secret = listener->listener_cookie_secret;
        }
        ListenerHandshakeAdmissionSteps steps {configuration};
        HandshakeEnvelope envelope;
        envelope.peer = peer;
        envelope.message.packet.version = handshake_version_4;
        envelope.message.packet.extension_field = udt_datagram_socket_type;
        envelope.message.packet.request = HandshakeRequest::induction;
        envelope.message.packet.socket_id = 0x123456U;
        envelope.message.packet.initial_sequence = SequenceNumber {sequence};
        envelope.message.packet.maximum_transmission_unit = 1500;
        envelope.message.packet.flow_window = 8192;
        const auto induction = steps.receive(envelope, 0);
        REQUIRE_EQ(induction.kind, ListenerHandshakeAdmissionStepKind::send);
        envelope.control.destination_socket_id =
            configuration.listener_socket_id;
        envelope.message.packet.version = handshake_version_5;
        envelope.message.packet.request = HandshakeRequest::conclusion;
        envelope.message.packet.syn_cookie =
            induction.response.packet.syn_cookie;
        envelope.message.packet.extension_field = 1U;
        envelope.message.has_handshake_extension = true;
        envelope.message.extension_type =
            HandshakeExtensionType::handshake_request;
        envelope.message.extension_parameters =
            SocketOptions {}.handshake_parameters();
        envelope.message.has_group_membership = true;
        envelope.message.group_membership.group_id =
            static_cast<std::uint32_t>(peer_group);
        envelope.message.group_membership.type = dispatch
            ? GroupType::multicast
            : (type == SRT_GTYPE_BROADCAST ? GroupType::broadcast
                                           : GroupType::backup);
        const auto admitted = steps.receive(envelope, 0);
        REQUIRE_EQ(admitted.kind, ListenerHandshakeAdmissionStepKind::admit);
        return admitted.admission;
    }
    ListenerConnectionSetupActorResult take_result()
    {
        const auto actor = ListenerRuntimeTestAccess::actor(*runtime);
        REQUIRE(actor);
        fixture.wait([&] {
            return actor->snapshot().queued_results != 0U;
        });
        ListenerConnectionSetupActorResult result;
        REQUIRE(actor->try_pop(result));
        return result;
    }
    void rejected_attempt(IpEndpoint peer,
        std::chrono::steady_clock::time_point time, bool admitted)
    {
        const auto before = fixture.calls.load();
        const auto registered = SocketRegistry::instance().size();
        fixture.reject_next = true;
        const auto incoming = ListenerRuntimeTestAccess::admit(
            *runtime, listener, proposal(peer, group), time);
        if (admitted) {
            REQUIRE(incoming != SRT_INVALID_SOCK);
            auto result = take_result();
            REQUIRE_EQ(
                result.setup.outcome, ListenerConnectionSetupOutcome::rejected);
            (void)ListenerRuntimeTestAccess::complete(*runtime, result);
        } else {
            REQUIRE_EQ(incoming, SRT_INVALID_SOCK);
            REQUIRE_EQ(last_error().code, SRT_EASYNCRCV);
            REQUIRE(!ListenerRuntimeTestAccess::actor(*runtime));
        }
        REQUIRE_EQ(fixture.calls.load(), before + (admitted ? 1U : 0U));
        REQUIRE_EQ(SocketRegistry::instance().size(), registered);
        REQUIRE_EQ(listener->pending_accepts.load(), 1U);
    }
};
}

static void exercise_source_overflow_budget(bool multicast)
{
    FullListener test {multicast};
    const auto now = std::chrono::steady_clock::time_point {};
    for (unsigned index = 0; index < ListenerAdmissionBudget::source_burst;
        ++index)
        test.rejected_attempt(
            IpEndpoint::loopback(static_cast<std::uint16_t>(10000 + index)),
            now, true);
    test.rejected_attempt(IpEndpoint::loopback(11000), now, false);
    test.rejected_attempt(IpEndpoint::loopback(11001), now, false);
    test.rejected_attempt(IpEndpoint::loopback(11002), now + 1s, true);
}

static void exercise_global_overflow_budget(bool multicast)
{
    FullListener test {multicast};
    const auto now = std::chrono::steady_clock::time_point {};
    for (unsigned index = 0; index < ListenerAdmissionBudget::global_burst;
        ++index) {
        auto peer =
            IpEndpoint::loopback(static_cast<std::uint16_t>(12000 + index));
        peer.address[3] = static_cast<std::uint8_t>(1 + index / 16);
        test.rejected_attempt(peer, now, true);
    }
    auto peer = IpEndpoint::loopback(13000);
    peer.address[3] = 20;
    test.rejected_attempt(peer, now, false);
    test.rejected_attempt(peer, now + 1s, true);
}

TEST(listener_admission_unknown_bonding_group_drops_before_callback)
{
    FullListener test;
    const auto unknown =
        test.fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    const auto before = test.fixture.calls.load();
    const auto registered = SocketRegistry::instance().size();
    REQUIRE_EQ(ListenerRuntimeTestAccess::admit(*test.runtime, test.listener,
                   test.proposal(IpEndpoint::loopback(14000), unknown), {}),
        SRT_INVALID_SOCK);
    REQUIRE_EQ(test.fixture.calls.load(), before);
    REQUIRE_EQ(SocketRegistry::instance().size(), registered);
    REQUIRE(!ListenerRuntimeTestAccess::actor(*test.runtime));
}

TEST(listener_admission_unknown_bonding_group_consumes_the_source_budget)
{
    FullListener test;
    const auto unknown =
        test.fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    const auto now = std::chrono::steady_clock::time_point {};
    const auto source = IpEndpoint::loopback(14100);
    const auto before = test.fixture.calls.load();
    // Each proposal for an unknown group is refused, and each costs a token.
    for (unsigned index = 0; index < ListenerAdmissionBudget::source_burst;
        ++index) {
        REQUIRE_EQ(ListenerRuntimeTestAccess::admit(*test.runtime,
                       test.listener, test.proposal(source, unknown), now),
            SRT_INVALID_SOCK);
        REQUIRE_EQ(last_error().code, SRT_EASYNCRCV);
    }
    REQUIRE_EQ(test.fixture.calls.load(), before);
    // The same source has no token left, even for a group the listener knows.
    test.rejected_attempt(source, now, false);
    // Another address is not affected, and the first one recovers with time.
    auto other = IpEndpoint::loopback(14101);
    other.address[3] = 20;
    test.rejected_attempt(other, now, true);
    test.rejected_attempt(source, now + 1s, true);
}

TEST(
    listener_admission_encrypted_bonding_overflow_charges_the_crypto_budget_once)
{
    FullListener test {false, true};
    const auto unknown =
        test.fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    const auto now = std::chrono::steady_clock::time_point {};
    // A known group: each token of the source admits exactly one proposal,
    // so the overflow path and the crypto path do not both charge.
    // The fixture's own member came from 127.0.0.1 and used a token there.
    auto source = IpEndpoint::loopback(14200);
    source.address[3] = 22;
    for (unsigned index = 0; index < ListenerAdmissionBudget::source_burst;
        ++index)
        test.rejected_attempt(source, now, true);
    test.rejected_attempt(source, now, false);
    // An unknown group costs a token of the same budget.
    auto other = IpEndpoint::loopback(14201);
    other.address[3] = 21;
    for (unsigned index = 0; index < ListenerAdmissionBudget::source_burst;
        ++index) {
        REQUIRE_EQ(ListenerRuntimeTestAccess::admit(*test.runtime,
                       test.listener, test.proposal(other, unknown), now),
            SRT_INVALID_SOCK);
        REQUIRE_EQ(last_error().code, SRT_EASYNCRCV);
    }
    test.rejected_attempt(other, now, false);
}

TEST(listener_admission_existing_mirror_preflight_respects_listener_bonds)
{
    FullListener test;
    const auto other = test.fixture.keep(srt_create_socket());
    auto& registry = GroupRegistry::instance();
    REQUIRE(registry.has_existing_mirror(
        test.fixture.listener, test.group, SRT_GTYPE_BROADCAST));
    REQUIRE(
        !registry.has_existing_mirror(other, test.group, SRT_GTYPE_BROADCAST));
    REQUIRE(!registry.has_existing_mirror(
        test.fixture.listener, test.group, SRT_GTYPE_BACKUP));
    REQUIRE(!registry.has_existing_mirror(
        test.fixture.listener, test.mirror, SRT_GTYPE_BROADCAST));
    REQUIRE(registry.bond_listeners({test.fixture.listener, other}, 12345));
    REQUIRE(
        registry.has_existing_mirror(other, test.group, SRT_GTYPE_BROADCAST));
    registry.close(test.mirror);
    REQUIRE(
        !registry.has_existing_mirror(other, test.group, SRT_GTYPE_BROADCAST));
}

TEST(listener_admission_changed_group_result_cannot_attach_without_capacity)
{
    FullListener test;
    const auto incoming =
        ListenerRuntimeTestAccess::admit(*test.runtime, test.listener,
            test.proposal(IpEndpoint::loopback(15000), test.group), {});
    REQUIRE(incoming != SRT_INVALID_SOCK);
    auto result = test.take_result();
    REQUIRE_EQ(result.setup.outcome, ListenerConnectionSetupOutcome::connected);
    REQUIRE(result.runtime.has_peer_group_membership);
    // Inject a negotiated result that no longer matches its original group
    // claim. The production completion boundary must recheck accept capacity.
    result.runtime.has_peer_group_membership = false;
    REQUIRE_EQ(
        ListenerRuntimeTestAccess::complete(*test.runtime, result), SRT_ENOBUF);
    REQUIRE(!SocketRegistry::instance().find(incoming));
    REQUIRE_EQ(test.listener->pending_accepts.load(), 1U);
}

TEST(listener_admission_closed_accept_queue_reports_closed_during_completion)
{
    FullListener test;
    // Free the existing queued accept so this ordinary setup owns a slot.
    test.fixture.keep(srt_accept(test.fixture.listener, nullptr, nullptr));
    auto admission = test.proposal(IpEndpoint::loopback(16000), test.group);
    admission.conclusion.message.has_group_membership = false;
    const auto incoming = ListenerRuntimeTestAccess::admit(
        *test.runtime, test.listener, admission, {});
    REQUIRE(incoming != SRT_INVALID_SOCK);
    auto result = test.take_result();
    REQUIRE_EQ(result.setup.outcome, ListenerConnectionSetupOutcome::connected);
    ListenerRuntimeTestAccess::close_accepts(*test.runtime);
    REQUIRE_EQ(ListenerRuntimeTestAccess::complete(*test.runtime, result),
        SRT_ESCLOSED);
    REQUIRE(!SocketRegistry::instance().find(incoming));
}

TEST(listener_admission_bonding_overflow_exhausts_source_budget_before_callback)
{
    exercise_source_overflow_budget(false);
}
TEST(listener_admission_bonding_overflow_exhausts_global_budget_before_callback)
{
    exercise_global_overflow_budget(false);
}
TEST(
    listener_admission_multicast_overflow_exhausts_source_budget_before_callback)
{
    exercise_source_overflow_budget(true);
}
TEST(
    listener_admission_multicast_overflow_exhausts_global_budget_before_callback)
{
    exercise_global_overflow_budget(true);
}
TEST(listener_admission_closed_queue_reports_closed_for_first_group_member)
{
    FullListener test;
    test.fixture.keep(srt_accept(test.fixture.listener, nullptr, nullptr));
    const auto group = test.fixture.keep(srt_create_group(SRT_GTYPE_BROADCAST));
    test.fixture.close_accepts_next = true;
    const auto incoming = ListenerRuntimeTestAccess::admit(*test.runtime,
        test.listener, test.proposal(IpEndpoint::loopback(17000), group), {});
    REQUIRE(incoming != SRT_INVALID_SOCK);
    auto result = test.take_result();
    REQUIRE_EQ(result.setup.outcome, ListenerConnectionSetupOutcome::rejected);
    REQUIRE_EQ(ListenerRuntimeTestAccess::complete(*test.runtime, result),
        SRT_ESCLOSED);
    REQUIRE(!SocketRegistry::instance().find(incoming));
}

namespace {

UdpIoResult accept_in_memory_datagram(
    std::span<const std::byte> bytes, IpEndpoint, void*) noexcept
{
    return {.bytes_transferred = bytes.size()};
}

struct SaturationWorkGate {
    std::mutex mutex;
    std::condition_variable changed;
    std::size_t started = 0;
    std::size_t drained = 0;
    bool released = false;

    static void block(void* opaque) noexcept
    {
        auto& gate = *static_cast<SaturationWorkGate*>(opaque);
        std::unique_lock lock(gate.mutex);
        ++gate.started;
        gate.changed.notify_all();
        gate.changed.wait(lock, [&gate] {
            return gate.released;
        });
    }

    static void count(void* opaque) noexcept
    {
        auto& gate = *static_cast<SaturationWorkGate*>(opaque);
        {
            std::lock_guard lock(gate.mutex);
            ++gate.drained;
        }
        gate.changed.notify_all();
    }

    void release() noexcept
    {
        {
            std::lock_guard lock(mutex);
            released = true;
        }
        changed.notify_all();
    }
};

SRTSOCKET start_in_memory_listener(int backlog = 2)
{
    const SRTSOCKET handle = srt_create_socket();
    REQUIRE(handle != SRT_INVALID_SOCK);
    sockaddr_in local_addr {};
    local_addr.sin_family = AF_INET;
    local_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(handle, reinterpret_cast<const sockaddr*>(&local_addr),
                   sizeof(local_addr)),
        0);
    const auto record = SocketRegistry::instance().find(handle);
    REQUIRE(record != nullptr);
    std::shared_ptr<DatagramChannel> channel;
    {
        std::lock_guard lock(record->mutex);
        channel = record->channel;
    }
    REQUIRE(channel != nullptr);
    channel->set_send_hook_for_testing(accept_in_memory_datagram, nullptr);
    REQUIRE_EQ(listen_socket(record, backlog), 0);
    return handle;
}

void push_valid_hsv5_handshake(const std::shared_ptr<SocketRecord>& listener,
    IpEndpoint peer, std::uint32_t caller_socket_id, std::uint32_t sequence)
{
    StatelessListenerHandshakeRouter::Configuration configuration {};
    std::shared_ptr<HandshakeInbox> inbox;
    {
        std::lock_guard lock(listener->mutex);
        configuration.listener_socket_id = listener->protocol_socket_id;
        configuration.cookie_secret = listener->listener_cookie_secret;
        inbox = listener->listener_inbox;
    }
    REQUIRE(inbox != nullptr);
    const std::uint64_t window = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count()
        / 60);
    ListenerHandshakeAdmissionSteps steps {configuration};
    HandshakeEnvelope envelope {};
    envelope.peer = peer;
    envelope.message.packet.version = handshake_version_4;
    envelope.message.packet.extension_field = udt_datagram_socket_type;
    envelope.message.packet.request = HandshakeRequest::induction;
    envelope.message.packet.socket_id = caller_socket_id;
    envelope.message.packet.initial_sequence = SequenceNumber {sequence};
    envelope.message.packet.maximum_transmission_unit = 1500;
    envelope.message.packet.flow_window = 8192;
    const auto induction = steps.receive(envelope, window);
    REQUIRE_EQ(induction.kind, ListenerHandshakeAdmissionStepKind::send);

    envelope.control.destination_socket_id = configuration.listener_socket_id;
    envelope.message.packet.version = handshake_version_5;
    envelope.message.packet.request = HandshakeRequest::conclusion;
    envelope.message.packet.syn_cookie = induction.response.packet.syn_cookie;
    envelope.message.packet.extension_field = 1U;
    envelope.message.has_handshake_extension = true;
    envelope.message.extension_type = HandshakeExtensionType::handshake_request;
    envelope.message.extension_parameters =
        SocketOptions {}.handshake_parameters();
    REQUIRE(inbox->push(envelope));
}

} // namespace

TEST(
    listener_runtime_recovers_after_work_executor_saturation_and_cancels_on_close)
{
    REQUIRE_EQ(srt_startup(), 0);
    struct Cleanup {
        std::vector<SRTSOCKET> sockets;
        std::shared_ptr<SaturationWorkGate> gate;
        ~Cleanup()
        {
            if (gate != nullptr)
                gate->release();
            for (const auto socket : sockets)
                (void)srt_close(socket);
            (void)srt_cleanup();
        }
        SRTSOCKET keep(SRTSOCKET socket)
        {
            sockets.push_back(socket);
            return socket;
        }
    } cleanup;

    const SRTSOCKET listener = cleanup.keep(start_in_memory_listener());
    const SRTSOCKET closing_listener = cleanup.keep(start_in_memory_listener());
    const auto listener_record = SocketRegistry::instance().find(listener);
    const auto closing_record =
        SocketRegistry::instance().find(closing_listener);
    REQUIRE(listener_record != nullptr);
    REQUIRE(closing_record != nullptr);

    const auto executor = acquire_runtime_work_executor();
    REQUIRE(executor != nullptr);
    const auto baseline = executor->snapshot();
    cleanup.gate = std::make_shared<SaturationWorkGate>();

    for (std::size_t i = 0; i < baseline.worker_count; ++i) {
        REQUIRE_EQ(executor->submit({.function = SaturationWorkGate::block,
                       .context = cleanup.gate}),
            RuntimeWorkExecutor::SubmitStatus::accepted);
    }
    {
        std::unique_lock lock(cleanup.gate->mutex);
        REQUIRE(cleanup.gate->changed.wait_for(lock, 5s, [&] {
            return cleanup.gate->started == baseline.worker_count;
        }));
    }
    for (std::size_t i = 0; i < baseline.queue_capacity; ++i) {
        REQUIRE_EQ(executor->submit({.function = SaturationWorkGate::count,
                       .context = cleanup.gate}),
            RuntimeWorkExecutor::SubmitStatus::accepted);
    }

    push_valid_hsv5_handshake(
        listener_record, IpEndpoint::loopback(28'001), 0x220001U, 1'000U);
    push_valid_hsv5_handshake(
        closing_record, IpEndpoint::loopback(28'002), 0x220002U, 2'000U);

    {
        const auto saturation_deadline = std::chrono::steady_clock::now() + 5s;
        while (executor->snapshot().coalesced_queued < 2U
            && std::chrono::steady_clock::now() < saturation_deadline) {
            std::this_thread::yield();
        }
    }
    const auto saturated = executor->snapshot();
    REQUIRE_EQ(saturated.coalesced_queued, 2U);
    REQUIRE(saturated.rejected_full >= baseline.rejected_full + 2U);

    // Closing a listener while saturated unlinks its coalesced work without
    // blocking on the stalled executor workers.
    REQUIRE_EQ(srt_close(closing_listener), 0);
    REQUIRE_EQ(executor->snapshot().coalesced_queued, 1U);

    cleanup.gate->release();
    {
        const auto accept_deadline = std::chrono::steady_clock::now() + 5s;
        while (listener_record->pending_accepts.load() != 1U
            && std::chrono::steady_clock::now() < accept_deadline) {
            std::this_thread::yield();
        }
    }
    REQUIRE_EQ(listener_record->pending_accepts.load(), 1U);
    const SRTSOCKET accepted =
        cleanup.keep(srt_accept(listener, nullptr, nullptr));
    REQUIRE(accepted != SRT_INVALID_SOCK);
    REQUIRE_EQ(srt_getsockstate(accepted), SRTS_CONNECTED);
}

TEST(
    listener_concurrent_close_rolls_back_new_mirror_and_coordinated_dispatch_groups)
{
    for (const bool coordinated_dispatch : {false, true}) {
        REQUIRE_EQ(srt_startup(), 0);
        struct Cleanup {
            std::vector<SRTSOCKET> handles;
            std::shared_ptr<ListenerRuntime> runtime;
            ~Cleanup()
            {
                if (runtime != nullptr)
                    ListenerRuntimeTestAccess::resume_results(*runtime);
                for (const auto handle : handles)
                    (void)srt_close(handle);
                (void)srt_cleanup();
            }
            SRTSOCKET keep(SRTSOCKET handle)
            {
                REQUIRE(handle != SRT_INVALID_SOCK);
                handles.push_back(handle);
                return handle;
            }
        } cleanup;

        const SRTSOCKET listener = cleanup.keep(srt_create_socket());
        if (!coordinated_dispatch) {
            const bool enabled = true;
            REQUIRE_EQ(srt_setsockflag(listener, SRTO_GROUPCONNECT, &enabled,
                           sizeof(enabled)),
                0);
        }
        REQUIRE_EQ(
            srt_listen_callback(
                listener,
                [](void*, SRTSOCKET socket, int, const sockaddr*,
                    const char*) -> int {
                    const std::uint64_t domain = 77;
                    if (srt_setsockflag(socket, SRTO_ROBOTWEAX_GROUPDOMAIN,
                            &domain, sizeof(domain))
                        != 0)
                        return -1;
                    std::int32_t group_type = SRT_GTYPE_UNDEFINED;
                    int size = sizeof(group_type);
                    if (srt_getsockflag(
                            socket, SRTO_GROUPTYPE, &group_type, &size)
                        != 0)
                        return -1;
                    if (group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST) {
                        constexpr char key[] = "stream-alpha";
                        return srt_setsockflag(socket, SRTO_ROBOTWEAX_MULTICAST,
                            key, sizeof(key) - 1);
                    }
                    return 0;
                },
                nullptr),
            0);

        sockaddr_in local_addr {};
        local_addr.sin_family = AF_INET;
        local_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&local_addr),
                sizeof(local_addr)),
            0);
        const auto listener_record = SocketRegistry::instance().find(listener);
        REQUIRE(listener_record != nullptr);
        std::shared_ptr<DatagramChannel> channel;
        {
            std::lock_guard lock(listener_record->mutex);
            channel = listener_record->channel;
        }
        REQUIRE(channel != nullptr);
        channel->set_send_hook_for_testing(accept_in_memory_datagram, nullptr);
        REQUIRE_EQ(listen_socket(listener_record, 2), 0);

        auto transmit_channel = std::make_shared<DatagramChannel>();
        transmit_channel->set_send_hook_for_testing(
            accept_in_memory_datagram, nullptr);
        if (coordinated_dispatch) {
            std::lock_guard lock(listener_record->mutex);
            IpEndpoint mcast_group {};
            mcast_group.family = IpAddressFamily::ipv4;
            mcast_group.address = {239, 255, 133, 14};
            mcast_group.port = 21'500;
            listener_record->public_options.multicast_group = mcast_group;
            listener_record->public_options.multicast_group_set = true;
            listener_record->public_options.multicast_independent = true;
            listener_record->public_options.multicast_coordinated = true;
            listener_record->public_options.multicast_source_set = true;
            listener_record->public_options.maximum_bandwidth_bytes_per_second =
                1'000'000;
            listener_record->multicast_transmit_channel = transmit_channel;
            listener_record->multicast_transmit_source =
                IpEndpoint::loopback(18'201);
        }

        cleanup.runtime = listener_record->listener_runtime;
        REQUIRE(cleanup.runtime != nullptr);
        {
            const auto pause_deadline = std::chrono::steady_clock::now() + 5s;
            while (!ListenerRuntimeTestAccess::pause_results(*cleanup.runtime)
                && std::chrono::steady_clock::now() < pause_deadline) {
                std::this_thread::yield();
            }
        }

        const auto scheduler = acquire_runtime_scheduler();
        REQUIRE(scheduler != nullptr);
        const std::size_t baseline_services =
            scheduler->snapshot().services_reserved;

        const SRTSOCKET peer_group = cleanup.keep(srt_create_group(
            coordinated_dispatch ? ROBOTWEAX_SRT_GTYPE_MULTICAST
                                 : SRT_GTYPE_BROADCAST));
        StatelessListenerHandshakeRouter::Configuration router_cfg {};
        {
            std::lock_guard lock(listener_record->mutex);
            router_cfg.listener_socket_id = listener_record->protocol_socket_id;
            router_cfg.cookie_secret = listener_record->listener_cookie_secret;
        }
        ListenerHandshakeAdmissionSteps steps {router_cfg};
        HandshakeEnvelope envelope {};
        envelope.peer = IpEndpoint::loopback(28'300);
        envelope.message.packet.version = handshake_version_4;
        envelope.message.packet.extension_field = udt_datagram_socket_type;
        envelope.message.packet.request = HandshakeRequest::induction;
        envelope.message.packet.socket_id = 0x330001U;
        envelope.message.packet.initial_sequence = SequenceNumber {5'000U};
        envelope.message.packet.maximum_transmission_unit = 1500;
        envelope.message.packet.flow_window = 8192;
        const auto induction = steps.receive(envelope, 0);
        REQUIRE_EQ(induction.kind, ListenerHandshakeAdmissionStepKind::send);

        envelope.control.destination_socket_id = router_cfg.listener_socket_id;
        envelope.message.packet.version = handshake_version_5;
        envelope.message.packet.request = HandshakeRequest::conclusion;
        envelope.message.packet.syn_cookie =
            induction.response.packet.syn_cookie;
        envelope.message.packet.extension_field = 1U;
        envelope.message.has_handshake_extension = true;
        envelope.message.extension_type =
            HandshakeExtensionType::handshake_request;
        envelope.message.extension_parameters =
            SocketOptions {}.handshake_parameters();
        envelope.message.has_group_membership = true;
        envelope.message.group_membership.group_id =
            static_cast<std::uint32_t>(peer_group);
        envelope.message.group_membership.type =
            coordinated_dispatch ? GroupType::multicast : GroupType::broadcast;
        if (coordinated_dispatch) {
            envelope.message.has_multicast_source = true;
            envelope.message.multicast_source.kind = MulticastSourceKind::offer;
        }
        const auto admitted_step = steps.receive(envelope, 0);
        REQUIRE_EQ(
            admitted_step.kind, ListenerHandshakeAdmissionStepKind::admit);

        const SRTSOCKET incoming = ListenerRuntimeTestAccess::admit(
            *cleanup.runtime, listener_record, admitted_step.admission, {});
        REQUIRE(incoming != SRT_INVALID_SOCK);
        const auto setup_actor =
            ListenerRuntimeTestAccess::actor(*cleanup.runtime);
        REQUIRE(setup_actor != nullptr);
        {
            const auto setup_deadline = std::chrono::steady_clock::now() + 5s;
            while (setup_actor->snapshot().queued_results == 0U
                && std::chrono::steady_clock::now() < setup_deadline) {
                std::this_thread::yield();
            }
        }
        ListenerConnectionSetupActorResult result {};
        REQUIRE(setup_actor->try_pop(result));
        REQUIRE_EQ(
            result.setup.outcome, ListenerConnectionSetupOutcome::connected);

        SRTSOCKET staged_group = SRT_INVALID_SOCK;
        for (std::size_t i = 0; i < result.setup.hsv5_actions.size; ++i) {
            const auto& action = result.setup.hsv5_actions.values[i];
            if (action.kind == HandshakeActionKind::send
                && action.has_group_membership) {
                staged_group =
                    static_cast<SRTSOCKET>(action.group_membership.group_id);
            }
        }
        REQUIRE(staged_group != SRT_INVALID_SOCK);
        REQUIRE(GroupRegistry::instance().find(staged_group) != nullptr);
        if (coordinated_dispatch) {
            REQUIRE_EQ(scheduler->snapshot().services_reserved,
                baseline_services + 2U);
        }

        // Simulate concurrent listener close after attach_runtime/activate:
        // keep LISTENING past line 7085, then flip to CLOSING via the channel
        // send hook when apply_actions sends the final CONCLUSION response so
        // finish_setup_context observes !listener_is_open.
        channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint,
                void* opaque) noexcept -> UdpIoResult {
                auto& record = *static_cast<SocketRecord*>(opaque);
                std::lock_guard lock(record.mutex);
                record.state = SRTS_CLOSING;
                return {.bytes_transferred = bytes.size()};
            },
            listener_record.get());

        (void)ListenerRuntimeTestAccess::complete(*cleanup.runtime, result);
        {
            std::lock_guard lock(listener_record->mutex);
            listener_record->state = SRTS_LISTENING;
        }
        channel->set_send_hook_for_testing(accept_in_memory_datagram, nullptr);

        REQUIRE(SocketRegistry::instance().find(incoming) == nullptr);
        REQUIRE(GroupRegistry::instance().find(staged_group) == nullptr);
        REQUIRE_EQ(
            GroupRegistry::instance().state(staged_group), SRTS_NONEXIST);
        REQUIRE_EQ(scheduler->snapshot().services_reserved, baseline_services);
    }
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
TEST(caller_post_runtime_hybrid_and_dispatch_failures_detach_runtime_and_routes)
{
    for (const bool fail_in_attach_dispatch : {true, false}) {
        REQUIRE_EQ(srt_startup(), 0);
        struct Cleanup {
            std::vector<SRTSOCKET> handles;
            ~Cleanup()
            {
                for (const auto handle : handles)
                    (void)srt_close(handle);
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
        {
            hybrid::StartupOptions startup {};
            startup.native.owner = std::make_shared<std::byte>();
            startup.native.resolve = [](void*, const hybrid::CredentialRequest&,
                                         hybrid::Authorization&,
                                         std::span<std::byte, 32>) noexcept {
                return false;
            };
            startup.native.revalidate = [](void*,
                                            const hybrid::CredentialRequest&,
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
            startup.membership = {
                IpEndpoint::any(), 2, 100'000, 10'000, 20'000};
            REQUIRE(hybrid::provision_startup(group, std::move(startup)));
        }

        const SRTSOCKET caller = cleanup.keep(srt_create_socket());
        const auto caller_record = SocketRegistry::instance().find(caller);
        const auto group_record = GroupRegistry::instance().find(group);
        REQUIRE(caller_record != nullptr);
        REQUIRE(group_record != nullptr);

        sockaddr_in local_addr {};
        local_addr.sin_family = AF_INET;
        local_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(caller, reinterpret_cast<const sockaddr*>(&local_addr),
                sizeof(local_addr)),
            0);

        struct OutboundCapture {
            std::mutex mutex;
            std::vector<std::vector<std::byte>> datagrams;
        } outbound;
        std::shared_ptr<DatagramChannel> caller_channel;
        {
            std::lock_guard lock(caller_record->mutex);
            caller_channel = caller_record->channel;
        }
        REQUIRE(caller_channel != nullptr);
        caller_channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, IpEndpoint,
                void* opaque) noexcept -> UdpIoResult {
                auto& cap = *static_cast<OutboundCapture*>(opaque);
                std::lock_guard lock(cap.mutex);
                cap.datagrams.emplace_back(bytes.begin(), bytes.end());
                return {.bytes_transferred = bytes.size()};
            },
            &outbound);

        const IpEndpoint peer = IpEndpoint::loopback(29'400);
        sockaddr_in peer_addr {};
        peer_addr.sin_family = AF_INET;
        peer_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        peer_addr.sin_port = htons(peer.port);
        sockaddr_storage peer_storage {};
        std::memcpy(&peer_storage, &peer_addr, sizeof(peer_addr));
        std::uint64_t group_gen = 0;
        std::uint64_t member_gen = 0;
        REQUIRE(GroupRegistry::instance().add_member(
            group, caller, peer_storage, 0U, -1, group_gen, member_gen));

        GroupRegistry::ConnectDescription desc {};
        REQUIRE(GroupRegistry::instance().describe_connect(group, desc));
        {
            std::lock_guard lock(caller_record->mutex);
            caller_record->public_options.receive_synchronous = false;
            caller_record->public_options.multicast_independent = true;
            caller_record->public_options.connection_timeout_milliseconds = 300;
            caller_record->group_id = group;
            caller_record->group_generation = group_gen;
            caller_record->member_generation = member_gen;
            caller_record->group_type = ROBOTWEAX_SRT_GTYPE_MULTICAST;
            caller_record->hybrid_startup_options = desc.hybrid_startup_options;
        }

        REQUIRE_EQ(connect_socket(caller_record,
                       reinterpret_cast<const sockaddr*>(&peer_addr),
                       sizeof(peer_addr)),
            0);

        const auto wait_for_outbound = [&](std::size_t count) {
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            for (;;) {
                {
                    std::lock_guard lock(outbound.mutex);
                    if (outbound.datagrams.size() >= count)
                        return outbound.datagrams[count - 1];
                }
                REQUIRE(std::chrono::steady_clock::now() < deadline);
                std::this_thread::yield();
            }
        };

        const auto inject_datagram = [&](std::span<const std::byte> wire) {
            bool delivered = false;
            auto receive =
                [&](std::span<std::byte> destination) noexcept -> UdpIoResult {
                if (delivered)
                    return {.error = Error::would_block};
                delivered = true;
                std::memcpy(destination.data(), wire.data(), wire.size());
                return {.bytes_transferred = wire.size(), .peer = peer};
            };
            (void)caller_channel->run_once_for_testing(receive);
        };

        const auto caller_induction =
            decode_handshake_datagram(wait_for_outbound(1));
        REQUIRE(caller_induction);

        HandshakeAction induction_reply {};
        induction_reply.kind = HandshakeActionKind::send;
        induction_reply.packet = caller_induction.message.packet;
        induction_reply.packet.version = handshake_version_5;
        induction_reply.packet.extension_field = handshake_srt_magic;
        induction_reply.packet.syn_cookie = 0x5566'7788U;
        induction_reply.packet.socket_id = 0x440001U;
        std::array<std::byte, 512> wire {};
        auto encoded = encode_handshake_datagram(induction_reply,
            PacketTimestamp {100}, caller_record->protocol_socket_id, wire);
        REQUIRE(encoded);
        inject_datagram(std::span {wire}.first(encoded.bytes_written));

        const auto caller_conclusion =
            decode_handshake_datagram(wait_for_outbound(2));
        REQUIRE(caller_conclusion);

        constexpr std::uint32_t dispatch_group_id = 0x4000'5555U;
        HandshakeAction conclusion_reply {};
        conclusion_reply.kind = HandshakeActionKind::send;
        conclusion_reply.packet = caller_conclusion.message.packet;
        conclusion_reply.packet.socket_id = 0x440001U;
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
            239, 255, 133, 15};
        conclusion_reply.multicast_dispatch.multicast_group.port = 21'501;
        conclusion_reply.multicast_dispatch.initial_sequence =
            caller_conclusion.message.packet.initial_sequence.value();
        conclusion_reply.multicast_dispatch.time_to_live = 1;
        conclusion_reply.has_multicast_source = true;
        conclusion_reply.multicast_source.kind =
            MulticastSourceKind::announcement;
        conclusion_reply.multicast_source.group_id = dispatch_group_id;
        conclusion_reply.multicast_source.endpoint =
            IpEndpoint::loopback(29'401);

        if (fail_in_attach_dispatch) {
            // Force attach_dispatch_receiver to fail after attach_runtime.
            std::lock_guard lock(group_record->mutex);
            group_record->dispatch.reset();
        }

        encoded = encode_handshake_datagram(conclusion_reply,
            PacketTimestamp {200}, caller_record->protocol_socket_id, wire);
        REQUIRE(encoded);
        inject_datagram(std::span {wire}.first(encoded.bytes_written));

        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (srt_getsockstate(caller) == SRTS_CONNECTING
            && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(1ms);
        }
        REQUIRE_EQ(srt_getsockstate(caller), SRTS_BROKEN);

        {
            std::lock_guard lock(caller_record->mutex);
            REQUIRE(caller_record->runtime == nullptr);
            REQUIRE(caller_record->hybrid_startup_session == nullptr);
        }
        // Verify neither protocol_socket_id nor dispatch_group_id remains
        // routed on the caller's DatagramChannel.
        REQUIRE(!caller_channel->has_ingress_route(
            dispatch_group_id, nullptr, PacketIngress::unicast_session));
        const std::uint64_t unrouted_before =
            caller_channel->unrouted_datagrams();
        std::array<std::byte, 64> probe {};
        const auto keepalive = encode_reliability_action(
            {.kind = ReliabilityActionKind::keepalive}, PacketTimestamp {300},
            caller_record->protocol_socket_id, probe);
        REQUIRE(keepalive);
        inject_datagram(std::span {probe}.first(keepalive.bytes_written));
        REQUIRE_EQ(caller_channel->unrouted_datagrams(), unrouted_before + 1U);
        caller_channel->set_send_hook_for_testing(
            accept_in_memory_datagram, nullptr);
    }
}
#endif

TEST(srt_listen_on_a_listening_socket_applies_the_new_backlog)
{
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    REQUIRE_EQ(srt_listen(listener, 1), 0);
    const auto record = SocketRegistry::instance().find(listener);
    REQUIRE(record != nullptr);
    std::shared_ptr<ListenerRuntime> runtime;
    {
        std::lock_guard lock(record->mutex);
        runtime = record->listener_runtime;
    }
    REQUIRE(runtime != nullptr);
    REQUIRE_EQ(ListenerRuntimeTestAccess::accept_capacity(*runtime), 1U);

    // Haivision SRT 1.5.7 only replaces the backlog of a listening socket.
    REQUIRE_EQ(srt_listen(listener, 8), 0);
    REQUIRE_EQ(ListenerRuntimeTestAccess::accept_capacity(*runtime), 8U);
    REQUIRE_EQ(srt_getsockstate(listener), SRTS_LISTENING);
    REQUIRE_EQ(srt_listen(listener, 2), 0);
    REQUIRE_EQ(ListenerRuntimeTestAccess::accept_capacity(*runtime), 2U);
    REQUIRE_EQ(srt_listen(listener, 1'000'000), 0);
    REQUIRE_EQ(ListenerRuntimeTestAccess::accept_capacity(*runtime), 4'096U);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE(record->listener_runtime == runtime);
        REQUIRE_EQ(record->listen_backlog, 1'000'000);
    }
    REQUIRE_EQ(srt_listen(listener, 0), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(ListenerRuntimeTestAccess::accept_capacity(*runtime), 4'096U);

    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(srt_listen_applies_the_backlog_after_an_overlapping_start)
{
    REQUIRE_EQ(srt_startup(), 0);
    const SRTSOCKET listener = srt_create_socket();
    REQUIRE(listener != SRT_INVALID_SOCK);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    const auto record = SocketRegistry::instance().find(listener);
    REQUIRE(record != nullptr);

    struct ConcurrentListen {
        SRTSOCKET handle;
        int result = SRT_ERROR;
    } other {listener};
    // Both calls observe a bound socket. The second publishes the listener
    // while the first is still preparing its own startup.
    REQUIRE_EQ(listen_socket(
                   record, 8,
                   [](void* context) noexcept {
                       auto& pending = *static_cast<ConcurrentListen*>(context);
                       pending.result = srt_listen(pending.handle, 1);
                   },
                   &other),
        0);
    REQUIRE_EQ(other.result, 0);
    REQUIRE_EQ(srt_getsockstate(listener), SRTS_LISTENING);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE(record->listener_runtime != nullptr);
        REQUIRE_EQ(ListenerRuntimeTestAccess::accept_capacity(
                       *record->listener_runtime),
            8U);
        REQUIRE_EQ(record->listen_backlog, 8);
    }

    REQUIRE_EQ(srt_close(listener), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}
