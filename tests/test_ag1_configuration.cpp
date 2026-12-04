// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_configuration.hpp"
#include "compat/ag1_observer.hpp"
#include "compat/group_registry.hpp"
#include "compat/socket_registry.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include <limits>
#include <vector>
using namespace robotweax::srt;
using namespace robotweax::srt::compat;
using namespace robotweax::srt::compat::ag1;
namespace {
struct Fixture {
    SRTSOCKET group = SRT_INVALID_SOCK;
    std::array<SRTSOCKET, 2> sockets {SRT_INVALID_SOCK, SRT_INVALID_SOCK};
    std::array<SRT_SOCKGROUPCONFIG, 2> endpoints {};
    Fixture()
    {
        REQUIRE_EQ(srt_startup(), 0);
        group = srt_create_group(SRT_GTYPE_BACKUP);
        REQUIRE(group != SRT_INVALID_SOCK);
        for (unsigned i = 0; i < 2; ++i) {
            sockets[i] = srt_create_socket();
            REQUIRE(sockets[i] != SRT_INVALID_SOCK);
            sockaddr_in address {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            address.sin_port = htons(19001 + i);
            endpoints[i] = srt_prepare_endpoint(nullptr,
                reinterpret_cast<const sockaddr*>(&address), sizeof(address));
            REQUIRE_EQ(endpoints[i].errorcode, SRT_SUCCESS);
        }
    }
    ~Fixture()
    {
        (void)srt_close(group);
        for (auto s : sockets)
            (void)srt_close(s);
        (void)srt_cleanup();
    }
    CallerProfile profile()
    {
        CallerProfile p;
        p.common.stream_id_length = 1;
        p.common.stream_id[0] = std::byte {7};
        p.slots[0].caller[0] = p.slots[1].caller[0] = std::byte {1};
        p.slots[0].listener[0] = p.slots[1].listener[0] = std::byte {2};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        for (unsigned which = 1; which <= 2; ++which) {
            std::array<std::byte, 32> scalar {};
            scalar.back() = std::byte(which);
            std::unique_ptr<P256Key> key;
            REQUIRE_EQ(default_crypto_provider().import_p256_key(scalar, key),
                Error::none);
            std::array<std::byte, 64> pub {};
            REQUIRE_EQ(key->public_key(pub), Error::none);
            KeyId id {};
            REQUIRE_EQ(default_crypto_provider().sha256(pub, id), Error::none);
            for (auto& slot : p.slots) {
                if (which == 1)
                    slot.caller = id;
                else
                    slot.listener = id;
            }
        }
#endif
        return p;
    }
    CredentialOwners owners()
    {
        return {SocketRegistry::instance().find(sockets[0]),
            SocketRegistry::instance().find(sockets[1])};
    }
    void empty()
    {
        std::size_t count = 0;
        REQUIRE_EQ(srt_group_data(group, nullptr, &count), 0);
        REQUIRE_EQ(count, 0U);
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    void credentials()
    {
        std::array<std::byte, 32> scalar {};
        scalar.back() = std::byte {2};
        std::unique_ptr<P256Key> key;
        REQUIRE_EQ(default_crypto_provider().import_p256_key(scalar, key),
            Error::none);
        std::array<std::byte, 64> public_key {};
        REQUIRE_EQ(key->public_key(public_key), Error::none);
        scalar.back() = std::byte {1};
        const int enabled = 1, gcm = 2;
        for (auto socket : sockets) {
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE,
                           "configuration fixture", 21),
                0);
            REQUIRE_EQ(
                srt_setsockflag(socket, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SESSIONAUTH,
                           &enabled, sizeof(enabled)),
                0);
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_KEY,
                           scalar.data(), 32),
                0);
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                           public_key.data(), 64),
                0);
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY,
                           &enabled, sizeof(enabled)),
                0);
        }
    }
#endif
};
}
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
TEST(g1_T10a_configured_private_profile_reaches_shared_connect_refusal)
{
    Fixture f;
    f.credentials();
    auto p = f.profile();
    auto result = configure_caller(f.group, p, f.owners());
    REQUIRE_EQ(result.status, ConfigureStatus::accepted);
    REQUIRE(result.configuration);
    const auto count = SocketRegistry::instance().size();
    REQUIRE_EQ(
        connect_caller(f.group, result.configuration, f.endpoints.data(), 2),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    f.empty();
    // Direct public entry cannot bypass the configured-profile marker.
    REQUIRE_EQ(srt_connect_group(f.group, f.endpoints.data(), 2), SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    f.empty();
    std::array<UdpSocket, 2> native;
    std::array<UDPSOCKET, 2> handles;
    for (unsigned i = 0; i < 2; ++i) {
        REQUIRE_EQ(native[i].bind(IpEndpoint::loopback(0)), Error::none);
        handles[i] = static_cast<UDPSOCKET>(native[i].native_handle());
    }
    REQUIRE_EQ(robotweax_srt_connect_group_acquire(
                   f.group, f.endpoints.data(), handles.data(), 2),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    for (unsigned i = 0; i < 2; ++i) {
        REQUIRE_EQ(
            static_cast<UDPSOCKET>(native[i].native_handle()), handles[i]);
        REQUIRE(native[i].local_endpoint()); // refused before adoption/close
    }
    REQUIRE_EQ(SocketRegistry::instance().size(), count);
    REQUIRE_EQ(f.endpoints[0].errorcode, SRT_SUCCESS);
    REQUIRE_EQ(f.endpoints[1].errorcode, SRT_SUCCESS);
}
TEST(g1_configuration_replacement_is_immutable_and_failure_is_transactional)
{
    Fixture f;
    f.credentials();
    auto p = f.profile();
    auto first = configure_caller(f.group, p, f.owners());
    REQUIRE_EQ(first.status, ConfigureStatus::accepted);
    p.common.context[0] = std::byte {9};
    auto second = configure_caller(f.group, p, f.owners());
    REQUIRE_EQ(second.status, ConfigureStatus::accepted);
    REQUIRE_EQ(first.configuration->profile.common.context[0], std::byte {});
    REQUIRE_EQ(second.configuration->profile.common.context[0], std::byte {9});
    REQUIRE_EQ(
        second.configuration->generation, first.configuration->generation + 1);
    REQUIRE_EQ(second.configuration->group_generation,
        first.configuration->group_generation);
    p.header.version = 77;
    REQUIRE_EQ(configure_caller(f.group, p, f.owners()).status,
        ConfigureStatus::invalid_profile);
    p = f.profile();
    REQUIRE_EQ(configure_caller(f.group, p, {}).status,
        ConfigureStatus::invalid_owner);
    auto record = GroupRegistry::instance().find(f.group);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE_EQ(record->ag1_configuration, second.configuration);
    }
    REQUIRE_EQ(
        connect_caller(f.group, first.configuration, f.endpoints.data(), 2),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    f.empty();
}
TEST(g1_configuration_wrong_group_type_and_closed_group_refuse)
{
    Fixture f;
    f.credentials();
    const auto broadcast = srt_create_group(SRT_GTYPE_BROADCAST);
    REQUIRE(broadcast != SRT_INVALID_SOCK);
    REQUIRE_EQ(configure_caller(broadcast, f.profile(), f.owners()).status,
        ConfigureStatus::invalid_group);
    REQUIRE_EQ(srt_close(broadcast), 0);
    REQUIRE_EQ(configure_caller(broadcast, f.profile(), f.owners()).status,
        ConfigureStatus::invalid_group);
    auto configured = configure_caller(f.group, f.profile(), f.owners());
    REQUIRE(configured.configuration);
    REQUIRE_EQ(connect_caller(
                   broadcast, configured.configuration, f.endpoints.data(), 2),
        SRT_ERROR);
    f.empty();
}
TEST(g1_configuration_weak_owners_close_and_generation_exhaustion_refuse)
{
    Fixture f;
    f.credentials();
    const auto owners = f.owners();
    auto result = configure_caller(f.group, f.profile(), owners);
    REQUIRE_EQ(result.status, ConfigureStatus::accepted);
    REQUIRE_EQ(srt_close(f.sockets[0]), 0);
    REQUIRE(owners[0]
            .expired()); // configuration did not keep socket/credentials alive
    REQUIRE_EQ(
        connect_caller(f.group, result.configuration, f.endpoints.data(), 2),
        SRT_ERROR);
    REQUIRE_EQ(configure_caller(f.group, f.profile(), owners).status,
        ConfigureStatus::invalid_owner);
    // Reuse the remaining live option owner as both borrowed slot owners.
    const CredentialOwners live {owners[1], owners[1]};
    auto record = GroupRegistry::instance().find(f.group);
    {
        std::lock_guard lock(record->mutex);
        record->ag1_configuration_generation =
            std::numeric_limits<std::uint64_t>::max();
    }
    REQUIRE_EQ(configure_caller(f.group, f.profile(), live).status,
        ConfigureStatus::exhausted);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE_EQ(record->ag1_configuration, result.configuration);
    }
    REQUIRE_EQ(srt_close(f.group), 0);
    REQUIRE_EQ(
        connect_caller(f.group, result.configuration, f.endpoints.data(), 2),
        SRT_ERROR);
}
#else
TEST(g1_T11b_disabled_authenticated_entry_never_calls_ordinary_connect)
{
    Fixture f;
    auto p = f.profile();
    const auto count = SocketRegistry::instance().size();
    auto configured = configure_caller(f.group, p, f.owners());
    REQUIRE_EQ(configured.status, ConfigureStatus::unsupported);
    REQUIRE(!configured.configuration);
    REQUIRE_EQ(connect_caller(
                   f.group, configured.configuration, f.endpoints.data(), 2),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    f.empty();
    REQUIRE_EQ(SocketRegistry::instance().size(), count);
    REQUIRE_EQ(f.endpoints[0].errorcode, SRT_SUCCESS);
    REQUIRE_EQ(f.endpoints[1].errorcode, SRT_SUCCESS);
}
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
namespace {
std::array<std::byte, 64> listener_fixture_public(unsigned n)
{
    std::array<std::byte, 32> scalar {};
    scalar.back() = std::byte(n);
    std::unique_ptr<P256Key> key;
    REQUIRE_EQ(
        default_crypto_provider().import_p256_key(scalar, key), Error::none);
    std::array<std::byte, 64> pub {};
    REQUIRE_EQ(key->public_key(pub), Error::none);
    return pub;
}
struct ListenerFixture : Fixture {
    std::shared_ptr<SocketRecord> record;
    std::shared_ptr<ListenerObserver> registration;
    sockaddr_in address {};
    ListenerFixture()
    {
        credentials();
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(sockets[0], reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(sockets[0], 4), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(sockets[0],
                       reinterpret_cast<sockaddr*>(&address), &size),
            0);
        record = SocketRegistry::instance().find(sockets[0]);
        REQUIRE(record);
        registration = ListenerObserver::register_listener(record);
        REQUIRE(registration);
    }
    ListenerProfile listener_profile()
    {
        ListenerProfile p;
        p.common = profile().common;
        p.owner = registration->id();
        p.expected_instance_listener = profile().slots[0].caller;
        p.pin_count = 1;
        p.pins[0] = listener_fixture_public(2);
        return p;
    }
};
}
TEST(g1_listener_configuration_owned_replacement_and_16_pin_boundary)
{
    ListenerFixture f;
    auto p = f.listener_profile();
    p.pin_count = 16;
    for (auto& pin : p.pins)
        pin = listener_fixture_public(2);
    auto first = configure_listener(f.sockets[0], p);
    REQUIRE_EQ(first.status, ConfigureStatus::accepted);
    REQUIRE(listener_configuration_current(first.configuration));
    p.pins[0][0] ^= std::byte {1};
    REQUIRE_EQ(
        first.configuration->profile.pins[0], listener_fixture_public(2));
    auto join = f.listener_profile();
    join.purpose = Purpose::join;
    auto second = configure_listener(f.sockets[0], join);
    REQUIRE_EQ(second.status, ConfigureStatus::accepted);
    REQUIRE_EQ(
        second.configuration->generation, first.configuration->generation + 1);
    REQUIRE(!listener_configuration_current(first.configuration));
    REQUIRE(listener_configuration_current(second.configuration));
    join.pin_count = 17;
    REQUIRE_EQ(configure_listener(f.sockets[0], join).status,
        ConfigureStatus::invalid_profile);
    join = f.listener_profile();
    join.purpose = Purpose::join;
    join.pin_count = 2;
    join.pins[1] = join.pins[0];
    REQUIRE_EQ(configure_listener(f.sockets[0], join).status,
        ConfigureStatus::invalid_profile);
    join = f.listener_profile();
    ++join.owner.generation;
    REQUIRE_EQ(configure_listener(f.sockets[0], join).status,
        ConfigureStatus::invalid_owner);
    REQUIRE(listener_configuration_current(second.configuration));
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(
            f.record->native_options.peer_authentication_trusted().size(), 64U);
        REQUIRE_EQ(f.record->ag1_configuration, second.configuration);
    }
}
TEST(g1_listener_registration_replacement_and_close_invalidate_configuration)
{
    ListenerFixture f;
    auto first = configure_listener(f.sockets[0], f.listener_profile());
    REQUIRE_EQ(first.status, ConfigureStatus::accepted);
    const auto old_id = f.registration->id();
    f.registration->close();
    REQUIRE(!listener_configuration_current(first.configuration));
    REQUIRE_EQ(configure_listener(f.sockets[0], f.listener_profile()).status,
        ConfigureStatus::invalid_owner);
    f.registration = ListenerObserver::register_listener(f.record);
    REQUIRE(f.registration);
    REQUIRE(!(old_id == f.registration->id()));
    REQUIRE_EQ(
        configure_listener(f.sockets[0], first.configuration->profile).status,
        ConfigureStatus::invalid_owner);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE(!f.record->ag1_configuration);
    }
    auto next = configure_listener(f.sockets[0], f.listener_profile());
    REQUIRE_EQ(next.status, ConfigureStatus::accepted);
    REQUIRE(next.configuration->generation > first.configuration->generation);
    REQUIRE(!listener_configuration_current(first.configuration));
    REQUIRE_EQ(srt_close(f.sockets[0]), 0);
    REQUIRE(!listener_configuration_current(next.configuration));
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE(!f.record->ag1_configuration);
        REQUIRE(!f.record->ag1_observer);
    }
    f.record.reset();
    REQUIRE(next.configuration->listener.expired());
    REQUIRE(!listener_configuration_current(next.configuration));
}
TEST(g1_listener_configuration_missing_registration_and_exhaustion_refuse)
{
    ListenerFixture f;
    auto p = f.listener_profile();
    REQUIRE_EQ(configure_listener(f.sockets[1], p).status,
        ConfigureStatus::invalid_listener);
    std::shared_ptr<ListenerObserver> detached;
    {
        std::lock_guard lock(f.record->mutex);
        detached = std::move(f.record->ag1_observer);
    }
    REQUIRE_EQ(configure_listener(f.sockets[0], p).status,
        ConfigureStatus::invalid_owner);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE(!f.record->ag1_observer);
        REQUIRE(!f.record->ag1_configuration);
        f.record->ag1_observer = std::move(detached);
    }
    auto first = configure_listener(f.sockets[0], p);
    REQUIRE_EQ(first.status, ConfigureStatus::accepted);
    {
        std::lock_guard lock(f.record->mutex);
        f.record->ag1_configuration_generation =
            std::numeric_limits<std::uint64_t>::max();
    }
    REQUIRE_EQ(
        configure_listener(f.sockets[0], p).status, ConfigureStatus::exhausted);
    {
        std::lock_guard lock(f.record->mutex);
        REQUIRE_EQ(f.record->ag1_configuration, first.configuration);
    }
    // A closed registration is insufficient even on a live listener.
    f.registration->close();
    REQUIRE_EQ(configure_listener(f.sockets[0], p).status,
        ConfigureStatus::invalid_owner);
}
TEST(g1_listener_attachment_preserves_ordinary_authentication_and_pool_capacity)
{
    ListenerFixture f;
    auto p = f.listener_profile();
    // AG1's candidate view differs deliberately from ordinary socket trust.
    p.pins[0] = listener_fixture_public(3);
    auto attached = configure_listener(f.sockets[0], p);
    REQUIRE_EQ(attached.status, ConfigureStatus::accepted);
    std::array<std::byte, 32> identity {};
    identity.back() = std::byte {2};
    auto pin = listener_fixture_public(1);
    const int timeout = 2000;
    REQUIRE_EQ(srt_setsockflag(f.sockets[1], SRTO_ROBOTWEAX_PEERAUTH_KEY,
                   identity.data(), 32),
        0);
    REQUIRE_EQ(srt_setsockflag(f.sockets[1], SRTO_ROBOTWEAX_PEERAUTH_TRUSTED,
                   pin.data(), 64),
        0);
    REQUIRE_EQ(srt_setsockflag(
                   f.sockets[1], SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
        0);
    REQUIRE_EQ(
        srt_connect(f.sockets[1], reinterpret_cast<const sockaddr*>(&f.address),
            sizeof(f.address)),
        0);
    const auto child = srt_accept(f.sockets[0], nullptr, nullptr);
    REQUIRE(child != SRT_INVALID_SOCK);
    struct Close {
        SRTSOCKET s;
        ~Close()
        {
            (void)srt_close(s);
        }
    } close {child};
    std::array<std::byte, 64> peer {};
    int size = 64;
    REQUIRE_EQ(srt_getsockflag(
                   child, SRTO_ROBOTWEAX_PEERAUTH_PEER, peer.data(), &size),
        0);
    REQUIRE_EQ(peer, listener_fixture_public(2));
    auto record = SocketRegistry::instance().find(child);
    {
        std::lock_guard lock(record->mutex);
        REQUIRE(!record->ag1_configuration);
        REQUIRE(!record->ag1_observer);
    }
    REQUIRE(listener_configuration_current(attached.configuration));
    std::vector<ChildObserver> slots;
    for (std::size_t i = 0; i < ListenerObserver::capacity; ++i) {
        auto r = f.registration->reserve(ChildKind::authenticated_group);
        REQUIRE_EQ(r.status, ObserveStatus::reserved);
        slots.push_back(std::move(*r.child));
    }
    REQUIRE_EQ(f.registration->reserve(ChildKind::authenticated_group).status,
        ObserveStatus::full);
    REQUIRE(!may_start_authenticated_group(true));
}
#else
TEST(g1_disabled_listener_configuration_is_unsupported_without_registration)
{
    Fixture f;
    const auto count = SocketRegistry::instance().size();
    ListenerProfile profile;
    auto result = configure_listener(f.sockets[0], profile);
    REQUIRE_EQ(result.status, ConfigureStatus::unsupported);
    REQUIRE(!result.configuration);
    REQUIRE(!listener_configuration_current(result.configuration));
    REQUIRE_EQ(SocketRegistry::instance().size(), count);
}
#endif
