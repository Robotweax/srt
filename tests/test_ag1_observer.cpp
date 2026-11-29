// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_observer.hpp"
#include "compat/socket_registry.hpp"
#include "peer_authentication_admission.hpp"
#include <vector>
#include <barrier>
#include <thread>
using namespace robotweax::srt;
using namespace robotweax::srt::compat;
using namespace robotweax::srt::compat::ag1;
namespace {
struct Fixture {
    std::shared_ptr<SocketRecord> record = std::make_shared<SocketRecord>();
    std::shared_ptr<ListenerObserver> owner;
    Fixture()
    {
        record->state = SRTS_LISTENING;
        owner = ListenerObserver::register_listener(record);
        REQUIRE(owner);
    }
};
void configure(peer_authentication::Admission& a, unsigned number = 2)
{
    std::array<std::byte, 32> scalar {};
    scalar.back() = std::byte(number);
    std::unique_ptr<P256Key> key;
    REQUIRE_EQ(
        default_crypto_provider().import_p256_key(scalar, key), Error::none);
    std::array<std::byte, 64> pub {};
    REQUIRE_EQ(key->public_key(pub), Error::none);
    SocketOptions o;
    REQUIRE_EQ(o.set_passphrase("observer fixture passphrase"), Error::none);
    REQUIRE_EQ(o.set(SocketOption::crypto_mode, 2), Error::none);
    REQUIRE_EQ(o.set(SocketOption::session_authentication, 1), Error::none);
    REQUIRE_EQ(o.set_peer_authentication_key(scalar), Error::none);
    REQUIRE_EQ(o.set_peer_authentication_trusted(pub), Error::none);
    REQUIRE_EQ(o.set(SocketOption::peer_authentication_policy, 1), Error::none);
    const auto now = peer_authentication::Admission::Clock::now();
    REQUIRE_EQ(a.configure(o, now + std::chrono::seconds(5), now), Error::none);
}
}
TEST(g1_observer_registration_is_library_owned_and_idempotent)
{
    REQUIRE(!ListenerObserver::register_listener({}));
    auto record = std::make_shared<SocketRecord>();
    REQUIRE(!record->ag1_observer);
    REQUIRE(!ListenerObserver::register_listener(record));
    Fixture f;
    auto again = ListenerObserver::register_listener(f.record);
    REQUIRE_EQ(again.get(), f.owner.get());
    REQUIRE_EQ(again->id(), f.owner->id());
    Fixture other;
    REQUIRE(!(other.owner->id() == f.owner->id()));
    REQUIRE(!may_start_authenticated_group(true));
}
namespace {
void check_observer_slot_reuse_after_lease_release()
{
    Fixture f;
    peer_authentication::Admission a(default_crypto_provider(), false);
    configure(a);
    std::vector<ChildObserver> children;
    for (std::size_t i = 0; i < ListenerObserver::capacity; ++i) {
        auto r = f.owner->reserve(ChildKind::authenticated_group);
        REQUIRE_EQ(r.status, ObserveStatus::reserved);
        children.push_back(std::move(*r.child));
    }
    REQUIRE_EQ(f.owner->reserve(ChildKind::ordinary).status,
        ObserveStatus::not_applicable);
    REQUIRE_EQ(f.owner->reserve(ChildKind::authenticated_group).status,
        ObserveStatus::full);
    auto old = children.back().id();
    REQUIRE_EQ(children.back().publish(a), ObserveStatus::available);
    auto acquired = children.back().acquire();
    REQUIRE(acquired.lease);
    children.pop_back();
    REQUIRE_EQ(acquired.lease->read().status, ObserveStatus::gone);
    REQUIRE_EQ(f.owner->reserve(ChildKind::authenticated_group).status,
        ObserveStatus::full);
    acquired.lease.reset();
    auto replacement = f.owner->reserve(ChildKind::authenticated_group);
    REQUIRE_EQ(replacement.status, ObserveStatus::reserved);
    REQUIRE(!(replacement.child->id() == old));
    REQUIRE(replacement.child->id().generation > old.generation);
    REQUIRE_EQ(replacement.child->id().process, old.process);
}
} // namespace

TEST(g1_observer_capacity_waits_for_owner_and_all_leases)
{
    check_observer_slot_reuse_after_lease_release();
}

TEST(g1_T09c2_observer_slot_reuse_retained_lease)
{
    check_observer_slot_reuse_after_lease_release();
}

TEST(g1_observer_two_cells_fail_closed_without_mutating_owned_values)
{
    Fixture f;
    peer_authentication::Admission a(default_crypto_provider(), false);
    configure(a);
    auto r = f.owner->reserve(ChildKind::authenticated_group);
    auto& child = *r.child;
    REQUIRE_EQ(child.acquire().status, ObserveStatus::unavailable);
    REQUIRE_EQ(child.publish(a), ObserveStatus::available);
    auto first = child.acquire();
    REQUIRE_EQ(child.publish(a), ObserveStatus::available);
    auto second = child.acquire();
    const auto v1 = first.lease->read();
    const auto v2 = second.lease->read();
    REQUIRE_EQ(v1.snapshot.version, 1U);
    REQUIRE_EQ(v1.snapshot.reserved, 0U);
    REQUIRE_EQ(v1.snapshot.exchange_object, a.exchange_object_id());
    REQUIRE(v1.snapshot.exchange_object);
    REQUIRE(!v1.snapshot.crypto_object);
    REQUIRE_EQ(v1.snapshot.revision, 1U);
    REQUIRE_EQ(v2.snapshot.revision, 2U);
    REQUIRE_EQ(v1.snapshot.selected_listener, *a.selected_local_identity());
    REQUIRE_EQ(child.publish(a), ObserveStatus::unavailable);
    REQUIRE_EQ(child.acquire().status, ObserveStatus::unavailable);
    REQUIRE_EQ(first.lease->read().snapshot.revision, 1U);
    REQUIRE_EQ(second.lease->read().snapshot.revision, 2U);
    first.lease.reset();
    REQUIRE_EQ(child.publish(a), ObserveStatus::available);
    auto third = child.acquire();
    REQUIRE_EQ(third.lease->read().snapshot.revision, 3U);
    REQUIRE_EQ(second.lease->read().snapshot.revision, 2U);
    a.abort();
    REQUIRE_EQ(child.publish(a), ObserveStatus::unavailable);
    REQUIRE_EQ(child.acquire().status, ObserveStatus::unavailable);
}
TEST(g1_observer_same_key_has_distinct_child_owners)
{
    Fixture f;
    peer_authentication::Admission a(default_crypto_provider(), false),
        b(default_crypto_provider(), false);
    configure(a);
    configure(b);
    auto x = f.owner->reserve(ChildKind::authenticated_group),
         y = f.owner->reserve(ChildKind::authenticated_group);
    REQUIRE_EQ(x.child->publish(a), ObserveStatus::available);
    REQUIRE_EQ(y.child->publish(b), ObserveStatus::available);
    auto sx = x.child->acquire(), sy = y.child->acquire();
    REQUIRE_EQ(sx.lease->read().snapshot.selected_listener,
        sy.lease->read().snapshot.selected_listener);
    REQUIRE(
        !(sx.lease->read().snapshot.child == sy.lease->read().snapshot.child));
    REQUIRE(sx.lease->read().snapshot.exchange_object
        != sy.lease->read().snapshot.exchange_object);
}
TEST(g1_observer_registry_close_invalidates_retained_leases)
{
    auto& registry = SocketRegistry::instance();
    auto socket = registry.create();
    auto record = registry.find(socket);
    REQUIRE(record);
    {
        std::lock_guard lock(record->mutex);
        record->state = SRTS_LISTENING;
    }
    auto owner = ListenerObserver::register_listener(record);
    REQUIRE(owner);
    peer_authentication::Admission a(default_crypto_provider(), false);
    configure(a);
    auto child = owner->reserve(ChildKind::authenticated_group);
    REQUIRE_EQ(child.child->publish(a), ObserveStatus::available);
    auto snapshot = child.child->acquire();
    registry.close(socket);
    REQUIRE(owner->closed());
    REQUIRE_EQ(snapshot.lease->read().status, ObserveStatus::gone);
    REQUIRE_EQ(child.child->acquire().status, ObserveStatus::gone);
    REQUIRE_EQ(owner->reserve(ChildKind::authenticated_group).status,
        ObserveStatus::gone);
    REQUIRE(!ListenerObserver::register_listener(record));
}

TEST(g1_T13a_full_configured_pool_preserves_existing_observations)
{
    Fixture f;
    std::vector<std::unique_ptr<peer_authentication::Admission>> admissions;
    std::vector<ChildObserver> children;
    for (std::size_t i = 0; i < ListenerObserver::capacity; ++i) {
        auto r = f.owner->reserve(ChildKind::authenticated_group);
        REQUIRE_EQ(r.status, ObserveStatus::reserved);
        auto a = std::make_unique<peer_authentication::Admission>(
            default_crypto_provider(), false);
        configure(*a);
        REQUIRE_EQ(r.child->publish(*a), ObserveStatus::available);
        admissions.push_back(std::move(a));
        children.push_back(std::move(*r.child));
    }
    auto first = children.front().acquire();
    auto last = children.back().acquire();
    REQUIRE(first.lease);
    REQUIRE(last.lease);
    const auto saved = first.lease->read().snapshot;
    REQUIRE_EQ(f.owner->reserve(ChildKind::authenticated_group).status,
        ObserveStatus::full);
    REQUIRE_EQ(f.owner->reserve(ChildKind::ordinary).status,
        ObserveStatus::not_applicable);
    REQUIRE_EQ(first.lease->read().status, ObserveStatus::available);
    REQUIRE_EQ(first.lease->read().snapshot.child, saved.child);
    REQUIRE_EQ(first.lease->read().snapshot.selected_listener,
        saved.selected_listener);
    REQUIRE_EQ(last.lease->read().status, ObserveStatus::available);
    REQUIRE(!(last.lease->read().snapshot.child == saved.child));
    REQUIRE(
        last.lease->read().snapshot.exchange_object != saved.exchange_object);
}
TEST(g1_T13b_error_release_and_listener_teardown_leave_stale_leases_gone)
{
    std::optional<SnapshotLease> retained;
    std::weak_ptr<SocketRecord> record_lifetime;
    {
        Fixture f;
        record_lifetime = f.record;
        peer_authentication::Admission a(default_crypto_provider(), false);
        configure(a);
        auto r = f.owner->reserve(ChildKind::authenticated_group);
        REQUIRE_EQ(r.child->publish(a), ObserveStatus::available);
        auto lease = r.child->acquire();
        REQUIRE(lease.lease);
        const auto old = r.child->id();
        retained.emplace(std::move(*lease.lease));
        a.abort();
        REQUIRE_EQ(r.child->publish(a), ObserveStatus::unavailable);
        REQUIRE_EQ(r.child->acquire().status, ObserveStatus::unavailable);
        r.child.reset();
        REQUIRE_EQ(retained->read().status, ObserveStatus::gone);
        auto replacement = f.owner->reserve(ChildKind::authenticated_group);
        REQUIRE_EQ(replacement.status, ObserveStatus::reserved);
        REQUIRE(!(replacement.child->id() == old));
        f.owner->close();
        REQUIRE_EQ(replacement.child->acquire().status, ObserveStatus::gone);
    }
    REQUIRE(record_lifetime
            .expired()); // lease retains values, not the socket or crypto
    REQUIRE_EQ(retained->read().status, ObserveStatus::gone);
    REQUIRE(!retained->read().snapshot.exchange_object);
    REQUIRE(!retained->read().snapshot.crypto_object);
    retained.reset();
}

TEST(g1_observer_rejects_exchange_substitution_preserves_historical_lease)
{
    for (unsigned other_key : {2U, 3U}) {
        Fixture f;
        peer_authentication::Admission a(default_crypto_provider(), false),
            b(default_crypto_provider(), false);
        configure(a);
        configure(b, other_key);
        auto child = f.owner->reserve(ChildKind::authenticated_group);
        REQUIRE_EQ(child.child->publish(a), ObserveStatus::available);
        auto first = child.child->acquire();
        const auto saved = first.lease->read().snapshot;
        REQUIRE_EQ(child.child->publish(b), ObserveStatus::unavailable);
        REQUIRE_EQ(child.child->acquire().status, ObserveStatus::unavailable);
        REQUIRE_EQ(first.lease->read().snapshot.exchange_object,
            saved.exchange_object);
        REQUIRE_EQ(first.lease->read().snapshot.selected_listener,
            saved.selected_listener);
        REQUIRE_EQ(first.lease->read().snapshot.revision, 1U);
        REQUIRE_EQ(child.child->publish(a), ObserveStatus::available);
        auto next = child.child->acquire();
        REQUIRE_EQ(next.lease->read().snapshot.revision, 2U);
    }
}
TEST(g1_observer_duplicate_exchange_waits_for_owner_and_retained_lease)
{
    Fixture f;
    peer_authentication::Admission a(default_crypto_provider(), false);
    configure(a);
    auto x = f.owner->reserve(ChildKind::authenticated_group),
         y = f.owner->reserve(ChildKind::authenticated_group);
    REQUIRE_EQ(x.child->publish(a), ObserveStatus::available);
    auto lease = x.child->acquire();
    REQUIRE_EQ(y.child->publish(a), ObserveStatus::unavailable);
    x.child.reset();
    REQUIRE_EQ(y.child->publish(a), ObserveStatus::unavailable);
    REQUIRE_EQ(lease.lease->read().status, ObserveStatus::gone);
    lease.lease.reset();
    REQUIRE_EQ(y.child->publish(a), ObserveStatus::available);
}
TEST(g1_observer_concurrent_duplicate_first_publication_has_one_owner)
{
    Fixture f;
    peer_authentication::Admission a(default_crypto_provider(), false);
    configure(a);
    auto x = f.owner->reserve(ChildKind::authenticated_group),
         y = f.owner->reserve(ChildKind::authenticated_group);
    std::barrier start(3);
    ObserveStatus sx = ObserveStatus::gone, sy = ObserveStatus::gone;
    // Admission is immutable for both concurrent reads; only the pool is mutated.
    std::thread tx([&] {
        start.arrive_and_wait();
        sx = x.child->publish(a);
    });
    std::thread ty([&] {
        start.arrive_and_wait();
        sy = y.child->publish(a);
    });
    start.arrive_and_wait();
    tx.join();
    ty.join();
    REQUIRE((sx == ObserveStatus::available && sy == ObserveStatus::unavailable)
        || (sy == ObserveStatus::available
            && sx == ObserveStatus::unavailable));
}
