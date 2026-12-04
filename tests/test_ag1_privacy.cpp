// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "ag1_allocation_probe.hpp"
#include "compat/logging.hpp"
#include <type_traits>
#include "compat/ag1_observer.hpp"
#include "compat/socket_registry.hpp"
#include "peer_authentication_admission.hpp"
#include <vector>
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
void configure(peer_authentication::Admission& a)
{
    std::array<std::byte, 32> scalar {};
    scalar.back() = std::byte {2};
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
TEST(g1_T12a_owned_snapshot_read_under_relay_lock_is_public_value_only)
{
    static_assert(std::is_trivially_copyable_v<ChildSnapshot>);
    Fixture f;
    peer_authentication::Admission a(default_crypto_provider(), false);
    configure(a);
    auto child = f.owner->reserve(ChildKind::authenticated_group);
    REQUIRE_EQ(child.child->publish(a), ObserveStatus::available);
    auto acquired = child.child->acquire();
    REQUIRE(acquired.lease);
    unsigned logs = 0;
    set_log_level(7);
    add_log_functional_area(0);
    set_log_handler(
        &logs,
        +[](void* opaque, int, const char*, int, const char*, const char*) {
            ++*static_cast<unsigned*>(opaque);
        });
    struct ResetLog {
        ~ResetLog()
        {
            set_log_handler(nullptr, nullptr);
            set_log_level(4);
        }
    } reset_log;
    emit_compatibility_log(
        3, 0, "E", "g1", __FILE__, __LINE__, "fixture", "counter probe");
    REQUIRE_EQ(logs, 1U);
    logs = 0;
    ag1_allocation_probe::calls = 0;
    ag1_allocation_probe::enabled = true;
    auto* probe = ::operator new(8);
    ag1_allocation_probe::enabled = false;
    ::operator delete(probe);
    REQUIRE_EQ(ag1_allocation_probe::calls, 1U);
    SnapshotRead copied;
    std::mutex relay_r;
    {
        std::lock_guard relay_lock(relay_r);
        // In the final diagnostics build G is a leaf: any tracked library
        // mutex acquisition or logging from the owned read aborts the case.
        lks::Mutex<lks::Kind::eligibility> leaf;
        std::lock_guard leaf_lock(leaf);
        ag1_allocation_probe::calls = 0;
        ag1_allocation_probe::enabled = true;
        copied = acquired.lease->read();
        ag1_allocation_probe::enabled = false;
    }
    REQUIRE_EQ(ag1_allocation_probe::calls, 0U);
    REQUIRE_EQ(logs, 0U);
    REQUIRE_EQ(copied.status, ObserveStatus::available);
    // Exact reviewed schema: adding even a field requires a fixture review.
    auto [listener, owner, revision, selected, present, version, reserved,
        exchange, crypto] = copied.snapshot;
    static_assert(std::is_same_v<decltype(selected), KeyId>);
    static_assert(std::is_same_v<decltype(exchange),
        std::optional<peer_authentication::ObjectId>>);
    static_assert(std::is_same_v<decltype(crypto),
        std::optional<peer_authentication::ObjectId>>);
    REQUIRE_EQ(listener, f.owner->id());
    REQUIRE_EQ(owner, child.child->id());
    REQUIRE_EQ(revision, 1U);
    REQUIRE(present);
    REQUIRE_EQ(version, 1U);
    REQUIRE_EQ(reserved, 0U);
    REQUIRE_EQ(selected, *a.selected_local_identity());
    REQUIRE_EQ(exchange, a.exchange_object_id());
    REQUIRE(!crypto);
    // No offered/proved/authorized field exists; selection is not remote proof.
    f.owner->close();
    REQUIRE_EQ(acquired.lease->read().status, ObserveStatus::gone);
}
