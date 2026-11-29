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

namespace robotweax::srt::peer_authentication {
std::optional<ObjectId> new_object_id() noexcept
{
    return std::nullopt;
}
}
TEST(g1_observer_missing_exchange_label_refuses_without_breaking_configuration)
{
    Fixture f;
    peer_authentication::Admission a(default_crypto_provider(), false);
    configure(a);
    REQUIRE(a.selected_local_identity());
    REQUIRE(!a.exchange_object_id());
    auto child = f.owner->reserve(ChildKind::authenticated_group);
    REQUIRE_EQ(child.child->publish(a), ObserveStatus::unavailable);
    REQUIRE_EQ(child.child->acquire().status, ObserveStatus::unavailable);
}
