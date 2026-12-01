#include "test.hpp"
#include "compat/listener_proof_cooldown.hpp"

using namespace robotweax::srt;
using namespace robotweax::srt::compat;
using namespace std::chrono_literals;

namespace {
using Cooldown = ListenerProofCooldown;
const Cooldown::Clock::time_point start {};

IpEndpoint ipv6(std::uint8_t prefix, std::uint8_t host)
{
    IpEndpoint endpoint = IpEndpoint::ipv6_loopback(5000);
    endpoint.address = {};
    endpoint.address[0] = 0x20;
    endpoint.address[7] = prefix;
    endpoint.address[15] = host;
    return endpoint;
}
}

TEST(listener_proof_cooldown_pauses_a_failed_source_and_ignores_its_port)
{
    Cooldown cooldown;
    const auto source = IpEndpoint::loopback(4000);
    auto other = IpEndpoint::loopback(4000);
    other.address[3] = 2;
    REQUIRE(!cooldown.blocked(source, start));
    cooldown.record_failure(source, start);
    REQUIRE(cooldown.blocked(source, start));
    REQUIRE(cooldown.blocked(IpEndpoint::loopback(4001), start + 1s));
    REQUIRE(!cooldown.blocked(other, start));
    REQUIRE(cooldown.blocked(source, start + Cooldown::first_pause - 1ms));
    REQUIRE(!cooldown.blocked(source, start + Cooldown::first_pause));
}

TEST(listener_proof_cooldown_doubles_up_to_a_limit_and_forgets_after_quiet)
{
    Cooldown cooldown;
    const auto source = IpEndpoint::loopback(4000);
    auto now = start;
    auto pause = Cooldown::first_pause;
    for (unsigned attempt = 0; attempt < 10; ++attempt) {
        cooldown.record_failure(source, now);
        REQUIRE(cooldown.blocked(source, now + pause - 1ms));
        REQUIRE(!cooldown.blocked(source, now + pause));
        now += pause;
        pause =
            std::min<std::chrono::seconds>(Cooldown::longest_pause, pause * 2);
    }
    REQUIRE_EQ(pause, Cooldown::longest_pause);
    // After a quiet period the source starts again with the first pause.
    now += Cooldown::memory;
    cooldown.record_failure(source, now);
    REQUIRE(!cooldown.blocked(source, now + Cooldown::first_pause));
}

TEST(listener_proof_cooldown_success_clears_the_source)
{
    Cooldown cooldown;
    const auto source = IpEndpoint::loopback(4000);
    cooldown.record_failure(source, start);
    cooldown.record_failure(source, start + 2s);
    cooldown.record_success(source);
    REQUIRE(!cooldown.blocked(source, start + 2s));
    cooldown.record_failure(source, start + 2s);
    REQUIRE(!cooldown.blocked(source, start + 2s + Cooldown::first_pause));
}

TEST(listener_proof_cooldown_keys_ipv6_by_prefix_and_ipv4_mapped_as_ipv4)
{
    Cooldown cooldown;
    cooldown.record_failure(ipv6(1, 1), start);
    REQUIRE(cooldown.blocked(ipv6(1, 200), start));
    REQUIRE(!cooldown.blocked(ipv6(2, 1), start));
    IpEndpoint mapped = IpEndpoint::ipv6_loopback(4000);
    mapped.address = {};
    mapped.address[10] = 0xff;
    mapped.address[11] = 0xff;
    mapped.address[12] = 127;
    mapped.address[15] = 9;
    auto plain = IpEndpoint::loopback(1);
    plain.address[3] = 9;
    cooldown.record_failure(mapped, start);
    REQUIRE(cooldown.blocked(plain, start));
}

TEST(listener_proof_cooldown_full_table_replaces_the_entry_that_ends_first)
{
    Cooldown cooldown;
    for (std::size_t index = 0; index < Cooldown::capacity; ++index) {
        auto source = IpEndpoint::loopback(1);
        source.address[2] = static_cast<std::uint8_t>(index / 200);
        source.address[3] = static_cast<std::uint8_t>(1 + index % 200);
        cooldown.record_failure(
            source, start + std::chrono::milliseconds {index});
    }
    auto first = IpEndpoint::loopback(1);
    first.address[3] = 1;
    auto second = first;
    second.address[3] = 2;
    auto late = IpEndpoint::loopback(1);
    late.address[1] = 9;
    REQUIRE(cooldown.blocked(first, start + 1s));
    cooldown.record_failure(late, start + 1s);
    REQUIRE(cooldown.blocked(late, start + 1s));
    REQUIRE(!cooldown.blocked(first, start + 1s));
    REQUIRE(cooldown.blocked(second, start + 1s));
}
