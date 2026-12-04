// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_channel_lease.hpp"
#include "compat/transport_runtime.hpp"
#include <sys/socket.h>
#include <cerrno>
#include <thread>

using namespace robotweax::srt;
using namespace robotweax::srt::compat;
namespace {
// Fixed thread-local script, loaded outside locks. No callback, allocation,
// logging, wait or synchronization in the redirected sendto boundary.
struct Script {
    int fd = -1;
    unsigned failures = 0;
    unsigned calls = 0;
    bool bytes_match = true;
    bool depths_match = true;
};
thread_local Script script;
}
extern "C" ssize_t ag1_test_sendto(int fd, const void* data, size_t size,
    int flags, const sockaddr* address, socklen_t length)
{
    if (fd == script.fd) {
        ++script.calls;
        const auto* bytes = static_cast<const unsigned char*>(data);
        script.bytes_match &=
            size == 3 && bytes[0] == 1 && bytes[1] == 2 && bytes[2] == 3;
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
        script.depths_match &= lks::depth(lks::Kind::send) == 1
            && lks::depth(lks::Kind::submission) == 1
            && lks::depth(lks::Kind::eligibility) == 0;
#endif
        if (script.failures) {
            --script.failures;
            errno = EAGAIN;
            return -1;
        }
    }
    return ::sendto(fd, data, size, flags, address, length);
}
namespace {
struct Fixture {
    using Gate = Ag1SubmissionGate;
    using Lease = Ag1ChannelLease;
    std::shared_ptr<DatagramChannel> channel =
        std::make_shared<DatagramChannel>();
    std::shared_ptr<Gate> gate = std::make_shared<Gate>();
    UdpSocket receiver;
    Gate::Clock::time_point deadline =
        Gate::Clock::now() + std::chrono::seconds(5);
    std::array<std::byte, 3> bytes {
        std::byte {1}, std::byte {2}, std::byte {3}};
    Fixture()
    {
        REQUIRE_EQ(channel->socket.bind(IpEndpoint::loopback()), Error::none);
        REQUIRE_EQ(receiver.bind(IpEndpoint::loopback()), Error::none);
        REQUIRE_EQ(gate->commit({1, 0}, deadline), Gate::Result::committed);
        lks::no_locks();
        script = {.fd = static_cast<int>(channel->socket.native_handle()),
            .failures = 2};
    }
    ~Fixture()
    {
        script = {};
    }
    auto job()
    {
        return Ag1InitialRlJob::create(
            gate, {1, 0}, deadline, receiver.local_endpoint().endpoint, bytes);
    }
};
TEST(
    ag1_injected_would_block_has_one_attempt_per_explicit_retry_and_preserves_bytes)
{
    Fixture f;
    auto lease = Fixture::Lease::acquire(f.channel);
    auto job = f.job();
    REQUIRE(lease);
    REQUIRE(job);
    f.bytes.fill(std::byte {9});
    for (unsigned attempt = 1; attempt <= 2; ++attempt) {
        const auto result = lease->submit(*job);
        REQUIRE_EQ(result.status, Fixture::Lease::Status::submitted);
        REQUIRE_EQ(result.submit_attempt, attempt);
        REQUIRE_EQ(result.io.error, Error::would_block);
        REQUIRE_EQ(result.io.system_error, EAGAIN);
        REQUIRE_EQ(result.io.bytes_transferred, 0U);
        REQUIRE_EQ(script.calls, attempt); // no hidden retry
        std::array<std::byte, 8> buffer {};
        REQUIRE_EQ(f.receiver.receive_from(buffer).error, Error::would_block);
    }
    const auto result = lease->submit(*job);
    REQUIRE_EQ(result.submit_attempt, 3U);
    REQUIRE_EQ(result.io.error, Error::none);
    REQUIRE_EQ(script.calls, 3U);
    REQUIRE(script.bytes_match);
    REQUIRE(script.depths_match);
    std::array<std::byte, 8> buffer {};
    UdpIoResult received;
    const auto until = Fixture::Gate::Clock::now() + std::chrono::seconds(1);
    do {
        received = f.receiver.receive_from(buffer);
        if (received.error != Error::would_block)
            break;
        std::this_thread::yield();
    } while (Fixture::Gate::Clock::now() < until);
    REQUIRE_EQ(received.error, Error::none);
    REQUIRE_EQ(received.bytes_transferred, 3U);
    REQUIRE_EQ(buffer[0], std::byte {1});
    REQUIRE_EQ(f.receiver.receive_from(buffer).error, Error::would_block);
    const auto evidence = f.gate->evidence();
    if constexpr (Fixture::Gate::recording_enabled) {
        REQUIRE_EQ(evidence.size, 4U);
        for (unsigned i = 1; i <= 3; ++i) {
            REQUIRE(evidence.events[i].outcome_available);
            REQUIRE_EQ(evidence.events[i].submit_attempt, i);
            REQUIRE_EQ(evidence.events[i].outcome.error,
                i < 3 ? Error::would_block : Error::none);
        }
    }
}
TEST(ag1_injected_would_block_followed_by_fence_never_reenters_sendto)
{
    Fixture f;
    auto lease = Fixture::Lease::acquire(f.channel);
    auto job = f.job();
    REQUIRE_EQ(lease->submit(*job).io.error, Error::would_block);
    REQUIRE_EQ(f.gate->withdraw(), Fixture::Gate::Result::withdrawn);
    REQUIRE_EQ(lease->submit(*job).status, Fixture::Lease::Status::fenced);
    REQUIRE_EQ(script.calls, 1U);
    REQUIRE_EQ(script.failures, 1U);
    REQUIRE(script.depths_match);
}
}
