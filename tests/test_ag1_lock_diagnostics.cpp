// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/logging.hpp"
#include "compat/ag1_channel_lease.hpp"
#include "compat/transport_runtime.hpp"
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
#if !defined(_WIN32)
#include <cerrno>
#include <csignal>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
namespace robotweax::srt::compat {
// Defined in test_ag1_channel_lease.cpp, next to Ag1ChannelTestAccess.
void ag1_test_stop_channel(DatagramChannel& channel);
}
using namespace robotweax::srt::compat;
namespace {
template <class Action> void must_abort(Action action)
{
#if defined(_WIN32)
    robotweax::srt::test::skip_unless(false,
        "LK-S subprocess failure probes require a Windows process harness");
#else
    const auto child = fork();
    REQUIRE(child >= 0);
    if (child == 0) {
        struct rlimit limit {0, 0};
        (void)setrlimit(RLIMIT_CORE, &limit);
        alarm(2);
        action();
        _exit(0);
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    REQUIRE_EQ(waited, child);
    REQUIRE(WIFSIGNALED(status));
    REQUIRE_EQ(WTERMSIG(status), SIGABRT);
#endif
}
void logging_entry()
{
    emit_compatibility_log(0, 0, "", "", "", 0, "", "");
}
}
TEST(ag1_lks_rejects_both_blocking_T_B_orders)
{
    must_abort([] {
        lks::Mutex<lks::Kind::runtime> t;
        lks::Mutex<lks::Kind::group> b;
        std::lock_guard held(t);
        std::lock_guard forbidden(b);
    });
    must_abort([] {
        lks::Mutex<lks::Kind::group> b;
        lks::Mutex<lks::Kind::runtime> t;
        std::lock_guard held(b);
        std::lock_guard forbidden(t);
    });
}
TEST(ag1_lks_permits_try_B_under_T_and_tracks_scope)
{
    lks::Mutex<lks::Kind::runtime> t;
    lks::Mutex<lks::Kind::group> b;
    {
        std::lock_guard held(t);
        std::unique_lock tried(b, std::try_to_lock);
        REQUIRE(tried.owns_lock());
        REQUIRE_EQ(lks::depth(lks::Kind::runtime), 1U);
        REQUIRE_EQ(lks::depth(lks::Kind::group), 1U);
    }
    lks::no_locks();
}
TEST(ag1_lks_logging_rejects_S_G_D_before_logging_mutex_or_handler)
{
    must_abort([] {
        lks::Mutex<lks::Kind::submission> m;
        std::lock_guard held(m);
        logging_entry();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::eligibility> m;
        std::lock_guard held(m);
        logging_entry();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::send> m;
        std::lock_guard held(m);
        logging_entry();
    });
}
TEST(ag1_lks_zero_depth_boundary_checks_all_categories)
{
    must_abort([] {
        lks::Mutex<> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::socket> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::group> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::runtime> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::send> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::submission> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::eligibility> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::binding> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::close_service> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::socket_option> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::group_option> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::socket_registry> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::group_registry> m;
        std::lock_guard held(m);
        lks::no_locks();
    });
}
TEST(ag1_lks_channel_stop_boundary_grants_only_the_listed_kinds)
{
    using K = lks::Kind;
    // close_service is granted whether or not the channel was started.
    {
        lks::Mutex<K::close_service> service;
        std::lock_guard held(service);
        lks::channel_stop_boundary(true);
        lks::channel_stop_boundary(false);
    }
    // binding and socket are granted only for a never-started channel.
    {
        lks::Mutex<K::socket> socket;
        lks::Mutex<K::binding> binding;
        std::lock_guard held_socket(socket);
        std::lock_guard held_binding(binding);
        lks::channel_stop_boundary(true);
    }
    must_abort([] {
        lks::Mutex<K::binding> m;
        std::lock_guard held(m);
        lks::channel_stop_boundary(false);
    });
    must_abort([] {
        lks::Mutex<K::socket> m;
        std::lock_guard held(m);
        lks::channel_stop_boundary(false);
    });
    // Every other kind is refused in both states.
    for (const bool never_started : {true, false}) {
        must_abort([never_started] {
            lks::Mutex<> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::group> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::runtime> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::send> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::submission> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::eligibility> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::socket_option> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::group_option> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::socket_registry> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
        must_abort([never_started] {
            lks::Mutex<K::group_registry> m;
            std::lock_guard held(m);
            lks::channel_stop_boundary(never_started);
        });
    }
}
TEST(ag1_lks_channel_stop_aborts_under_refused_locks)
{
    using K = lks::Kind;
    // A never-started channel may stop under a socket mutex and the binding
    // lock, as the bind paths do.
    {
        auto channel = std::make_shared<DatagramChannel>();
        lks::Mutex<K::socket> socket;
        lks::Mutex<K::binding> binding;
        std::lock_guard held_socket(socket);
        std::lock_guard held_binding(binding);
        ag1_test_stop_channel(*channel);
    }
    // Under the group option lock or an untagged lock it aborts, even
    // though it was never started.
    must_abort([] {
        auto channel = std::make_shared<DatagramChannel>();
        lks::Mutex<K::group_option> m;
        std::lock_guard held(m);
        ag1_test_stop_channel(*channel);
    });
    must_abort([] {
        auto channel = std::make_shared<DatagramChannel>();
        lks::Mutex<> m;
        std::lock_guard held(m);
        ag1_test_stop_channel(*channel);
    });
    // A started channel aborts under a socket mutex and under the binding
    // lock. It is started here, so the child only reaches the check.
    auto started = std::make_shared<DatagramChannel>();
    REQUIRE_EQ(started->socket.bind(robotweax::srt::IpEndpoint::loopback()),
        robotweax::srt::Error::none);
    REQUIRE(started->start());
    must_abort([started] {
        lks::Mutex<K::socket> m;
        std::lock_guard held(m);
        ag1_test_stop_channel(*started);
    });
    must_abort([started] {
        lks::Mutex<K::binding> m;
        std::lock_guard held(m);
        ag1_test_stop_channel(*started);
    });
    // The deferred-close service lock stays granted for a started channel.
    {
        lks::Mutex<K::close_service> service;
        std::lock_guard held(service);
        ag1_test_stop_channel(*started);
    }
}
TEST(ag1_lks_G_is_leaf_and_S_only_allows_try_G)
{
    must_abort([] {
        lks::Mutex<lks::Kind::eligibility> g;
        lks::Mutex<> m;
        std::lock_guard held(g);
        (void)m.try_lock();
    });
    must_abort([] {
        lks::Mutex<lks::Kind::submission> s;
        lks::Mutex<lks::Kind::eligibility> g;
        std::lock_guard held(s);
        g.lock();
    });
    {
        lks::Mutex<lks::Kind::submission> s;
        lks::Mutex<lks::Kind::eligibility> g;
        std::lock_guard held(s);
        std::unique_lock tried(g, std::try_to_lock);
        REQUIRE(tried.owns_lock());
    }
    lks::no_locks();
}
TEST(ag1_lks_condition_wait_releases_and_restores_depth)
{
    lks::Mutex<> m;
    lks::ConditionVariable cv;
    {
        std::unique_lock lock(m);
        REQUIRE_EQ(lks::depth(lks::Kind::other), 1U);
        cv.wait_for(lock, std::chrono::milliseconds(1));
        REQUIRE_EQ(lks::depth(lks::Kind::other), 1U);
    }
    lks::no_locks();
}
TEST(ag1_lks_owned_gate_lease_and_job_release_require_zero_depth)
{
    must_abort([] {
        auto gate = std::make_unique<Ag1SubmissionGate>();
        lks::Mutex<> m;
        std::lock_guard held(m);
        gate.reset();
    });
    must_abort([] {
        auto channel = std::make_shared<DatagramChannel>();
        auto lease = Ag1ChannelLease::acquire(channel);
        lks::Mutex<> m;
        std::lock_guard held(m);
        lease.reset();
    });
    must_abort([] {
        auto gate = std::make_shared<Ag1SubmissionGate>();
        std::array<std::byte, 1> bytes {};
        auto job = Ag1InitialRlJob::create(gate, {1, 0},
            Ag1SubmissionGate::Clock::now() + std::chrono::seconds(5),
            robotweax::srt::IpEndpoint::loopback(10000), bytes);
        lks::Mutex<> m;
        std::lock_guard held(m);
        job.reset();
    });
}
namespace {
template <lks::Kind K> void rejects_initial_rl_entry(bool submit)
{
    must_abort([submit] {
        auto channel = std::make_shared<DatagramChannel>();
        REQUIRE_EQ(channel->socket.bind(robotweax::srt::IpEndpoint::loopback()),
            robotweax::srt::Error::none);
        auto gate = std::make_shared<Ag1SubmissionGate>();
        const auto deadline =
            Ag1SubmissionGate::Clock::now() + std::chrono::seconds(5);
        REQUIRE_EQ(gate->commit({1, 0}, deadline),
            Ag1SubmissionGate::Result::committed);
        std::array<std::byte, 1> bytes {};
        auto job = Ag1InitialRlJob::create(gate, {1, 0}, deadline,
            robotweax::srt::IpEndpoint::loopback(10000), bytes);
        auto lease = Ag1ChannelLease::acquire(channel);
        REQUIRE(job);
        REQUIRE(lease);
        lks::Mutex<K> forbidden;
        std::lock_guard held(forbidden);
        if (submit) {
            (void)lease->submit(*job);
        } else {
            auto unexpected = Ag1ChannelLease::acquire(channel);
            // Avoid a false pass from the owned lease destructor assertion.
            // If entry succeeds, exit without unwinding any owned object.
            (void)unexpected;
            std::_Exit(0);
        }
        std::_Exit(0);
    });
}
}
TEST(ag1_lks_initial_rl_acquire_rejects_prohibited_depths_before_D)
{
    rejects_initial_rl_entry<lks::Kind::socket>(false);
    rejects_initial_rl_entry<lks::Kind::group>(false);
    rejects_initial_rl_entry<lks::Kind::other>(false);
    rejects_initial_rl_entry<lks::Kind::send>(false);
    rejects_initial_rl_entry<lks::Kind::submission>(false);
    rejects_initial_rl_entry<lks::Kind::eligibility>(false);
}
TEST(ag1_lks_initial_rl_submit_rejects_prohibited_depths_before_D)
{
    rejects_initial_rl_entry<lks::Kind::socket>(true);
    rejects_initial_rl_entry<lks::Kind::group>(true);
    rejects_initial_rl_entry<lks::Kind::other>(true);
    rejects_initial_rl_entry<lks::Kind::send>(true);
    rejects_initial_rl_entry<lks::Kind::submission>(true);
    rejects_initial_rl_entry<lks::Kind::eligibility>(true);
}
#endif
