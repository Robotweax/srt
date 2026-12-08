/* SPDX-License-Identifier: MIT */

// A separate process interposes RAND_bytes to test socket and group identity
// allocation and Rendezvous setup when the random source fails.
#include "srt.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>

#if defined(__linux__)
#include <sys/socket.h>
#endif

namespace {
std::atomic<bool> fail_random {false};
std::atomic<unsigned> injected_failures {0};

void require(bool value, const char* message)
{
    if (!value) {
        std::fprintf(stderr, "FAIL: %s (injected=%u)\n", message,
            injected_failures.load());
        std::exit(1);
    }
}

void require_rendezvous_cookie_failure(SRTSOCKET socket, sockaddr_in peer)
{
    const bool rendezvous = true;
    require(srt_setsockflag(socket, SRTO_RENDEZVOUS, &rendezvous,
                static_cast<int>(sizeof(rendezvous)))
            == 0,
        "enable rendezvous");
    peer.sin_port = htons(9);
    const unsigned failures_before_connect = injected_failures.load();
    fail_random = true;
    const int result =
        srt_connect(socket, reinterpret_cast<const sockaddr*>(&peer),
            static_cast<int>(sizeof(peer)));
    const int error = srt_getlasterror(nullptr);
    fail_random = false;
    require(result == SRT_ERROR, "rendezvous must fail without randomness");
    require(
        error == SRT_ESYSOBJ, "cookie randomness failure returns SRT_ESYSOBJ");
    require(injected_failures.load() > failures_before_connect,
        "rendezvous cookie consulted random source");
    require(srt_getsockstate(socket) == SRTS_OPENED,
        "rendezvous cookie failure leaves the socket open and bound");
}

#if defined(__linux__)
int bind_reuseport_udp(sockaddr_in& address)
{
    const int descriptor = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    require(descriptor >= 0, "create native reuseport socket");
    const int enabled = 1;
    require(::setsockopt(
                descriptor, SOL_SOCKET, SO_REUSEPORT, &enabled, sizeof(enabled))
            == 0,
        "enable SO_REUSEPORT");
    socklen_t address_size = sizeof(address);
    require(::bind(descriptor, reinterpret_cast<const sockaddr*>(&address),
                address_size)
            == 0,
        "bind native reuseport socket");
    require(::getsockname(descriptor, reinterpret_cast<sockaddr*>(&address),
                &address_size)
            == 0,
        "get reuseport socket address");
    return descriptor;
}

void check_reuseport_adoption_after_rendezvous_cookie_failure()
{
    sockaddr_in local {};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    const int first_udp = bind_reuseport_udp(local);
    const int second_udp = bind_reuseport_udp(local);
    const SRTSOCKET first = srt_create_socket();
    const SRTSOCKET second = srt_create_socket();
    require(first != SRT_INVALID_SOCK && second != SRT_INVALID_SOCK,
        "create SRT reuseport sockets");
    require(srt_bind_acquire(first, first_udp) == 0,
        "adopt the first reuseport socket");
    require_rendezvous_cookie_failure(first, local);
    require(srt_bind_acquire(second, second_udp) == 0,
        "adopt the second reuseport socket after cookie RNG failure");
    require(srt_close(second) == 0, "close second reuseport socket");
    require(srt_close(first) == 0, "close first reuseport socket");
}
#endif
} // namespace

extern "C" int RAND_bytes(unsigned char* bytes, int length)
{
    using Function = int (*)(unsigned char*, int);
    static auto real =
        reinterpret_cast<Function>(dlsym(RTLD_NEXT, "RAND_bytes"));
    if (fail_random.load()) {
        ++injected_failures;
        return 0;
    }
    return real ? real(bytes, length) : 0;
}

int main()
{
    // The identity generator is seeded on the way into the runtime, so the
    // random source fails from the start: no seed, no identity.
    fail_random = true;
    require(srt_startup() == 0, "startup");
    require(srt_create_socket() == SRT_INVALID_SOCK,
        "socket allocation must fail without randomness");
    require(srt_create_group(SRT_GTYPE_BROADCAST) == SRT_INVALID_SOCK,
        "group allocation must fail without randomness");
    require(injected_failures.load() >= 2U, "random source was consulted");
    fail_random = false;

    const SRTSOCKET socket = srt_create_socket();
    require(socket != SRT_INVALID_SOCK, "socket after recovery");
    const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    require(group != SRT_INVALID_SOCK, "group after recovery");

    sockaddr_in local {};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(srt_bind(socket, reinterpret_cast<const sockaddr*>(&local),
                static_cast<int>(sizeof(local)))
            == 0,
        "bind rendezvous socket");
    require_rendezvous_cookie_failure(socket, local);
#if defined(__linux__)
    check_reuseport_adoption_after_rendezvous_cookie_failure();
#endif

    require(srt_close(socket) == 0, "close socket");
    require(srt_close(group) == 0, "close group");
    require(srt_cleanup() == 0, "cleanup");
    std::puts("random identity allocation fails closed");
    return 0;
}
