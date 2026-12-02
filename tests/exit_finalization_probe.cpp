// An application that exits without srt_cleanup() while one of its threads
// keeps calling the library. Static finalization must leave the process-wide
// state usable for that thread: calls may fail, but must not abort.
#include "srt/srt.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

namespace {

int poll_id = SRT_ERROR;
SRTSOCKET retained_socket = SRT_INVALID_SOCK;

// Registered before startup in the statically linked probe. All library
// retirement hooks have returned when the application thread makes its calls.
void check_after_retirement()
{
    if (retained_socket == SRT_INVALID_SOCK)
        return;
    std::thread caller {[] {
        SRT_EPOLL_EVENT event {};
        if (srt_getsockstate(retained_socket) != SRTS_NONEXIST
            || srt_epoll_uwait(poll_id, &event, 1, 0) != SRT_ERROR
            || srt_getlasterror(nullptr) != SRT_EINVPOLLID
            || srt_epoll_release(poll_id) != SRT_ERROR
            || srt_create_socket() != SRT_INVALID_SOCK
            || srt_epoll_create() != SRT_ERROR) {
            std::fputs(
                "unexpected socket or epoll result after retirement\n", stderr);
            std::abort();
        }
    }};
    caller.join();
}

// Registered before the library creates any state, so it runs after the
// library's static teardown and keeps finalization open for many calls of
// the application thread.
void slow_finalizer()
{
    std::this_thread::sleep_for(std::chrono::milliseconds {200});
}

void wait_forever()
{
    SRT_EPOLL_EVENT events[8];
    for (;;) {
        if (srt_epoll_uwait(poll_id, events, 8, 5) < 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds {1});
        }
    }
}

void use_sockets_forever()
{
    for (;;) {
        const SRTSOCKET socket = srt_create_socket();
        (void)srt_getsockstate(socket);
        const int poll = srt_epoll_create();
        if (poll >= 0 && socket != SRT_INVALID_SOCK) {
            const int events = SRT_EPOLL_IN | SRT_EPOLL_ERR;
            (void)srt_epoll_add_usock(poll, socket, &events);
        }
        if (poll >= 0) {
            (void)srt_epoll_release(poll);
        }
        if (socket != SRT_INVALID_SOCK) {
            (void)srt_close(socket);
        }
        (void)srt_getlasterror(nullptr);
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
}

} // namespace

int main(int argc, char** argv)
{
    const char* mode = argc > 1 ? argv[1] : "";
    const bool after_retirement = std::strcmp(mode, "after-retirement") == 0;
    if (std::atexit(after_retirement ? check_after_retirement : slow_finalizer)
        != 0) {
        return 10;
    }
    if (srt_startup() < 0) {
        return 11;
    }
    poll_id = srt_epoll_create();
    if (poll_id < 0
        || srt_epoll_set(poll_id, SRT_EPOLL_ENABLE_EMPTY) == SRT_ERROR) {
        return 12;
    }

    if (after_retirement) {
        retained_socket = srt_create_socket();
        if (retained_socket == SRT_INVALID_SOCK)
            return 14;
        return 0;
    }
    if (std::strcmp(mode, "epoll-wait") == 0) {
        std::thread {wait_forever}.detach();
    } else if (std::strcmp(mode, "epoll-wait-socket") == 0) {
        const SRTSOCKET socket = srt_create_socket();
        const int events = SRT_EPOLL_IN | SRT_EPOLL_ERR;
        if (socket == SRT_INVALID_SOCK
            || srt_epoll_add_usock(poll_id, socket, &events) != 0) {
            return 13;
        }
        std::thread {wait_forever}.detach();
    } else if (std::strcmp(mode, "socket-calls") == 0) {
        std::thread {use_sockets_forever}.detach();
    } else {
        std::fputs("unknown mode\n", stderr);
        return 2;
    }

    std::this_thread::sleep_for(std::chrono::milliseconds {50});
    // Intentionally no srt_cleanup(): exit() runs the static teardown while
    // the detached thread is still inside or re-entering the library.
    return 0;
}
