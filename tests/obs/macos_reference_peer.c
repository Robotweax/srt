// SPDX-License-Identifier: MIT
// Independent Haivision SRT peer. Never load into the OBS test process.
#include "reference_pacing.h"
#include <srt/srt.h>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum peer_mode {
    PEER_CALLER = 0,
    PEER_LISTENER = 1,
    PEER_RENDEZVOUS = 2,
};

struct peer_endpoint {
    struct sockaddr_in local;
    struct sockaddr_in remote;
};

static void fail(const char* message)
{
    fprintf(stderr, "%s: %s\n", message, srt_getlasterror_str());
    exit(2);
}

static uint64_t monotonic_ns(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) {
        perror("clock_gettime");
        exit(2);
    }
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

static void option(
    SRTSOCKET socket, SRT_SOCKOPT name, const void* value, int length)
{
    if (srt_setsockflag(socket, name, value, length) == SRT_ERROR)
        fail("cannot set reference socket option");
}

static bool parse_port(const char* text, uint16_t* out)
{
    if (!text || !*text)
        return false;
    char* end = NULL;
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    if (errno || !end || *end || value == 0 || value > UINT16_MAX)
        return false;
    *out = (uint16_t)value;
    return true;
}

static bool parse_ipv4(const char* text, struct in_addr* out)
{
    return text && inet_pton(AF_INET, text, out) == 1;
}

static bool parse_endpoint(
    enum peer_mode mode, const char* spec, struct peer_endpoint* out)
{
    memset(out, 0, sizeof(*out));
    out->local.sin_family = AF_INET;
    out->remote.sin_family = AF_INET;
    if (mode != PEER_RENDEZVOUS) {
        uint16_t port = 0;
        if (!parse_port(spec, &port))
            return false;
        out->local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        out->local.sin_port = htons(port);
        out->remote = out->local;
        return true;
    }
    char copy[128];
    size_t length = strlen(spec);
    if (length >= sizeof(copy))
        return false;
    memcpy(copy, spec, length + 1);
    char* fields[4] = {0};
    char* cursor = copy;
    for (int i = 0; i < 4; ++i) {
        fields[i] = cursor;
        char* colon = strchr(cursor, ':');
        if (i < 3) {
            if (!colon)
                return false;
            *colon = '\0';
            cursor = colon + 1;
        } else if (colon) {
            return false;
        }
    }
    uint16_t local_port = 0, remote_port = 0;
    if (!parse_ipv4(fields[0], &out->local.sin_addr)
        || !parse_port(fields[1], &local_port)
        || !parse_ipv4(fields[2], &out->remote.sin_addr)
        || !parse_port(fields[3], &remote_port))
        return false;
    out->local.sin_port = htons(local_port);
    out->remote.sin_port = htons(remote_port);
    return true;
}

static SRTSOCKET connect_peer(enum peer_mode mode, bool sender,
    const struct peer_endpoint* endpoint, const char* passphrase)
{
    SRTSOCKET socket = srt_create_socket();
    if (socket == SRT_INVALID_SOCK)
        fail("cannot create reference socket");
    int live = SRTT_LIVE, timeout = 5000, connect_timeout = 10000;
    int yes = sender ? 1 : 0;
    option(socket, SRTO_TRANSTYPE, &live, sizeof(live));
    option(socket, SRTO_SENDER, &yes, sizeof(yes));
    option(socket, SRTO_RCVTIMEO, &timeout, sizeof(timeout));
    option(socket, SRTO_SNDTIMEO, &timeout, sizeof(timeout));
    option(socket, SRTO_CONNTIMEO, &connect_timeout, sizeof(connect_timeout));
    if (strcmp(passphrase, "-") != 0) {
        int key_length = 16;
        option(socket, SRTO_PASSPHRASE, passphrase, (int)strlen(passphrase));
        option(socket, SRTO_PBKEYLEN, &key_length, sizeof(key_length));
    }
    if (mode == PEER_LISTENER) {
        if (srt_bind(socket, (const struct sockaddr*)&endpoint->local,
                sizeof(endpoint->local))
                == SRT_ERROR
            || srt_listen(socket, 1) == SRT_ERROR)
            fail("cannot listen with reference socket");
        puts("LISTENING");
        fflush(stdout);
        SRTSOCKET accepted = srt_accept(socket, NULL, NULL);
        srt_close(socket);
        if (accepted == SRT_INVALID_SOCK)
            fail("cannot accept reference connection");
        return accepted;
    }
    if (mode == PEER_RENDEZVOUS) {
        int rendezvous = 1;
        option(socket, SRTO_RENDEZVOUS, &rendezvous, sizeof(rendezvous));
        if (srt_bind(socket, (const struct sockaddr*)&endpoint->local,
                sizeof(endpoint->local))
            == SRT_ERROR)
            fail("cannot bind rendezvous reference socket");
        puts("RENDEZVOUS");
        fflush(stdout);
    }
    if (srt_connect(socket, (const struct sockaddr*)&endpoint->remote,
            sizeof(endpoint->remote))
        == SRT_ERROR)
        fail("cannot connect reference socket");
    return socket;
}

static uint64_t transfer(
    SRTSOCKET socket, bool sender, const char* path, uint64_t receive_limit)
{
    FILE* file = fopen(path, sender ? "rb" : "wb");
    if (!file) {
        perror(path);
        exit(2);
    }
    char buffer[2048];
    uint64_t total = 0;
    uint64_t next_progress = 65536;
    uint64_t started = monotonic_ns(), send_ns = 0, sleep_ns = 0;
    uint64_t requested_sleep_ns = 0, packets = 0;
    struct obs_reference_pacer pacer = obs_reference_pacer_start(started);
    for (;;) {
        int size;
        if (sender) {
            size_t read_size = fread(buffer, 1, 1316, file);
            if (!read_size)
                break;
            uint64_t wait_ns;
            while ((wait_ns = obs_reference_pacer_delay(&pacer, monotonic_ns()))
                != 0) {
                struct timespec delay = {
                    .tv_sec = (time_t)(wait_ns / UINT64_C(1000000000)),
                    .tv_nsec = (long)(wait_ns % UINT64_C(1000000000))};
                uint64_t before = monotonic_ns();
                if (nanosleep(&delay, NULL) && errno != EINTR) {
                    perror("nanosleep");
                    exit(2);
                }
                sleep_ns += monotonic_ns() - before;
                requested_sleep_ns += wait_ns;
            }
            uint64_t before = monotonic_ns();
            size = srt_sendmsg(socket, buffer, (int)read_size, -1, 1);
            send_ns += monotonic_ns() - before;
            if (size != (int)read_size)
                fail("cannot send reference payload");
            ++packets;
        } else {
            size = srt_recvmsg(socket, buffer, sizeof(buffer));
            if (size == SRT_ERROR)
                break;
            if (size > 0
                && fwrite(buffer, 1, (size_t)size, file) != (size_t)size) {
                perror("cannot write reference output");
                exit(2);
            }
            fflush(file);
        }
        total += (uint64_t)size;
        if (sender && total >= next_progress) {
            printf("SENT %llu\n", (unsigned long long)total);
            printf("PACING elapsed_ns=%llu send_ns=%llu sleep_ns=%llu "
                   "requested_sleep_ns=%llu\n",
                (unsigned long long)(monotonic_ns() - started),
                (unsigned long long)send_ns, (unsigned long long)sleep_ns,
                (unsigned long long)requested_sleep_ns);
            fflush(stdout);
            next_progress += 65536;
        }
        if (!sender && total >= receive_limit)
            break;
    }
    if (sender)
        printf("PACING packets=%llu elapsed_ns=%llu send_ns=%llu "
               "sleep_ns=%llu requested_sleep_ns=%llu\n",
            (unsigned long long)packets,
            (unsigned long long)(monotonic_ns() - started),
            (unsigned long long)send_ns, (unsigned long long)sleep_ns,
            (unsigned long long)requested_sleep_ns);
    fclose(file);
    return total;
}

int main(int argc, char** argv)
{
    if (argc != 7 && argc != 8) {
        fprintf(stderr,
            "usage: peer send|receive caller|listener|rendezvous "
            "PORT_OR_ENDPOINTS KEY FILE EXPECTED_DYLIB "
            "[RECEIVE_LIMIT_BYTES]\n");
        return 2;
    }
    bool sender = strcmp(argv[1], "send") == 0;
    bool receiver = strcmp(argv[1], "receive") == 0;
    enum peer_mode mode;
    if (strcmp(argv[2], "listener") == 0)
        mode = PEER_LISTENER;
    else if (strcmp(argv[2], "caller") == 0)
        mode = PEER_CALLER;
    else if (strcmp(argv[2], "rendezvous") == 0)
        mode = PEER_RENDEZVOUS;
    else
        return 2;
    struct peer_endpoint endpoint;
    if ((!sender && !receiver) || !parse_endpoint(mode, argv[3], &endpoint)
        || (sender && argc == 8))
        return 2;
    uint64_t receive_limit = 200000;
    if (argc == 8) {
        char* end = NULL;
        errno = 0;
        unsigned long long parsed = strtoull(argv[7], &end, 10);
        if (errno || !end || *end || parsed < 200000 || parsed > 100000000)
            return 2;
        receive_limit = (uint64_t)parsed;
    }
    if (srt_startup() == SRT_ERROR)
        fail("reference startup failed");
    Dl_info info;
    if (!dladdr((const void*)&srt_startup, &info)) {
        fprintf(stderr, "cannot identify reference provider\n");
        return 2;
    }
    char* loaded = realpath(info.dli_fname, NULL);
    char* expected = realpath(argv[6], NULL);
    bool correct_provider = loaded && expected && strcmp(loaded, expected) == 0;
    free(loaded);
    free(expected);
    if (!correct_provider) {
        fprintf(stderr, "unexpected reference provider: %s\n", info.dli_fname);
        return 2;
    }
    printf("PROVIDER %s\n", info.dli_fname);
    fflush(stdout);
    SRTSOCKET socket = connect_peer(mode, sender, &endpoint, argv[4]);
    uint64_t total = transfer(socket, sender, argv[5], receive_limit);
    if (sender) {
        char command[16];
        printf("QUEUED %llu\n", (unsigned long long)total);
        fflush(stdout);
        if (!fgets(command, sizeof(command), stdin)
            || strncmp(command, "quit", 4) != 0)
            return 2;
    }
    srt_close(socket);
    srt_cleanup();
    printf("BYTES %llu\n", (unsigned long long)total);
    return total ? 0 : 1;
}
