// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <srt/srt.h>

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void provider(void)
{
    HMODULE module = GetModuleHandleA("srt.dll");
    char path[MAX_PATH];
    if (!module || !GetModuleFileNameA(module, path, sizeof(path))) {
        fprintf(stderr, "cannot identify reference SRT provider\n");
        exit(2);
    }
    printf("PROVIDER %s\n", path);
    fflush(stdout);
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
    return text && InetPtonA(AF_INET, text, out) == 1;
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
    uint16_t local_port = 0;
    uint16_t remote_port = 0;
    if (!parse_ipv4(fields[0], &out->local.sin_addr)
        || !parse_port(fields[1], &local_port)
        || !parse_ipv4(fields[2], &out->remote.sin_addr)
        || !parse_port(fields[3], &remote_port))
        return false;
    out->local.sin_port = htons(local_port);
    out->remote.sin_port = htons(remote_port);
    return true;
}

static void configure(SRTSOCKET socket, bool sender, const char* passphrase)
{
    int live = SRTT_LIVE;
    int timeout = 5000;
    int connect_timeout = 10000;
    int yes = sender ? 1 : 0;
    if (srt_setsockflag(socket, SRTO_TRANSTYPE, &live, sizeof(live))
            == SRT_ERROR
        || srt_setsockflag(socket, SRTO_SENDER, &yes, sizeof(yes)) == SRT_ERROR
        || srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout, sizeof(timeout))
            == SRT_ERROR
        || srt_setsockflag(socket, SRTO_SNDTIMEO, &timeout, sizeof(timeout))
            == SRT_ERROR
        || srt_setsockflag(socket, SRTO_CONNTIMEO, &connect_timeout,
               sizeof(connect_timeout))
            == SRT_ERROR)
        fail("cannot configure reference socket");
    if (strcmp(passphrase, "-") != 0) {
        int key_length = 16;
        if (srt_setsockflag(
                socket, SRTO_PASSPHRASE, passphrase, (int)strlen(passphrase))
                == SRT_ERROR
            || srt_setsockflag(
                   socket, SRTO_PBKEYLEN, &key_length, sizeof(key_length))
                == SRT_ERROR)
            fail("cannot configure reference encryption");
    }
}

static SRTSOCKET connect_socket(enum peer_mode mode, bool sender,
    const struct peer_endpoint* endpoint, const char* passphrase)
{
    SRTSOCKET socket = srt_create_socket();
    if (socket == SRT_INVALID_SOCK)
        fail("cannot create reference socket");
    configure(socket, sender, passphrase);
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
        if (srt_setsockflag(
                socket, SRTO_RENDEZVOUS, &rendezvous, sizeof(rendezvous))
            == SRT_ERROR)
            fail("cannot enable reference rendezvous");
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

static uint64_t receive_file(SRTSOCKET socket, const char* path)
{
    FILE* output = fopen(path, "wb");
    if (!output) {
        perror("cannot create reference output");
        exit(2);
    }
    uint8_t buffer[2048];
    uint64_t total = 0;
    for (;;) {
        int size = srt_recvmsg(socket, (char*)buffer, sizeof(buffer));
        if (size == SRT_ERROR) {
            /* Diagnostic only: say why reception ended and after how much. */
            printf("RECEIVE_END bytes=%llu state=%d error=%d %s\n",
                (unsigned long long)total, (int)srt_getsockstate(socket),
                srt_getlasterror(NULL), srt_getlasterror_str());
            fflush(stdout);
            break;
        }
        if (size > 0
            && fwrite(buffer, 1, (size_t)size, output) != (size_t)size) {
            perror("cannot write reference output");
            exit(2);
        }
        total += (uint64_t)size;
        fflush(output);
    }
    fclose(output);
    return total;
}

static uint64_t send_file(SRTSOCKET socket, const char* path)
{
    FILE* input = fopen(path, "rb");
    if (!input) {
        perror("cannot open reference input");
        exit(2);
    }
    uint8_t buffer[1316];
    uint64_t total = 0;
    for (;;) {
        size_t size = fread(buffer, 1, sizeof(buffer), input);
        if (!size)
            break;
        int sent = srt_sendmsg(socket, (const char*)buffer, (int)size, -1, 1);
        if (sent != (int)size)
            fail("cannot send reference payload");
        total += size;
        /* Replay the captured transport stream as live media, not a burst. */
        Sleep(15);
    }
    fclose(input);
    return total;
}

int main(int argc, char** argv)
{
    if (argc != 7) {
        fprintf(stderr,
            "usage: reference-peer send|receive caller|listener|rendezvous "
            "PORT_OR_ENDPOINTS PASSPHRASE INPUT_OR_OUTPUT EXPECTED_PROVIDER\n");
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
    if ((!sender && !receiver) || !parse_endpoint(mode, argv[3], &endpoint))
        return 2;
    if (srt_startup() == SRT_ERROR)
        fail("reference startup failed");
    provider();
    char loaded[MAX_PATH];
    HMODULE module = GetModuleHandleA("srt.dll");
    if (!module || !GetModuleFileNameA(module, loaded, sizeof(loaded))
        || _stricmp(loaded, argv[6]) != 0) {
        fprintf(stderr, "unexpected reference provider: %s\n", loaded);
        return 2;
    }
    SRTSOCKET socket = connect_socket(mode, sender, &endpoint, argv[4]);
    uint64_t total =
        sender ? send_file(socket, argv[5]) : receive_file(socket, argv[5]);
    if (sender) {
        /* Keep the connection open until OBS has observed decoded media. */
        char command[16];
        printf("QUEUED %llu\n", (unsigned long long)total);
        fflush(stdout);
        if (!fgets(command, sizeof(command), stdin)
            || strncmp(command, "quit", 4) != 0) {
            fprintf(stderr, "reference sender did not receive quit command\n");
            return 2;
        }
    }
    srt_close(socket);
    srt_cleanup();
    printf("BYTES %llu\n", (unsigned long long)total);
    return total ? 0 : 1;
}
