// SPDX-License-Identifier: MIT
// Synthetic caller for the private live AG1 Backup profile. It behaves like
// a contributing phone: CREATE as slot 0, then JOIN as slot 1, each on its
// own standalone socket, and marked contribution DATA on both.
//
// Never installed and never built without the private live gate. Synthetic
// keys only. Key, pin and passphrase are read from files; none of them is
// accepted on the command line or written to the output.
#include "compat/ag1_live_member_api.hpp"
#include "compat/socket_registry.hpp"
#include "peer_authentication.hpp"
#include "srt/srt.h"

#include <arpa/inet.h>
#include <netinet/in.h>

#include <array>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

namespace compat = robotweax::srt::compat;
namespace pa = robotweax::srt::peer_authentication;
using robotweax::srt::IpEndpoint;
using robotweax::srt::UdpIoResult;
using Clock = std::chrono::steady_clock;

struct Options {
    std::string relay_host;
    std::uint16_t relay_port = 0;
    std::string stream_id;
    std::string key_file, pin_file, passphrase_file;
    std::string context_hex, incarnation_hex;
    std::uint32_t caller_group = 0, listener_group = 0;
    std::string mode = "create-join"; // create, join, create-join
    std::string marker = "marker";
    int join_slot = 1;
    int messages = 0, interval_ms = 20, start_delay_ms = 0;
    int join_delay_ms = 0, join_attempts = 1, join_retry_ms = 200;
    int latency_ms = -1, connect_timeout_ms = 3000, linger_ms = 0;
    std::optional<std::uint32_t> initial_sequence;
    bool no_resend = false;
};

int usage()
{
    std::cerr
        << "usage: robotweax_srt_ag1_caller_fixture\n"
           "  --relay HOST:PORT            IPv4 address and port of the "
           "listener\n"
           "  --stream-id TEXT             stream identifier the listener "
           "selects on\n"
           "  --key-file PATH              caller P-256 scalar, 64 hex digits\n"
           "  --pin-file PATH              trusted listener public key, 128 "
           "hex digits\n"
           "  --passphrase-file PATH       shared passphrase, one line\n"
           "  --context-hex HEX            32-byte Group context, 64 hex "
           "digits\n"
           "  --caller-group ID            caller Group identifier, for "
           "example 0x40000011\n"
           "  --listener-group ID          listener Group identifier\n"
           "  [--mode create-join|create|join]   default create-join\n"
           "  [--slot 0|1]                 JOIN slot, default 1\n"
           "  [--initial-sequence N]       31-bit initial sequence number for "
           "JOIN alignment\n"
           "  [--incarnation-hex HEX]      16-byte incarnation, required for "
           "--mode join\n"
           "  [--messages N] [--interval-ms N] [--start-delay-ms N] [--marker "
           "TEXT]\n"
           "  [--join-delay-ms N] [--join-attempts N] [--join-retry-ms N]\n"
           "  [--latency-ms N] [--connect-timeout-ms N] [--linger-ms N]\n"
           "  [--no-resend]                fixture builds only: never "
           "retransmit DATA\n";
    return 2;
}

bool number(std::string_view text, auto& value)
{
    int base = 10;
    if (text.starts_with("0x") || text.starts_with("0X")) {
        text.remove_prefix(2);
        base = 16;
    }
    const auto result =
        std::from_chars(text.data(), text.data() + text.size(), value, base);
    return result.ec == std::errc {} && result.ptr == text.data() + text.size();
}

bool parse(int argc, char** argv, Options& options)
{
    for (int index = 1; index < argc; ++index) {
        const std::string_view name = argv[index];
        if (name == "--no-resend") {
            options.no_resend = true;
            continue;
        }
        if (index + 1 >= argc)
            return false;
        const std::string_view value = argv[++index];
        bool ok = true;
        if (name == "--relay") {
            const auto colon = value.rfind(':');
            ok = colon != std::string_view::npos
                && number(value.substr(colon + 1), options.relay_port);
            options.relay_host = std::string(value.substr(0, colon));
        } else if (name == "--stream-id")
            options.stream_id = value;
        else if (name == "--key-file")
            options.key_file = value;
        else if (name == "--pin-file")
            options.pin_file = value;
        else if (name == "--passphrase-file")
            options.passphrase_file = value;
        else if (name == "--context-hex")
            options.context_hex = value;
        else if (name == "--incarnation-hex")
            options.incarnation_hex = value;
        else if (name == "--caller-group")
            ok = number(value, options.caller_group);
        else if (name == "--listener-group")
            ok = number(value, options.listener_group);
        else if (name == "--mode")
            options.mode = value;
        else if (name == "--slot")
            ok = number(value, options.join_slot);
        else if (name == "--initial-sequence") {
            std::uint32_t sequence = 0;
            ok = number(value, sequence) && sequence <= 0x7fff'ffffU;
            if (ok)
                options.initial_sequence = sequence;
        } else if (name == "--marker")
            options.marker = value;
        else if (name == "--messages")
            ok = number(value, options.messages);
        else if (name == "--interval-ms")
            ok = number(value, options.interval_ms);
        else if (name == "--start-delay-ms")
            ok = number(value, options.start_delay_ms);
        else if (name == "--join-delay-ms")
            ok = number(value, options.join_delay_ms);
        else if (name == "--join-attempts")
            ok = number(value, options.join_attempts);
        else if (name == "--join-retry-ms")
            ok = number(value, options.join_retry_ms);
        else if (name == "--latency-ms")
            ok = number(value, options.latency_ms);
        else if (name == "--connect-timeout-ms")
            ok = number(value, options.connect_timeout_ms);
        else if (name == "--linger-ms")
            ok = number(value, options.linger_ms);
        else
            ok = false;
        if (!ok)
            return false;
    }
    const bool mode_ok = options.mode == "create-join"
        || options.mode == "create" || options.mode == "join";
    return mode_ok && !options.relay_host.empty() && options.relay_port != 0
        && !options.stream_id.empty() && !options.key_file.empty()
        && !options.pin_file.empty() && !options.passphrase_file.empty()
        && options.caller_group != 0 && options.listener_group != 0
        && options.messages >= 0 && options.interval_ms >= 0
        && (options.join_slot == 0 || options.join_slot == 1)
        && options.join_attempts >= 1
        && (options.mode != "join" || !options.incarnation_hex.empty())
        && options.marker.find_first_of("\"\\ \n") == std::string::npos;
}

// Decodes exactly `out.size()` bytes of hex. Whitespace is ignored. Nothing
// about the content is reported on failure.
template <std::size_t Size>
bool hex(std::string_view text, std::array<std::byte, Size>& out)
{
    std::size_t digits = 0;
    unsigned value = 0;
    for (const char character : text) {
        if (character == ' ' || character == '\n' || character == '\r'
            || character == '\t')
            continue;
        unsigned nibble = 0;
        if (character >= '0' && character <= '9')
            nibble = static_cast<unsigned>(character - '0');
        else if (character >= 'a' && character <= 'f')
            nibble = static_cast<unsigned>(character - 'a') + 10U;
        else if (character >= 'A' && character <= 'F')
            nibble = static_cast<unsigned>(character - 'A') + 10U;
        else
            return false;
        if (digits >= Size * 2)
            return false;
        value = value << 4U | nibble;
        if (digits % 2 == 1) {
            out[digits / 2] = static_cast<std::byte>(value);
            value = 0;
        }
        ++digits;
    }
    return digits == Size * 2;
}

std::optional<std::string> read_file(const std::string& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream)
        return std::nullopt;
    std::string text((std::istreambuf_iterator<char>(stream)),
        std::istreambuf_iterator<char>());
    return text;
}

template <std::size_t Size>
std::string to_hex(const std::array<std::byte, Size>& bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string text;
    for (const auto byte : bytes) {
        text += digits[std::to_integer<unsigned>(byte) >> 4U];
        text += digits[std::to_integer<unsigned>(byte) & 15U];
    }
    return text;
}

struct Secrets {
    std::array<std::byte, 32> key {};
    std::array<std::byte, 64> pin {};
    std::string passphrase;
};

std::mutex output_mutex;
void emit(const std::string& line)
{
    std::lock_guard lock(output_mutex);
    std::cout << line << std::endl;
}

std::int64_t now_ns()
{
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        Clock::now().time_since_epoch())
        .count();
}

struct Member {
    const char* role = "create";
    std::uint8_t slot = 0;
    SRTSOCKET socket = SRT_INVALID_SOCK;
    std::shared_ptr<compat::DatagramChannel> channel;
    // Set from this member's own outgoing datagrams. The caller sends its
    // authenticated key controls only after it has verified the listener's
    // proof, so either one marks the proof as complete on this side.
    std::atomic<bool> key_request_sent {false}, key_response_sent {false};
    bool connected = false;
    std::optional<std::uint32_t> initial_sequence;
    std::array<std::byte, 16> incarnation {};
    std::thread sender;
    int sent = 0, send_errors = 0;

    static UdpIoResult observe(std::span<const std::byte> bytes,
        IpEndpoint peer, void* opaque) noexcept
    {
        auto& member = *static_cast<Member*>(opaque);
        if (bytes.size() >= 16) {
            const auto first = std::to_integer<unsigned>(bytes[0]) << 8U
                | std::to_integer<unsigned>(bytes[1]);
            const auto subtype = std::to_integer<unsigned>(bytes[2]) << 8U
                | std::to_integer<unsigned>(bytes[3]);
            if (first == 0xffffU) { // control, user-defined type 0x7fff
                if (subtype == 0x7f03U)
                    member.key_request_sent.store(true);
                if (subtype == 0x7f04U)
                    member.key_response_sent.store(true);
            }
        }
        return member.channel->socket.send_to(bytes, peer);
    }
};

bool set(
    SRTSOCKET socket, SRT_SOCKOPT option, const void* value, std::size_t size)
{
    return srt_setsockflag(socket, option, value, static_cast<int>(size)) == 0;
}

// One connection attempt. Prints one result line and returns whether the
// member reached "keys acknowledged, admission unconfirmed".
bool connect(const Options& options, const Secrets& secrets,
    const pa::Digest& context, Member& member, bool create,
    const std::array<std::byte, 16>& incarnation, int attempt,
    std::optional<std::uint32_t> initial_sequence = std::nullopt)
{
    const auto started = now_ns();
    member.socket = srt_create_socket();
    const auto socket = member.socket;
    const int enabled = 1, gcm = 2, key_length = 32,
              timeout = options.connect_timeout_ms;
    bool configured = socket != SRT_INVALID_SOCK
        && set(socket, SRTO_PASSPHRASE, secrets.passphrase.data(),
            secrets.passphrase.size())
        && set(socket, SRTO_CRYPTOMODE, &gcm, sizeof(gcm))
        && set(socket, SRTO_PBKEYLEN, &key_length, sizeof(key_length))
        && set(socket, SRTO_ROBOTWEAX_SESSIONAUTH, &enabled, sizeof(enabled))
        && set(socket, SRTO_ROBOTWEAX_PEERAUTH_KEY, secrets.key.data(),
            secrets.key.size())
        && set(socket, SRTO_ROBOTWEAX_PEERAUTH_TRUSTED, secrets.pin.data(),
            secrets.pin.size())
        && set(
            socket, SRTO_ROBOTWEAX_PEERAUTH_POLICY, &enabled, sizeof(enabled))
        && set(socket, SRTO_CONNTIMEO, &timeout, sizeof(timeout))
        && set(socket, SRTO_SNDTIMEO, &timeout, sizeof(timeout))
        && set(socket, SRTO_STREAMID, options.stream_id.data(),
            options.stream_id.size())
        && (options.latency_ms < 0
            || set(socket, SRTO_LATENCY, &options.latency_ms,
                sizeof(options.latency_ms)));
    const pa::Ag1Binding binding {context,
        create ? std::array<std::byte, 16> {} : incarnation,
        options.caller_group, options.listener_group, member.slot};
    configured = configured
        && compat::ag1::configure_live_caller(
            socket, binding, create, initial_sequence);

    // Bind first so the channel exists and this member's own sends can be seen.
    sockaddr_in local {};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    bool traced = false;
    if (configured
        && srt_bind(
               socket, reinterpret_cast<const sockaddr*>(&local), sizeof(local))
            == 0) {
        if (const auto record =
                compat::SocketRegistry::instance().find(socket)) {
            std::lock_guard lock(record->mutex);
            member.channel = record->channel;
            member.initial_sequence = record->connection_initial_sequence;
        }
        if (member.channel) {
            member.channel->set_send_hook_for_testing(Member::observe, &member);
            traced = true;
        }
    }

    sockaddr_in relay {};
    relay.sin_family = AF_INET;
    relay.sin_port = htons(options.relay_port);
    int result = SRT_ERROR, error = 0, reject = 0;
    if (!configured) {
        error = srt_getlasterror(nullptr);
    } else if (::inet_pton(AF_INET, options.relay_host.c_str(), &relay.sin_addr)
        != 1) {
        error = SRT_EINVPARAM;
    } else {
        result = srt_connect(
            socket, reinterpret_cast<const sockaddr*>(&relay), sizeof(relay));
        if (result != 0) {
            error = srt_getlasterror(nullptr);
            reject = srt_getrejectreason(socket);
        }
    }
    member.connected =
        result == 0 && srt_getsockstate(socket) == SRTS_CONNECTED;
    const bool unconfirmed =
        member.connected && srt_groupof(socket) == SRT_INVALID_SOCK;
    if (member.connected) {
        if (const auto record =
                compat::SocketRegistry::instance().find(socket)) {
            std::lock_guard lock(record->mutex);
            if (record->live_ag1_caller_ids)
                member.incarnation = record->live_ag1_caller_ids->incarnation;
        }
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (options.no_resend) {
            std::shared_ptr<compat::ConnectionRuntime> runtime;
            if (const auto record =
                    compat::SocketRegistry::instance().find(socket)) {
                std::lock_guard lock(record->mutex);
                runtime = record->runtime;
            }
            if (runtime)
                runtime->disable_ag1_resends_for_testing();
        }
#endif
    }
    // Keys can only be acknowledged after the proof, so a connected member
    // has both. Otherwise the proof is known only when sends were traced.
    const bool proof = member.connected || member.key_request_sent.load()
        || member.key_response_sent.load();
    const auto tri = [](bool known, bool value) {
        return !known ? "null" : value ? "true" : "false";
    };
    std::string line = "{\"event\":\"member\",\"role\":\"";
    line += member.role;
    line += "\",\"slot\":" + std::to_string(member.slot) + ",\"attempt\":"
        + std::to_string(attempt) + ",\"socket\":" + std::to_string(socket)
        + ",\"configured\":" + (configured ? "true" : "false") + ",\"proof\":"
        + tri(member.connected || traced, proof) + ",\"initial_km\":"
        + (member.connected ? "true" : "false") + ",\"state\":\""
        + (unconfirmed             ? "connected_unconfirmed"
                : member.connected ? "connected"
                                   : "failed")
        + "\"" + ",\"incarnation\":\""
        + (member.connected ? to_hex(member.incarnation) : "") + "\""
        + ",\"error\":" + std::to_string(error) + ",\"reject_reason\":"
        + std::to_string(reject) + ",\"started_ns\":" + std::to_string(started)
        + ",\"finished_ns\":" + std::to_string(now_ns()) + "}";
    emit(line);
    if (!member.connected) {
        if (member.channel)
            member.channel->set_send_hook_for_testing(nullptr, nullptr);
        member.channel.reset();
        if (socket != SRT_INVALID_SOCK)
            (void)srt_close(socket);
        member.socket = SRT_INVALID_SOCK;
        member.key_request_sent.store(false);
        member.key_response_sent.store(false);
    }
    return member.connected;
}

void contribute(const Options& options, Member& member)
{
    std::this_thread::sleep_for(
        std::chrono::milliseconds(options.start_delay_ms));
    for (int index = 0; index < options.messages; ++index) {
        const std::string payload = "AG1-FIXTURE marker=" + options.marker
            + " slot=" + std::to_string(member.slot)
            + " index=" + std::to_string(index);
        const auto before = now_ns();
        const int result = srt_sendmsg2(member.socket, payload.data(),
            static_cast<int>(payload.size()), nullptr);
        const bool ok = result == static_cast<int>(payload.size());
        ok ? ++member.sent : ++member.send_errors;
        emit("{\"event\":\"data\",\"role\":\"" + std::string(member.role)
            + "\",\"slot\":" + std::to_string(member.slot) + ",\"index\":"
            + std::to_string(index) + ",\"ok\":" + (ok ? "true" : "false")
            + ",\"error\":" + std::to_string(ok ? 0 : srt_getlasterror(nullptr))
            + ",\"sent_ns\":" + std::to_string(before) + "}");
        std::this_thread::sleep_for(
            std::chrono::milliseconds(options.interval_ms));
    }
}

void finish(Member& member)
{
    if (member.sender.joinable())
        member.sender.join();
    if (member.socket == SRT_INVALID_SOCK)
        return;
    SRT_TRACEBSTATS statistics {};
    const bool known = srt_bstats(member.socket, &statistics, 0) == 0;
    emit("{\"event\":\"summary\",\"role\":\"" + std::string(member.role)
        + "\",\"slot\":" + std::to_string(member.slot) + ",\"messages_sent\":"
        + std::to_string(member.sent) + ",\"send_errors\":"
        + std::to_string(member.send_errors) + ",\"packets_sent\":"
        + (known ? std::to_string(statistics.pktSentTotal) : "null")
        + ",\"packets_retransmitted\":"
        + (known ? std::to_string(statistics.pktRetransTotal) : "null")
        + ",\"state_at_close\":"
        + std::to_string(srt_getsockstate(member.socket)) + "}");
}

} // namespace

int main(int argc, char** argv)
{
    Options options;
    if (!parse(argc, argv, options))
        return usage();
#ifndef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (options.no_resend) {
        std::cerr << "--no-resend needs a build with the r6 fixtures\n";
        return 2;
    }
#endif
    Secrets secrets;
    pa::Digest context {};
    std::array<std::byte, 16> incarnation {};
    const auto key = read_file(options.key_file);
    const auto pin = read_file(options.pin_file);
    auto passphrase = read_file(options.passphrase_file);
    if (!key || !pin || !passphrase || !hex(*key, secrets.key)
        || !hex(*pin, secrets.pin)) {
        std::cerr << "key, pin or passphrase file is missing or malformed\n";
        return 2;
    }
    while (!passphrase->empty()
        && (passphrase->back() == '\n' || passphrase->back() == '\r'))
        passphrase->pop_back();
    secrets.passphrase = std::move(*passphrase);
    if (!hex(options.context_hex, context)
        || (!options.incarnation_hex.empty()
            && !hex(options.incarnation_hex, incarnation))) {
        std::cerr << "context or incarnation is not the expected hex length\n";
        return 2;
    }
    if (srt_startup() < 0)
        return 2;

    Member first, second;
    second.role = "join";
    second.slot = static_cast<std::uint8_t>(options.join_slot);
    bool ok = true;
    const bool create = options.mode != "join", join = options.mode != "create";
    if (create) {
        ok = connect(options, secrets, context, first, true, {}, 1);
        if (ok) {
            incarnation = first.incarnation;
            first.sender = std::thread([&] {
                contribute(options, first);
            });
        }
    }
    if (ok && join) {
        std::this_thread::sleep_for(
            std::chrono::milliseconds(options.join_delay_ms));
        const auto join_sequence = options.initial_sequence
            ? options.initial_sequence
            : first.initial_sequence;
        bool joined = false;
        for (int attempt = 1; attempt <= options.join_attempts && !joined;
            ++attempt) {
            joined = connect(options, secrets, context, second, false,
                incarnation, attempt, join_sequence);
            if (!joined && attempt < options.join_attempts)
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(options.join_retry_ms));
        }
        ok = joined;
        if (joined)
            second.sender = std::thread([&] {
                contribute(options, second);
            });
    }
    if (first.sender.joinable())
        first.sender.join();
    if (second.sender.joinable())
        second.sender.join();
    std::this_thread::sleep_for(std::chrono::milliseconds(options.linger_ms));
    for (auto* member : {&first, &second}) {
        finish(*member);
        ok = ok && member->send_errors == 0;
        if (member->channel)
            member->channel->set_send_hook_for_testing(nullptr, nullptr);
        if (member->socket != SRT_INVALID_SOCK)
            (void)srt_close(member->socket);
    }
    (void)srt_cleanup();
    return ok ? 0 : 1;
}
