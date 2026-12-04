// SPDX-License-Identifier: MIT
#include "test.hpp"
#include "compat/acp1_group_context.hpp"
#include "compat/socket_registry.hpp"
#include "compat/group_registry.hpp"
#include "compat/transport_runtime.hpp"
#include "srt/srt.h"
#include "robotweax/srt/handshake_datagram.hpp"
#include <atomic>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>
using namespace robotweax::srt;
using namespace robotweax::srt::compat;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
namespace {
struct Sockets {
    std::vector<SRTSOCKET> handles;
    Sockets()
    {
        REQUIRE_EQ(srt_startup(), 0);
    }
    ~Sockets()
    {
        for (const auto s : handles)
            (void)srt_close(s);
        (void)srt_cleanup();
    }
    SRTSOCKET own(SRTSOCKET s)
    {
        REQUIRE(s != SRT_INVALID_SOCK);
        handles.push_back(s);
        return s;
    }
};
void set(SRTSOCKET s, SRT_SOCKOPT o, int v)
{
    REQUIRE_EQ(srt_setsockflag(s, o, &v, sizeof(v)), 0);
}
bool flag(SRTSOCKET s, SRT_SOCKOPT o)
{
    bool v = false;
    int n = sizeof(v);
    REQUIRE_EQ(srt_getsockflag(s, o, &v, &n), 0);
    return v;
}
void configure(SRTSOCKET s, bool acp = true, bool gcm = true)
{
    set(s, SRTO_ROBOTWEAX_SESSIONAUTH, 1);
    if (acp)
        set(s, SRTO_ROBOTWEAX_ACP1_REQUIRED, 1);
    constexpr char pass[] = "acp1-group-password";
    REQUIRE_EQ(srt_setsockflag(s, SRTO_PASSPHRASE, pass, sizeof(pass) - 1), 0);
    set(s, SRTO_LATENCY, 20);
    set(s, SRTO_CONNTIMEO, 700);
    set(s, SRTO_SNDTIMEO, 2000);
    set(s, SRTO_RCVTIMEO, 2000);
    set(s, SRTO_KMREFRESHRATE, 8);
    set(s, SRTO_KMPREANNOUNCE, 1);
#ifdef ENABLE_AEAD_API_PREVIEW
    if (gcm)
        set(s, SRTO_CRYPTOMODE, 2);
#else
    (void)gcm;
#endif
}
std::shared_ptr<ConnectionRuntime> connected_runtime(SRTSOCKET s)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {2};
    do {
        const auto record = SocketRegistry::instance().find(s);
        if (record) {
            std::lock_guard lock(record->mutex);
            // Runtime attachment precedes public CONNECTED publication.
            // ACP1_ACTIVE is only promised after that state transition.
            if (record->state == SRTS_CONNECTED && record->runtime)
                return record->runtime;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    } while (std::chrono::steady_clock::now() < deadline);
    REQUIRE(false);
    return {};
}
// Set by the test that owns the transfer, so a failure names its case.
const char* transfer_case = "";
int key_state(SRTSOCKET socket, SRT_SOCKOPT option)
{
    std::int32_t state = -1;
    int size = sizeof(state);
    return srt_getsockflag(socket, option, &state, &size) == 0 ? state : -1;
}
void report_members(const char* side, SRTSOCKET handle)
{
    std::array<SRT_SOCKGROUPDATA, 16> members {};
    std::size_t count = members.size();
    if (srt_group_data(handle, members.data(), &count) < 0) {
        std::fprintf(stderr, "  %s %d: no group data\n", side, handle);
        return;
    }
    for (std::size_t i = 0; i < count; ++i) {
        SRT_TRACEBSTATS stats {};
        (void)srt_bstats(members[i].id, &stats, 0);
        std::fprintf(stderr,
            "  %s member=%d sockstate=%d memberstate=%d sndkm=%d rcvkm=%d "
            "sent=%lld recv=%lld retrans=%d rcvdrop=%d undecrypt=%d "
            "belated=%lld\n",
            side, members[i].id, static_cast<int>(members[i].sockstate),
            static_cast<int>(members[i].memberstate),
            key_state(members[i].id, SRTO_SNDKMSTATE),
            key_state(members[i].id, SRTO_RCVKMSTATE),
            static_cast<long long>(stats.pktSentTotal),
            static_cast<long long>(stats.pktRecvTotal), stats.pktRetransTotal,
            stats.pktRcvDropTotal, stats.pktRcvUndecryptTotal,
            static_cast<long long>(stats.pktRcvBelated));
    }
}
// A payload is 256 copies of the low byte of its message number. On a
// mismatch, say whether another message of the sequence arrived (a duplicate,
// a reordering or a loss) or bytes that are no message at all (for example a
// packet opened with the wrong key).
void report_mismatch(SRTSOCKET from, SRTSOCKET to, unsigned first,
    unsigned expected, const std::array<char, 1500>& received, std::size_t size)
{
    bool uniform = true;
    for (std::size_t k = 1; k < size; ++k)
        uniform = uniform && received[k] == received[0];
    std::fprintf(stderr,
        "payload mismatch in case '%s', transfer starting at %u: expected "
        "message %u, got %s",
        transfer_case, first, expected,
        uniform ? "a whole message numbered " : "bytes that are no message: ");
    if (uniform) {
        std::fprintf(stderr, "%u",
            static_cast<unsigned>(static_cast<unsigned char>(received[0])));
    } else {
        for (std::size_t k = 0; k < 16 && k < size; ++k)
            std::fprintf(stderr, "%02x",
                static_cast<unsigned>(static_cast<unsigned char>(received[k])));
    }
    std::fprintf(stderr, "\n");
    report_members("sender", from);
    report_members("receiver", to);
}
void transfer(SRTSOCKET from, SRTSOCKET to, unsigned first, unsigned count)
{
    for (unsigned i = first; i < first + count; ++i) {
        std::array<char, 256> payload {};
        payload.fill(static_cast<char>(i));
        REQUIRE_EQ(srt_sendmsg(from, payload.data(), payload.size(), -1, 1),
            static_cast<int>(payload.size()));
        std::array<char, 1500> received {};
        REQUIRE_EQ(srt_recvmsg(to, received.data(), received.size()),
            static_cast<int>(payload.size()));
        if (!std::equal(payload.begin(), payload.end(), received.begin()))
            report_mismatch(from, to, first, i, received, payload.size());
        REQUIRE(std::equal(payload.begin(), payload.end(), received.begin()));
    }
}
}
TEST(acp1_groups_broadcast_backup_rotation_late_join_replacement_and_policy)
{
    for (const auto type : {SRT_GTYPE_BROADCAST, SRT_GTYPE_BACKUP}) {
        for (const bool gcm : {false, true}) {
#ifndef ENABLE_AEAD_API_PREVIEW
            if (gcm)
                continue;
#endif
            transfer_case = type == SRT_GTYPE_BROADCAST
                ? (gcm ? "Broadcast, AES-GCM" : "Broadcast, AES-CTR")
                : (gcm ? "Backup, AES-GCM" : "Backup, AES-CTR");
            Sockets sockets;
            const auto listener = sockets.own(srt_create_socket());
            const auto group = sockets.own(srt_create_group(type));
            configure(listener, true, gcm);
            configure(group, true, gcm);
            set(listener, SRTO_GROUPCONNECT, 1);
            set(listener, SRTO_ROBOTWEAX_PATHID_REQUIRED, 1);
            set(group, SRTO_ROBOTWEAX_PATHID_REQUIRED, 1);
            if (type == SRT_GTYPE_BACKUP) {
                set(listener, SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED, 1);
                set(group, SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED, 1);
            }
            REQUIRE(!flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
            if (!gcm) {
                sockaddr_in reject_address {};
                reject_address.sin_family = AF_INET;
                reject_address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                REQUIRE_EQ(srt_bind(listener,
                               reinterpret_cast<sockaddr*>(&reject_address),
                               sizeof(reject_address)),
                    0);
                REQUIRE_EQ(srt_listen(listener, 8), SRT_ERROR);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
                reject_address.sin_port = htons(9);
                auto* config = srt_create_config();
                REQUIRE(config);
                REQUIRE_EQ(
                    srt_config_add(config, SRTO_ROBOTWEAX_PATHID, "path-a", 6),
                    0);
                auto endpoint = srt_prepare_endpoint(nullptr,
                    reinterpret_cast<const sockaddr*>(&reject_address),
                    sizeof(reject_address));
                endpoint.config = config;
                REQUIRE_EQ(srt_connect_group(group, &endpoint, 1), SRT_ERROR);
                srt_delete_config(config);
                REQUIRE_EQ(endpoint.errorcode, SRT_ESECFAIL);
                REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESECFAIL);
                continue;
            }
            sockaddr_in address {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                           sizeof(address)),
                0);
            REQUIRE_EQ(srt_listen(listener, 8), 0);
            int size = sizeof(address);
            REQUIRE_EQ(srt_getsockname(listener,
                           reinterpret_cast<sockaddr*>(&address), &size),
                0);
            bool first_join = true;
            const auto join = [&](const char* path) {
                auto* config = srt_create_config();
                REQUIRE(config);
                REQUIRE_EQ(srt_config_add(config, SRTO_ROBOTWEAX_PATHID, path,
                               std::strlen(path)),
                    0);
                auto endpoint = srt_prepare_endpoint(nullptr,
                    reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address));
                endpoint.config = config;
                const auto result = srt_connect_group(group, &endpoint, 1);
                srt_delete_config(config);
                REQUIRE(result != SRT_ERROR);
                // Only the first synchronous join blocks. Later joins must
                // wait for CONNECTED, which itself must imply an active runtime.
                if (!first_join) {
                    const auto deadline = std::chrono::steady_clock::now()
                        + std::chrono::seconds {2};
                    while (srt_getsockstate(endpoint.id) != SRTS_CONNECTED
                        && std::chrono::steady_clock::now() < deadline)
                        std::this_thread::sleep_for(
                            std::chrono::milliseconds {1});
                }
                first_join = false;
                REQUIRE_EQ(srt_getsockstate(endpoint.id), SRTS_CONNECTED);
                REQUIRE(flag(endpoint.id, SRTO_ROBOTWEAX_ACP1_ACTIVE));
                REQUIRE(flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
                return endpoint.id;
            };
            const auto first = join("path-a");
            const auto mirror =
                sockets.own(srt_accept(listener, nullptr, nullptr));
            REQUIRE(flag(mirror, SRTO_ROBOTWEAX_ACP1_REQUIRED));
            REQUIRE(flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
            REQUIRE(flag(mirror, SRTO_ROBOTWEAX_ACP1_ACTIVE));
            transfer(group, mirror, 1, 20);
            transfer(mirror, group, 31, 20);
            const auto second = join("path-b");
            transfer(group, mirror, 61, 20);
            transfer(mirror, group, 91, 20);
            REQUIRE_EQ(srt_close(first), 0);
            transfer(group, mirror, 121, 20);
            transfer(mirror, group, 151, 20);
            const auto replacement = join("path-a");
            REQUIRE(replacement != first);
            transfer(group, mirror, 181, 20);
            REQUIRE(flag(second, SRTO_ROBOTWEAX_ACP1_ACTIVE));
            REQUIRE(flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
            const int disabled = 0;
            REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_ACP1_REQUIRED,
                           &disabled, sizeof(disabled)),
                SRT_ERROR);
            REQUIRE_EQ(srt_setsockflag(second, SRTO_ROBOTWEAX_ACP1_REQUIRED,
                           &disabled, sizeof(disabled)),
                SRT_ERROR);
            auto* config = srt_create_config();
            REQUIRE(config);
            REQUIRE_EQ(srt_config_add(config, SRTO_ROBOTWEAX_ACP1_REQUIRED,
                           &disabled, sizeof(disabled)),
                0);
            auto endpoint = srt_prepare_endpoint(nullptr,
                reinterpret_cast<const sockaddr*>(&address), sizeof(address));
            endpoint.config = config;
            REQUIRE_EQ(srt_connect_group(group, &endpoint, 1), SRT_ERROR);
            REQUIRE_EQ(endpoint.errorcode, SRT_EINVPARAM);
            srt_delete_config(config);
        }
    }
}
// #190 CRYPTO-06: ACP1 v5 binds bonding membership, but not the dispatch
// group, source or initial sequence a multicast member learns at setup. The
// profile is refused on dispatch groups and dispatch listeners.
TEST(acp1_refuses_multicast_groups_and_dispatch_listeners)
{
    Sockets sockets;
    const auto group =
        sockets.own(srt_create_group(ROBOTWEAX_SRT_GTYPE_MULTICAST));
    const int enabled = 1;
    REQUIRE_EQ(srt_setsockflag(group, SRTO_ROBOTWEAX_ACP1_REQUIRED, &enabled,
                   sizeof(enabled)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);
    set(group, SRTO_ROBOTWEAX_ACP1_REQUIRED, 0);
    REQUIRE(!flag(group, SRTO_ROBOTWEAX_ACP1_REQUIRED));
    REQUIRE_EQ(
        srt_setsockflag(group, SRTO_RENDEZVOUS, &enabled, sizeof(enabled)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVOP);

    for (const bool acp : {true, false}) {
        const auto listener = sockets.own(srt_create_socket());
        configure(listener, acp);
        sockaddr_in multicast {};
        multicast.sin_family = AF_INET;
        multicast.sin_addr.s_addr = htonl(0xefff850cU); // 239.255.133.12
        multicast.sin_port = htons(26'011);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_MCAST_GROUP,
                       &multicast, sizeof(multicast)),
            0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_setsockflag(listener, SRTO_ROBOTWEAX_MCAST_IFACE,
                       &address, sizeof(address)),
            0);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            0);
        if (acp) {
            REQUIRE_EQ(srt_listen(listener, 4), SRT_ERROR);
            REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        } else {
            REQUIRE_EQ(srt_listen(listener, 4), 0);
        }
    }
}
TEST(acp1_groups_reject_legacy_member_without_fallback)
{
    for (const bool protected_sender : {true, false}) {
        Sockets sockets;
        const auto listener = sockets.own(srt_create_socket());
        const auto group = sockets.own(srt_create_group(SRT_GTYPE_BROADCAST));
        configure(listener, !protected_sender);
        configure(group, protected_sender);
        set(listener, SRTO_GROUPCONNECT, 1);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener, 4), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        auto endpoint = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        REQUIRE_EQ(srt_connect_group(group, &endpoint, 1), SRT_ERROR);
        REQUIRE(!flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
    }
}

TEST(acp1_groups_standby_controls_authenticate_before_monitoring_and_liveness)
{
    std::uint64_t now = 1000;
    const auto clock = [](void* p) noexcept {
        return *static_cast<std::uint64_t*>(p);
    };
    auto service = std::make_shared<StandbyRttService>(clock, &now);
    auto group = std::make_shared<GroupRecord>();
    group->type = SRT_GTYPE_BACKUP;
    auto channel = std::make_shared<DatagramChannel>();
    std::vector<std::byte> sent;
    channel->set_send_hook_for_testing(
        [](std::span<const std::byte> bytes, IpEndpoint, void* p) noexcept {
            auto& out = *static_cast<std::vector<std::byte>*>(p);
            out.assign(bytes.begin(), bytes.end());
            return UdpIoResult {.bytes_transferred = bytes.size()};
        },
        &sent);
    StandbyRttIdentity identity {};
    identity.caller.fill(std::byte {1});
    identity.listener.fill(std::byte {2});
    const auto context =
        acp1_group_context({0x40000001, GroupType::backup, 0, 1},
            {0x40000002, GroupType::backup, 0, 1}, {}, true, identity);
    auto local = std::make_shared<CryptoSession>(
        CryptoConfiguration {.passphrase = "acp1-group-password"});
    CryptoSession remote({.passphrase = "acp1-group-password"});
    REQUIRE_EQ(local->start_session_authentication(true, 5), Error::none);
    REQUIRE_EQ(remote.start_session_authentication(false, 5), Error::none);
    REQUIRE_EQ(remote.establish_session_authentication(
                   local->session_authentication()->parameters(), 77, 66, 0, 0,
                   context),
        Error::none);
    REQUIRE_EQ(local->establish_session_authentication(
                   remote.session_authentication()->parameters(), 66, 77, 0, 0,
                   context),
        Error::none);
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::experimental_acp1, 1), Error::none);
    const auto peer = IpEndpoint::loopback(9022);
    auto runtime = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.channel = channel,
            .group = group,
            .peer = peer,
            .local_socket_id = 66,
            .peer_socket_id = 77,
            .initial_sequence = SequenceNumber {900},
            .standby_rtt_identity = identity,
            .standby_rtt_caller = true,
            .standby_rtt_service_for_testing = service,
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .crypto = local,
            .now_function = clock,
            .now_context = &now});
    const auto health = runtime->response_health();
    (void)runtime->poll();
    REQUIRE_EQ(sent.size(),
        standby_rtt_datagram_size + authenticated_control_overhead);
    const auto decoded = decode_packet(sent);
    REQUIRE(decoded);
    PacketView opened;
    REQUIRE(
        remote.session_authentication()->open_control(decoded.packet, opened));
    const auto request = decode_standby_rtt_packet(opened);
    REQUIRE(request);
    auto echo = request.message;
    echo.kind = StandbyRttKind::echo;
    std::array<std::byte, standby_rtt_datagram_size> bare {};
    REQUIRE(encode_standby_rtt_datagram(echo, PacketTimestamp {10}, 66, bare));
    now = 5000;
    runtime->process_packet(decode_packet(bare).packet, peer);
    REQUIRE_EQ(runtime->standby_rtt_data().samples, 0U);
    std::array<std::byte, 1500> protected_echo {};
    std::size_t written = 0;
    REQUIRE_EQ(remote.session_authentication()->seal_control(
                   bare, protected_echo, written),
        Error::none);
    auto damaged = protected_echo;
    damaged[written - 1] ^= std::byte {1};
    runtime->process_packet(
        decode_packet(std::span {damaged}.first(written)).packet, peer);
    REQUIRE_EQ(runtime->standby_rtt_data().samples, 0U);
    runtime->process_packet(
        decode_packet(std::span {protected_echo}.first(written)).packet, peer);
    REQUIRE_EQ(runtime->standby_rtt_data().samples, 1U);
    runtime->process_packet(
        decode_packet(std::span {protected_echo}.first(written)).packet, peer);
    REQUIRE_EQ(runtime->standby_rtt_data().samples, 1U);
    REQUIRE_EQ(runtime->response_health().last_response_microseconds,
        health.last_response_microseconds);
    REQUIRE_EQ(group->send_authority_revision, 0U);
}

namespace {
struct GroupTamper {
    std::shared_ptr<DatagramChannel> channel;
    unsigned mode = 0;
    std::atomic_uint altered {0};
    ~GroupTamper()
    {
        if (channel)
            channel->set_send_hook_for_testing(nullptr, nullptr);
    }
};
UdpIoResult tamper_group_response(
    std::span<const std::byte> bytes, IpEndpoint peer, void* opaque) noexcept
{
    auto& state = *static_cast<GroupTamper*>(opaque);
    const auto handshake = decode_handshake_datagram(bytes);
    std::array<std::byte, 1500> copy {};
    if (handshake
        && handshake.message.packet.request == HandshakeRequest::conclusion
        && handshake.message.has_session_authentication
        && handshake.message.has_group_membership) {
        std::copy(bytes.begin(), bytes.end(), copy.begin());
        if (state.mode == 4) {
            copy[28] = copy[29] = copy[30] = std::byte {0};
            copy[31] = std::byte {128};
            ++state.altered;
            return state.channel->socket.send_to(
                std::span {copy}.first(bytes.size()), peer);
        }
        auto extensions = bytes.subspan(packet_header_size + 48);
        while (!extensions.empty()) {
            const auto ext = decode_extension(extensions);
            if (!ext)
                break;
            const auto target = state.mode < 2 ? HandshakeExtensionType::group
                : state.mode == 2 ? HandshakeExtensionType::path_identifier
                                  : HandshakeExtensionType::standby_rtt;
            if (ext.extension.type == target) {
                const auto offset = ext.extension.content.data() - bytes.data();
                const auto field = state.mode == 0 ? 3
                    : state.mode == 1              ? 7
                    : state.mode == 2              ? 8
                                                   : 24;
                copy[static_cast<std::size_t>(offset) + field] ^= std::byte {1};
                ++state.altered;
                return state.channel->socket.send_to(
                    std::span {copy}.first(bytes.size()), peer);
            }
            extensions = extensions.subspan(ext.bytes_consumed);
        }
    }
    return state.channel->socket.send_to(bytes, peer);
}
}
TEST(acp1_groups_reject_wire_tampering_of_membership_path_and_standby)
{
    for (unsigned mode = 0; mode < 5; ++mode) {
        Sockets sockets;
        const auto listener = sockets.own(srt_create_socket());
        const auto group = sockets.own(srt_create_group(SRT_GTYPE_BACKUP));
        configure(listener);
        configure(group);
        set(listener, SRTO_GROUPCONNECT, 1);
        for (const auto handle : {listener, group}) {
            set(handle, SRTO_ROBOTWEAX_PATHID_REQUIRED, 1);
            set(handle, SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED, 1);
        }
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener, 4), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        GroupTamper fault;
        fault.mode = mode;
        const auto record = SocketRegistry::instance().find(listener);
        REQUIRE(record);
        {
            std::lock_guard lock(record->mutex);
            fault.channel = record->channel;
        }
        REQUIRE(fault.channel);
        fault.channel->set_send_hook_for_testing(tamper_group_response, &fault);
        auto* config = srt_create_config();
        REQUIRE(config);
        constexpr char path[] = "wire-path";
        REQUIRE_EQ(srt_config_add(
                       config, SRTO_ROBOTWEAX_PATHID, path, sizeof(path) - 1),
            0);
        auto endpoint = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        endpoint.config = config;
        const auto result = srt_connect_group(group, &endpoint, 1);
        srt_delete_config(config);
        REQUIRE_EQ(result, SRT_ERROR);
        REQUIRE(fault.altered > 0);
        REQUIRE(!flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
    }
}
TEST(acp1_groups_listener_callback_cannot_downgrade_required_policy)
{
    Sockets sockets;
    const auto listener = sockets.own(srt_create_socket());
    const auto group = sockets.own(srt_create_group(SRT_GTYPE_BROADCAST));
    configure(listener);
    configure(group, false);
    set(listener, SRTO_GROUPCONNECT, 1);
    REQUIRE_EQ(
        srt_listen_callback(
            listener,
            [](void*, SRTSOCKET child, int, const sockaddr*, const char*) {
                const int disabled = 0;
                const std::uint64_t domain = 1;
                if (srt_setsockflag(child, SRTO_ROBOTWEAX_GROUPDOMAIN, &domain,
                        sizeof(domain))
                    != 0)
                    return -1;
                return srt_setsockflag(child, SRTO_ROBOTWEAX_ACP1_REQUIRED,
                    &disabled, sizeof(disabled));
            },
            nullptr),
        0);
    sockaddr_in address {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                   sizeof(address)),
        0);
    REQUIRE_EQ(srt_listen(listener, 4), 0);
    int size = sizeof(address);
    REQUIRE_EQ(
        srt_getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size),
        0);
    auto endpoint = srt_prepare_endpoint(
        nullptr, reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    REQUIRE_EQ(srt_connect_group(group, &endpoint, 1), SRT_ERROR);
    REQUIRE(!flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
}

TEST(acp1_groups_allow_members_without_optional_path_or_standby_profiles)
{
    for (const auto type : {SRT_GTYPE_BROADCAST, SRT_GTYPE_BACKUP}) {
        Sockets sockets;
        const auto listener = sockets.own(srt_create_socket());
        const auto group = sockets.own(srt_create_group(type));
        configure(listener);
        configure(group);
        set(listener, SRTO_GROUPCONNECT, 1);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(srt_bind(listener, reinterpret_cast<sockaddr*>(&address),
                       sizeof(address)),
            0);
        REQUIRE_EQ(srt_listen(listener, 4), 0);
        int size = sizeof(address);
        REQUIRE_EQ(srt_getsockname(
                       listener, reinterpret_cast<sockaddr*>(&address), &size),
            0);
        auto endpoint = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        REQUIRE(srt_connect_group(group, &endpoint, 1) != SRT_ERROR);
        (void)connected_runtime(endpoint.id);
        const auto mirror = sockets.own(srt_accept(listener, nullptr, nullptr));
        REQUIRE(flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        REQUIRE(flag(mirror, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        transfer(group, mirror, 1, 10);
        transfer(mirror, group, 11, 10);
        REQUIRE_EQ(srt_close(endpoint.id), 0);
        REQUIRE(!flag(group, SRTO_ROBOTWEAX_ACP1_ACTIVE));
    }
}
TEST(acp1_groups_bonded_mirror_rejects_different_required_policies)
{
    Sockets sockets;
    const auto protected_listener = sockets.own(srt_create_socket());
    const auto legacy_listener = sockets.own(srt_create_socket());
    configure(protected_listener);
    configure(legacy_listener, false);
    REQUIRE(GroupRegistry::instance().bond_listeners(
        {protected_listener, legacy_listener}, 123U));
    GroupRegistry::MirrorDescription description;
    REQUIRE(GroupRegistry::instance().prepare_mirror(
        protected_listener, 0x40000001, SRT_GTYPE_BACKUP, 900, description));
    sockets.own(description.group);
    GroupRegistry::MirrorDescription different;
    REQUIRE(!GroupRegistry::instance().prepare_mirror(
        legacy_listener, 0x40000001, SRT_GTYPE_BACKUP, 900, different));
}

TEST(acp1_group_rendezvous_paired_groups_preserve_directional_sequences)
{
    for (const auto type : {SRT_GTYPE_BROADCAST, SRT_GTYPE_BACKUP}) {
        Sockets sockets;
        const auto left = sockets.own(srt_create_group(type));
        const auto right = sockets.own(srt_create_group(type));
        for (const auto group : {left, right}) {
            configure(group);
            set(group, SRTO_RENDEZVOUS, 1);
            set(group, SRTO_RCVSYN, 0);
        }
        const auto seed = [](SRTSOCKET group, std::uint32_t seq) {
            const auto record = GroupRegistry::instance().find(group);
            REQUIRE(record);
            std::lock_guard lock(record->mutex);
            record->initial_sequence = record->next_send_sequence =
                record->replay_acknowledged_sequence = seq;
            record->next_receive_sequence = seq;
        };
        seed(left, 500);
        seed(right, 900);
        std::array<sockaddr_in, 4> addresses {};
        for (auto& address : addresses) {
            const auto socket = sockets.own(srt_create_socket());
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(srt_bind(socket, reinterpret_cast<sockaddr*>(&address),
                           sizeof(address)),
                0);
            int size = sizeof(address);
            REQUIRE_EQ(srt_getsockname(socket,
                           reinterpret_cast<sockaddr*>(&address), &size),
                0);
            REQUIRE_EQ(srt_close(socket), 0);
        }
        std::array<SRT_SOCKGROUPCONFIG, 2> a {}, b {};
        for (unsigned i = 0; i < 2; ++i) {
            a[i] = srt_prepare_endpoint(
                reinterpret_cast<sockaddr*>(&addresses[2 * i]),
                reinterpret_cast<sockaddr*>(&addresses[2 * i + 1]),
                sizeof(sockaddr_in));
            b[i] = srt_prepare_endpoint(
                reinterpret_cast<sockaddr*>(&addresses[2 * i + 1]),
                reinterpret_cast<sockaddr*>(&addresses[2 * i]),
                sizeof(sockaddr_in));
        }
        REQUIRE(srt_connect_group(left, a.data(), a.size()) != SRT_ERROR);
        REQUIRE(srt_connect_group(right, b.data(), b.size()) != SRT_ERROR);
        for (auto& endpoint : a) {
            (void)connected_runtime(endpoint.id);
            REQUIRE(flag(endpoint.id, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        }
        for (auto& endpoint : b) {
            (void)connected_runtime(endpoint.id);
            REQUIRE(flag(endpoint.id, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        }
        REQUIRE(flag(left, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        REQUIRE(flag(right, SRTO_ROBOTWEAX_ACP1_ACTIVE));
        set(left, SRTO_RCVSYN, 1);
        set(right, SRTO_RCVSYN, 1);
        transfer(left, right, 1, 16);
        transfer(right, left, 21, 16);
    }
}
namespace {
struct BlockedOutput {
    bool blocked = true;
    std::vector<std::vector<std::byte>> accepted;
};
UdpIoResult blocked_output(
    std::span<const std::byte> bytes, IpEndpoint, void* p) noexcept
{
    auto& output = *static_cast<BlockedOutput*>(p);
    if (output.blocked)
        return {.error = Error::would_block};
    try {
        output.accepted.emplace_back(bytes.begin(), bytes.end());
    } catch (...) {
        return {.error = Error::io_error};
    }
    return {.bytes_transferred = bytes.size()};
}
} // namespace

// #190 CRYPTO-04: ACP1 seals a control when it is submitted. A coalesced
// periodic report queued during EAGAIN must not overtake an older one-shot
// control, or the peer's 64-counter replay window refuses the older control.
TEST(acp1_queued_controls_keep_counter_order_across_coalesced_reports)
{
    std::uint64_t now = 1000;
    const auto clock = [](void* p) noexcept {
        return *static_cast<std::uint64_t*>(p);
    };
    auto channel = std::make_shared<DatagramChannel>();
    BlockedOutput output;
    channel->set_send_hook_for_testing(blocked_output, &output);
    auto local = std::make_shared<CryptoSession>(
        CryptoConfiguration {.passphrase = "acp1-backpressure-password"});
    CryptoSession remote({.passphrase = "acp1-backpressure-password"});
    REQUIRE_EQ(local->start_session_authentication(true, 3), Error::none);
    REQUIRE_EQ(remote.start_session_authentication(false, 3), Error::none);
    REQUIRE_EQ(
        remote.establish_session_authentication(
            local->session_authentication()->parameters(), 77, 66, 0, 0, {}),
        Error::none);
    REQUIRE_EQ(
        local->establish_session_authentication(
            remote.session_authentication()->parameters(), 66, 77, 0, 0, {}),
        Error::none);
    SocketOptions options;
    REQUIRE_EQ(options.set(SocketOption::experimental_acp1, 1), Error::none);
    const auto peer = IpEndpoint::loopback(9023);
    auto runtime = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration {.channel = channel,
            .peer = peer,
            .local_socket_id = 66,
            .peer_socket_id = 77,
            .initial_sequence = SequenceNumber {900},
            .options = options,
            .origin = ConnectionRuntime::Clock::now(),
            .peer_idle_timeout_milliseconds = 60'000,
            .crypto = local,
            .now_function = clock,
            .now_context = &now});
    std::array<std::byte, 64> ack_payload {};
    const auto encoded = encode_acknowledgement_payload(
        {
            .next_sequence = SequenceNumber {900},
            .round_trip_time_microseconds = 10'000,
            .round_trip_time_variance_microseconds = 1'000,
            .available_receive_buffer_packets = 64,
        },
        ack_payload);
    REQUIRE(encoded);
    const auto deliver_ack = [&](std::uint32_t number) {
        std::array<std::byte, 128> bare {};
        const auto packet =
            encode_packet({.kind = PacketKind::control,
                              .control = {.type = ControlType::acknowledgement,
                                  .type_specific = number,
                                  .timestamp = PacketTimestamp {number},
                                  .destination_socket_id = 66},
                              .payload = std::span {ack_payload}.first(
                                  encoded.bytes_written)},
                bare);
        REQUIRE(packet);
        std::array<std::byte, 1500> sealed {};
        std::size_t written = 0;
        REQUIRE_EQ(
            remote.session_authentication()->seal_control(
                std::span {bare}.first(packet.bytes_written), sealed, written),
            Error::none);
        runtime->process_packet(
            decode_packet(std::span {sealed}.first(written)).packet, peer);
    };
    // ACKACK (counter n) waits, then a one-shot PEERERROR (counter n+1).
    deliver_ack(1);
    REQUIRE(runtime->report_peer_error(4242));
    // Seventy newer ACKACKs replace the waiting one while UDP stays blocked.
    for (std::uint32_t number = 2; number <= 71U; ++number) {
        now += 1000;
        deliver_ack(number);
        REQUIRE(!runtime->broken());
    }
    output.blocked = false;
    now += 1000;
    (void)runtime->poll();
    REQUIRE(!runtime->broken());
    bool peer_error_accepted = false;
    std::uint32_t last_ackack = 0;
    for (const auto& datagram : output.accepted) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind != PacketKind::control)
            continue;
        PacketView opened;
        if (!remote.session_authentication()->open_control(
                decoded.packet, opened))
            continue;
        if (opened.control.type == ControlType::peer_error
            && opened.control.type_specific == 4242U)
            peer_error_accepted = true;
        if (opened.control.type == ControlType::acknowledgement_of_ack)
            last_ackack = opened.control.type_specific;
    }
    REQUIRE(peer_error_accepted);
    REQUIRE_EQ(last_ackack, 71U);
}
#endif
