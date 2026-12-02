#include "test.hpp"

#include "robotweax/srt/crypto.hpp"
#include "srt/srt.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

using namespace robotweax::srt;

namespace {

constexpr std::array<std::byte, 16> clear {std::byte {0x00}, std::byte {0x11},
    std::byte {0x22}, std::byte {0x33}, std::byte {0x44}, std::byte {0x55},
    std::byte {0x66}, std::byte {0x77}, std::byte {0x88}, std::byte {0x99},
    std::byte {0xaa}, std::byte {0xbb}, std::byte {0xcc}, std::byte {0xdd},
    std::byte {0xee}, std::byte {0xff}};

[[nodiscard]] CryptoConfiguration configuration(bool shared)
{
    return {
        .passphrase = "shared handshake key fixture",
        .key_length = 16,
        .refresh_rate_packets = 8,
        .preannouncement_packets = 2,
        .shared_handshake_key = shared,
    };
}

void handshake(CryptoSession& caller, CryptoSession& listener)
{
    REQUIRE_EQ(caller.start_initiator(), Error::none);
    const std::vector<std::byte> request(caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    REQUIRE_EQ(listener.accept_key_material(request, true), Error::none);
    REQUIRE_EQ(
        caller.acknowledge_key_material(listener.key_material_response(), true),
        Error::none);
}

void require_delivery(
    CryptoSession& sender, CryptoSession& receiver, std::uint32_t sequence)
{
    std::array<std::byte, 16> encrypted {}, opened {};
    EncryptionKey selector = EncryptionKey::none;
    REQUIRE_EQ(
        sender.encrypt(SequenceNumber {sequence}, clear, encrypted, selector),
        Error::none);
    REQUIRE(encrypted != clear);
    REQUIRE_EQ(receiver.decrypt(
                   selector, SequenceNumber {sequence}, encrypted, opened),
        Error::none);
    REQUIRE_EQ(opened, clear);
}

// Announces the sender's successor key and switches to it.
void rotate(CryptoSession& sender, CryptoSession& receiver)
{
    const EncryptionKey before = sender.active_sender_key();
    for (std::size_t packet = 0;
        packet < 16U && sender.active_sender_key() == before; ++packet) {
        REQUIRE_EQ(sender.prepare_rotation(), Error::none);
        const auto request = sender.pending_key_material();
        if (!request.empty()) {
            const std::vector<std::byte> copy(request.begin(), request.end());
            REQUIRE_EQ(receiver.accept_key_material(copy, false), Error::none);
            REQUIRE_EQ(sender.acknowledge_key_material(
                           receiver.key_material_response(), false),
                Error::none);
        }
        REQUIRE_EQ(sender.note_data_packet_sent(), Error::none);
    }
    REQUIRE(sender.active_sender_key() != before);
}

struct CallbackOption {
    SRT_SOCKOPT option;
    std::int32_t value = 1;
    int result = SRT_ERROR;
};

int set_option_in_listen_callback(
    void* opaque, SRTSOCKET accepted, int, const sockaddr*, const char*)
{
    auto& change = *static_cast<CallbackOption*>(opaque);
    change.result = srt_setsockflag(
        accepted, change.option, &change.value, sizeof(change.value));
    return 0;
}

} // namespace

TEST(crypto_session_shared_handshake_key_serves_both_directions)
{
    CryptoSession caller {configuration(true)};
    CryptoSession listener {configuration(true)};
    handshake(caller, listener);

    // No separate transmit key is announced, so DATA is released at once.
    for (auto* session : {&caller, &listener}) {
        REQUIRE(session->pending_key_material().empty());
        REQUIRE(session->ready_to_send_data());
        REQUIRE_EQ(session->sender_state(), CryptoState::secured);
        REQUIRE_EQ(session->receiver_state(), CryptoState::secured);
        REQUIRE_EQ(session->active_sender_key(), EncryptionKey::even);
    }
    // Both directions use one key and one salt, and a reference listener
    // starts at the caller's sequence number. Packets with the same sequence
    // number therefore share key and IV, as in a Haivision session. AES-CTR
    // carries that documented cost; AES-GCM refuses the option (below).
    require_delivery(caller, listener, 100);
    require_delivery(listener, caller, 100);
}

TEST(crypto_session_shared_handshake_key_refuses_aes_gcm)
{
    const auto gcm = [](bool shared, CryptoMode mode) {
        auto result = configuration(shared);
        result.mode = mode;
        result.enable_aes_gcm = true;
        return result;
    };
    // Configured on the shared end: a reused GCM nonce forfeits authenticity.
    CryptoSession configured {gcm(true, CryptoMode::aes_gcm)};
    REQUIRE_EQ(configured.start_initiator(), Error::unsupported);
    REQUIRE_EQ(configured.sender_state(), CryptoState::bad_crypto_mode);
    REQUIRE(configured.pending_key_material().empty());

    // Selected by the peer while the shared end leaves the mode open.
    CryptoSession caller {gcm(false, CryptoMode::aes_gcm)};
    if (caller.start_initiator() != Error::none)
        return; // The provider has no AES-GCM.
    const std::vector<std::byte> request(caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    CryptoSession listener {gcm(true, CryptoMode::automatic)};
    REQUIRE_EQ(listener.accept_key_material(request, true), Error::unsupported);
    REQUIRE_EQ(listener.receiver_state(), CryptoState::bad_crypto_mode);
    REQUIRE(!listener.ready_to_send_data());

    // The same request is accepted without the option.
    CryptoSession separated {gcm(false, CryptoMode::automatic)};
    REQUIRE_EQ(separated.accept_key_material(request, true), Error::none);
}

TEST(crypto_session_shared_handshake_key_survives_rotation_on_both_sides)
{
    CryptoSession caller {configuration(true)};
    CryptoSession listener {configuration(true)};
    handshake(caller, listener);

    // A refresh request re-announces the handshake key both ends hold next
    // to the successor. It must not be mistaken for a reflected transmit key.
    rotate(caller, listener);
    rotate(listener, caller);
    require_delivery(caller, listener, 200);
    require_delivery(listener, caller, 200);
    rotate(caller, listener);
    rotate(listener, caller);
    require_delivery(caller, listener, 300);
    require_delivery(listener, caller, 300);
}

TEST(crypto_session_shared_handshake_key_interoperates_with_separated_peer)
{
    for (const bool shared_caller : {true, false}) {
        CryptoSession caller {configuration(shared_caller)};
        CryptoSession listener {configuration(!shared_caller)};
        handshake(caller, listener);
        CryptoSession& shared = shared_caller ? caller : listener;
        CryptoSession& separated = shared_caller ? listener : caller;

        REQUIRE(shared.ready_to_send_data());
        REQUIRE(shared.pending_key_material().empty());
        // The default end still announces its own transmit key first.
        REQUIRE(!separated.ready_to_send_data());
        const std::vector<std::byte> directional(
            separated.pending_key_material().begin(),
            separated.pending_key_material().end());
        REQUIRE(!directional.empty());
        REQUIRE_EQ(shared.accept_key_material(directional, false), Error::none);
        REQUIRE_EQ(separated.acknowledge_key_material(
                       shared.key_material_response(), false),
            Error::none);
        REQUIRE(separated.ready_to_send_data());

        require_delivery(shared, separated, 400);
        require_delivery(separated, shared, 400);
    }
}

TEST(crypto_session_default_still_rejects_a_reflected_transmit_key)
{
    CryptoSession caller {configuration(false)};
    CryptoSession listener {configuration(false)};
    handshake(caller, listener);
    const std::vector<std::byte> own(caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    REQUIRE(!own.empty());
    REQUIRE_EQ(
        caller.accept_key_material(own, false), Error::invalid_key_material);
}

TEST(compat_shared_handshake_key_option_is_a_validated_pre_option)
{
    REQUIRE_EQ(srt_startup() >= 0, true);
    const SRTSOCKET socket = srt_create_socket();
    REQUIRE(socket != SRT_INVALID_SOCK);
    std::int32_t value = -1;
    int size = sizeof(value);
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY, &value, &size),
        0);
    REQUIRE_EQ(value, 0);
    for (std::int32_t invalid : {-1, 2}) {
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
                       &invalid, sizeof(invalid)),
            SRT_ERROR);
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    }
    const std::int32_t on = 1;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY, &on,
                   sizeof(on)),
        0);
    REQUIRE_EQ(srt_getsockflag(
                   socket, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY, &value, &size),
        0);
    REQUIRE_EQ(value, 1);

    // Rendezvous is outside the option's scope and fails explicitly.
    const std::int32_t yes = 1;
    REQUIRE_EQ(srt_setsockflag(socket, SRTO_RENDEZVOUS, &yes, sizeof(yes)), 0);
    sockaddr_in peer {};
    peer.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer.sin_port = htons(9);
    REQUIRE_EQ(srt_connect(socket, reinterpret_cast<const sockaddr*>(&peer),
                   sizeof(peer)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
    REQUIRE_EQ(srt_close(socket), 0);
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_shared_handshake_key_carries_data_in_both_directions)
{
    REQUIRE_EQ(srt_startup() >= 0, true);
    for (const int listener_shared : {1, 0}) {
        for (const int caller_shared : {1, 0}) {
            if (listener_shared == 0 && caller_shared == 0)
                continue;
            const SRTSOCKET listener = srt_create_socket();
            const SRTSOCKET caller = srt_create_socket();
            const char passphrase[] = "shared handshake key fixture";
            const std::int32_t timeout = 3000;
            for (const SRTSOCKET socket : {listener, caller}) {
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, passphrase,
                               sizeof(passphrase) - 1),
                    0);
            }
            REQUIRE_EQ(
                srt_setsockflag(listener, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
                    &listener_shared, sizeof(listener_shared)),
                0);
            REQUIRE_EQ(
                srt_setsockflag(caller, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
                    &caller_shared, sizeof(caller_shared)),
                0);
            REQUIRE_EQ(srt_setsockflag(
                           caller, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
                0);
            sockaddr_in address {};
            address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            REQUIRE_EQ(
                srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address)),
                0);
            int length = sizeof(address);
            REQUIRE_EQ(srt_getsockname(listener,
                           reinterpret_cast<sockaddr*>(&address), &length),
                0);
            REQUIRE_EQ(srt_listen(listener, 1), 0);
            REQUIRE_EQ(
                srt_connect(caller, reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address)),
                0);
            const SRTSOCKET accepted = srt_accept(listener, nullptr, nullptr);
            REQUIRE(accepted != SRT_INVALID_SOCK);
            std::int32_t inherited = -1;
            int size = sizeof(inherited);
            REQUIRE_EQ(
                srt_getsockflag(accepted, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
                    &inherited, &size),
                0);
            REQUIRE_EQ(inherited, listener_shared);
            for (const SRTSOCKET socket : {caller, accepted}) {
                REQUIRE_EQ(srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout,
                               sizeof(timeout)),
                    0);
            }
            // Live mode refuses a receive buffer below the payload size.
            std::array<char, 1500> received {};
            for (int round = 0; round < 3; ++round) {
                REQUIRE_EQ(
                    srt_sendmsg2(caller, "to listener", 11, nullptr), 11);
                REQUIRE_EQ(srt_recvmsg(accepted, received.data(),
                               static_cast<int>(received.size())),
                    11);
                REQUIRE_EQ(std::memcmp(received.data(), "to listener", 11), 0);
                REQUIRE_EQ(srt_sendmsg2(accepted, "to caller", 9, nullptr), 9);
                REQUIRE_EQ(srt_recvmsg(caller, received.data(),
                               static_cast<int>(received.size())),
                    9);
                REQUIRE_EQ(std::memcmp(received.data(), "to caller", 9), 0);
            }
            REQUIRE_EQ(srt_close(accepted), 0);
            REQUIRE_EQ(srt_close(caller), 0);
            REQUIRE_EQ(srt_close(listener), 0);
        }
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}

#ifdef ENABLE_AEAD_API_PREVIEW
TEST(compat_shared_handshake_key_refuses_aes_gcm_at_connect_and_listen)
{
    REQUIRE_EQ(srt_startup() >= 0, true);
    for (const bool listen : {false, true}) {
        const SRTSOCKET socket = srt_create_socket();
        const char passphrase[] = "shared handshake key fixture";
        const std::int32_t on = 1;
        const std::int32_t gcm = 2;
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, passphrase,
                       sizeof(passphrase) - 1),
            0);
        REQUIRE_EQ(
            srt_setsockflag(socket, SRTO_CRYPTOMODE, &gcm, sizeof(gcm)), 0);
        REQUIRE_EQ(srt_setsockflag(socket, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
                       &on, sizeof(on)),
            0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (listen) {
            REQUIRE_EQ(
                srt_bind(socket, reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address)),
                0);
            REQUIRE_EQ(srt_listen(socket, 1), SRT_ERROR);
        } else {
            address.sin_port = htons(9);
            REQUIRE_EQ(
                srt_connect(socket, reinterpret_cast<const sockaddr*>(&address),
                    sizeof(address)),
                SRT_ERROR);
        }
        REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);
        REQUIRE_EQ(srt_close(socket), 0);
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}
#endif

TEST(compat_shared_handshake_key_is_rechecked_after_the_listen_callback)
{
    REQUIRE_EQ(srt_startup() >= 0, true);
    // The listen-time check sees one of two options that exclude each other.
    // The callback then completes the combination on the accepted socket.
    struct Case {
        SRT_SOCKOPT caller_option;
        SRT_SOCKOPT listener_option;
        CallbackOption change;
    };
    std::vector<Case> cases {
        {SRTO_ROBOTWEAX_SESSIONAUTH, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
            {SRTO_ROBOTWEAX_SESSIONAUTH}},
        {SRTO_ROBOTWEAX_SESSIONAUTH, SRTO_ROBOTWEAX_SESSIONAUTH,
            {SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY}},
#ifdef ENABLE_AEAD_API_PREVIEW
        {SRTO_CRYPTOMODE, SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
            {SRTO_CRYPTOMODE, 2}},
#endif
    };
    for (auto& entry : cases) {
        const SRTSOCKET listener = srt_create_socket();
        const SRTSOCKET caller = srt_create_socket();
        const char passphrase[] = "shared handshake key fixture";
        const std::int32_t on = 1;
        const std::int32_t timeout = 3000;
        for (const SRTSOCKET socket : {listener, caller}) {
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, passphrase,
                           sizeof(passphrase) - 1),
                0);
        }
        // The caller offers what the callback enables on the accepted socket.
        REQUIRE_EQ(srt_setsockflag(caller, entry.caller_option,
                       &entry.change.value, sizeof(entry.change.value)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(caller, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(listener, entry.listener_option, &on, sizeof(on)),
            0);
        REQUIRE_EQ(srt_listen_callback(
                       listener, set_option_in_listen_callback, &entry.change),
            0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        int length = sizeof(address);
        REQUIRE_EQ(srt_getsockname(listener,
                       reinterpret_cast<sockaddr*>(&address), &length),
            0);
        REQUIRE_EQ(srt_listen(listener, 1), 0);
        const int connected = srt_connect(caller,
            reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        REQUIRE_EQ(entry.change.result, 0);
        REQUIRE_EQ(connected, SRT_ERROR);
        REQUIRE_EQ(srt_getrejectreason(caller), SRT_REJ_UNSECURE);
        REQUIRE_EQ(srt_close(caller), 0);
        REQUIRE_EQ(srt_close(listener), 0);
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(compat_shared_handshake_key_from_the_callback_refuses_a_group_member)
{
    REQUIRE_EQ(srt_startup() >= 0, true);
    for (const std::int32_t shared_key : {0, 1}) {
        const SRTSOCKET listener = srt_create_socket();
        const SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
        REQUIRE(listener != SRT_INVALID_SOCK);
        REQUIRE(group != SRT_INVALID_SOCK);
        const char passphrase[] = "shared handshake key fixture";
        const std::int32_t on = 1;
        const std::int32_t timeout = 3000;
        for (const SRTSOCKET socket : {listener, group}) {
            REQUIRE_EQ(srt_setsockflag(socket, SRTO_PASSPHRASE, passphrase,
                           sizeof(passphrase) - 1),
                0);
        }
        REQUIRE_EQ(
            srt_setsockflag(group, SRTO_CONNTIMEO, &timeout, sizeof(timeout)),
            0);
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_RCVTIMEO, &timeout, sizeof(timeout)),
            0);
        // listen() refuses the option on a listener that accepts groups, so only
        // the callback can bring it to a joining member.
        REQUIRE_EQ(
            srt_setsockflag(listener, SRTO_GROUPCONNECT, &on, sizeof(on)), 0);
        struct Admission {
            std::int32_t shared_key;
            std::atomic<bool> configured {false};
        } admission {shared_key};
        REQUIRE_EQ(
            srt_listen_callback(
                listener,
                [](void* opaque, SRTSOCKET member, int, const sockaddr*,
                    const char*) {
                    auto& settings = *static_cast<Admission*>(opaque);
                    const std::uint64_t domain = 11;
                    if (srt_setsockflag(member, SRTO_ROBOTWEAX_GROUPDOMAIN,
                            &domain, sizeof(domain))
                            != 0
                        || srt_setsockflag(member,
                               SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY,
                               &settings.shared_key,
                               sizeof(settings.shared_key))
                            != 0)
                        return SRT_ERROR;
                    settings.configured.store(true);
                    return 0;
                },
                &admission),
            0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        REQUIRE_EQ(
            srt_bind(listener, reinterpret_cast<const sockaddr*>(&address),
                sizeof(address)),
            0);
        int length = sizeof(address);
        REQUIRE_EQ(srt_getsockname(listener,
                       reinterpret_cast<sockaddr*>(&address), &length),
            0);
        REQUIRE_EQ(srt_listen(listener, 1), 0);
        auto endpoint = srt_prepare_endpoint(nullptr,
            reinterpret_cast<const sockaddr*>(&address), sizeof(address));
        const auto connected = srt_connect_group(group, &endpoint, 1);
        REQUIRE(admission.configured.load());
        if (shared_key == 0) {
            REQUIRE(connected != SRT_ERROR);
            const auto mirror = srt_accept(listener, nullptr, nullptr);
            REQUIRE(mirror != SRT_INVALID_SOCK);
            REQUIRE_EQ(srt_getsockstate(group), SRTS_CONNECTED);
            REQUIRE_EQ(srt_close(mirror), 0);
        } else {
            REQUIRE_EQ(connected, SRT_ERROR);
            REQUIRE(endpoint.id != SRT_INVALID_SOCK);
            REQUIRE_EQ(srt_getrejectreason(endpoint.id), SRT_REJ_GROUP);
        }
        REQUIRE_EQ(srt_close(group), 0);
        REQUIRE_EQ(srt_close(listener), 0);
    }
    REQUIRE_EQ(srt_cleanup(), 0);
}

TEST(crypto_session_holds_data_until_the_directional_key_is_confirmed)
{
    CryptoSession caller {configuration(false)};
    CryptoSession listener {configuration(false)};
    REQUIRE_EQ(caller.start_initiator(), Error::none);
    const std::vector<std::byte> handshake_request(
        caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    REQUIRE_EQ(
        listener.accept_key_material(handshake_request, true), Error::none);
    REQUIRE_EQ(
        caller.acknowledge_key_material(listener.key_material_response(), true),
        Error::none);
    // The directional key is announced and not yet confirmed.
    REQUIRE(!caller.pending_key_material().empty());
    REQUIRE(!caller.ready_to_send_data());

    // Skipped sequence positions reach the announcement point of the next
    // rotation (refresh 8, pre-announcement 2) before any confirmation. The
    // combined request replaces the pending one. The active key is still
    // unknown to the peer, so DATA must stay held.
    REQUIRE_EQ(caller.prepare_data_packet(0), Error::none);
    REQUIRE_EQ(caller.prepare_data_packet(6), Error::none);
    const std::vector<std::byte> combined(caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    const auto material = decode_key_material(combined);
    REQUIRE(material);
    REQUIRE_EQ(material.key_material.keys, EncryptionKey::reserved);
    REQUIRE(!caller.ready_to_send_data());

    // Confirming the combined request confirms the active key with it.
    REQUIRE_EQ(listener.accept_key_material(combined, false), Error::none);
    REQUIRE_EQ(caller.acknowledge_key_material(
                   listener.key_material_response(), false),
        Error::none);
    REQUIRE(caller.ready_to_send_data());
    require_delivery(caller, listener, 100);
}

TEST(crypto_session_announces_the_directional_key_like_a_refresh)
{
    CryptoSession caller {configuration(false)};
    CryptoSession listener {configuration(false)};
    REQUIRE_EQ(caller.start_initiator(), Error::none);
    const std::vector<std::byte> handshake_request(
        caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    const auto handshake_material = decode_key_material(handshake_request);
    REQUIRE(handshake_material);
    REQUIRE_EQ(handshake_material.key_material.keys, EncryptionKey::even);
    REQUIRE_EQ(
        listener.accept_key_material(handshake_request, true), Error::none);
    REQUIRE_EQ(
        caller.acknowledge_key_material(listener.key_material_response(), true),
        Error::none);

    // Observed with gosrt 0.11.0 and zsiec/srtgo 0.4.0, which keep one key
    // state per connection: a request for the selector in use is refused, and
    // a new salt is applied to the handshake key the peer keeps sending with.
    // Each end therefore announces its transmit key under the other selector
    // and with the handshake salt, as a refresh would.
    for (auto* session : {&caller, &listener}) {
        const auto directional =
            decode_key_material(session->pending_key_material());
        REQUIRE(directional);
        REQUIRE_EQ(directional.key_material.keys, EncryptionKey::odd);
        REQUIRE(std::equal(directional.key_material.salt.begin(),
            directional.key_material.salt.end(),
            handshake_material.key_material.salt.begin(),
            handshake_material.key_material.salt.end()));
        REQUIRE_EQ(session->active_sender_key(), EncryptionKey::odd);
        REQUIRE(!session->ready_to_send_data());
    }
}

TEST(crypto_session_does_not_accept_its_own_directional_key_on_receive)
{
    // The peer confirms the caller's directional key and never announces one
    // of its own, then sends DATA under the caller's key and selector, as a
    // peer with one key state does. A reflected caller packet looks the same,
    // so the caller must not decrypt it.
    CryptoSession caller {configuration(false)};
    CryptoSession listener {configuration(true)};
    handshake(caller, listener);
    const std::vector<std::byte> directional(
        caller.pending_key_material().begin(),
        caller.pending_key_material().end());
    REQUIRE_EQ(listener.accept_key_material(directional, false), Error::none);
    REQUIRE_EQ(caller.acknowledge_key_material(
                   listener.key_material_response(), false),
        Error::none);

    std::array<std::byte, 16> encrypted {}, opened {};
    EncryptionKey selector = EncryptionKey::none;
    REQUIRE_EQ(caller.encrypt(SequenceNumber {500}, clear, encrypted, selector),
        Error::none);
    REQUIRE_EQ(selector, EncryptionKey::odd);
    REQUIRE_EQ(
        caller.decrypt(selector, SequenceNumber {500}, encrypted, opened),
        Error::cryptographic_failure);
    // The peer's handshake-key DATA is still readable.
    require_delivery(listener, caller, 500);
}
