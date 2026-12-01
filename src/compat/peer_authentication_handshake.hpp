// SPDX-License-Identifier: MIT
#pragma once
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "peer_authentication_admission.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include <algorithm>
#include <chrono>
#include <optional>

namespace robotweax::srt::compat {
struct ListenerHandshakeAdmission;

// Connection-owned, serialized packet adapter for the experimental profile.
// The owning socket supplies address routing, cookie secrets/admission budgets,
// callback-selected options, timers and I/O. Invoke off-shard: some transitions
// perform public-key crypto/PBKDF. Negotiated transport state and crypto remain
// inaccessible until authenticated runtime key confirmation completes.
// The I/O owner must retain bounded early DATA for runtime handoff; this
// control-only adapter does not consume or queue application packets.
class PeerAuthenticationHandshake {
public:
    using Time = peer_authentication::Admission::Time;
    // How long a listener waits for the caller's proof after sending its
    // own: half the connection timeout, but at least one and at most three
    // seconds. The claim that started the exchange is unauthenticated and the
    // listener keeps one pending setup, so this wait stays below the
    // connection timeout; it follows that timeout because applications raise
    // it for slow or lossy paths. Once the proof is verified the overall
    // deadline applies again.
    static constexpr std::chrono::milliseconds listener_proof_wait_minimum {
        1000};
    static constexpr std::chrono::milliseconds listener_proof_wait_maximum {
        3000};
    [[nodiscard]] static constexpr std::chrono::milliseconds
    listener_proof_wait(std::chrono::milliseconds connection_timeout) noexcept
    {
        return std::clamp(connection_timeout / 2, listener_proof_wait_minimum,
            listener_proof_wait_maximum);
    }
    struct Datagram {
        std::array<std::byte,
            packet_header_size + peer_authentication::maximum_payload_size>
            bytes {};
        std::size_t size = 0;
        [[nodiscard]] std::span<const std::byte> view() const noexcept
        {
            return std::span {bytes}.first(size);
        }
    };
    struct Result {
        Error error = Error::none;
        std::array<Datagram, 2> outgoing {};
        std::size_t size = 0;
        bool ready = false;
        bool failed = false;
        // Set with failed on a caller when the peer sent an explicit
        // rejection. It is unauthenticated, as in the legacy handshake.
        int rejection_reason = -1;
    };
    PeerAuthenticationHandshake(HandshakeMachine::Configuration configuration,
        const SocketOptions& options,
        CryptoProvider& provider = default_crypto_provider(),
        std::optional<Time> timestamp_origin = std::nullopt) noexcept;
    ~PeerAuthenticationHandshake();
    PeerAuthenticationHandshake(const PeerAuthenticationHandshake&) = delete;
    PeerAuthenticationHandshake& operator=(
        const PeerAuthenticationHandshake&) = delete;
    [[nodiscard]] Result start(Time now, Time deadline) noexcept;
    // Starts directly from the existing stateless listener admission result,
    // after its callback and work-budget checks. The configured cookie callback
    // must return that admission's validated cookie.
    [[nodiscard]] Result start_admitted_listener(
        const ListenerHandshakeAdmission& admitted, Time now,
        Time deadline) noexcept;
    [[nodiscard]] Result receive(
        std::span<const std::byte> datagram, Time now) noexcept;
    [[nodiscard]] Result retry(Time now) noexcept;
    void abort() noexcept;
    [[nodiscard]] bool ready(Time now) noexcept;
    [[nodiscard]] std::shared_ptr<CryptoSession> release_crypto(
        Time now) noexcept;
    [[nodiscard]] std::span<const std::byte> peer_public_key(Time now) noexcept;
    [[nodiscard]] const HandshakeMachine* transport(Time now) noexcept;
    [[nodiscard]] std::uint32_t peer_socket_id() const noexcept
    {
        return peer_socket_id_;
    }
    // True while a listener has sent its proof and has not yet verified the
    // caller's. During that time an unauthenticated claim occupies the
    // listener.
    [[nodiscard]] bool awaiting_proof() const noexcept
    {
        return awaiting_proof_;
    }
    // True when the exchange itself ended during that wait: the wait or the
    // retry allowance ran out, or the caller's proof could not be verified. A
    // local failure, a close, or anything after a verified proof leaves it
    // false.
    [[nodiscard]] bool proof_wait_failed() const noexcept
    {
        return proof_wait_failed_;
    }

private:
    enum class State {
        fresh,
        discovery,
        proofs,
        keys,
        ready,
        released,
        failed
    };
    [[nodiscard]] static HandshakeMachine::Configuration
    transport_configuration(HandshakeMachine::Configuration configuration,
        const SocketOptions& options) noexcept;
    [[nodiscard]] bool active(Time now) noexcept;
    [[nodiscard]] Result finish(Result result) noexcept;
    void fail(Result& result, Error error) noexcept;
    void clear_credentials() noexcept;
    [[nodiscard]] bool configure_admission(Result& result, Time now) noexcept;
    [[nodiscard]] PacketTimestamp timestamp(Time now) const noexcept;
    void emit_action(
        const HandshakeAction& action, Result& result, Time now) noexcept;
    void emit_proof(HandshakeAction action,
        const peer_authentication::Record& record, Result& result,
        Time now) noexcept;
    void emit_cached(peer_authentication::Message message, Result& result,
        Time now) noexcept;
    void emit_key_request(Result& result, Time now) noexcept;
    void emit_key(bool response, std::span<const std::byte> payload,
        Result& result, Time now) noexcept;
    [[nodiscard]] bool transport_result(
        const HandshakeActions& actions, Result& result) noexcept;
    HandshakeMachine::Configuration configuration_;
    SocketOptions options_;
    HandshakeMachine transport_;
    peer_authentication::Admission admission_;
    bool caller_;
    State state_ = State::fresh;
    // Socket owners share this origin with DATA; standalone adapters may
    // default to their start time. Deadline checks remain independent.
    std::optional<Time> timestamp_origin_;
    Time origin_ {}, started_ {}, deadline_ {}, proof_deadline_ {};
    std::uint32_t peer_socket_id_ = 0;
    unsigned retries_ = 0;
    bool awaiting_proof_ = false;
    bool proof_wait_failed_ = false;
    std::uint8_t key_length_ = 0;
    Handshake offer_header_ {};
};
} // namespace robotweax::srt::compat
#endif
