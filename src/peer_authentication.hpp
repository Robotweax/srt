// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "peer_authentication_object_id.hpp"

#include <array>
#include <span>
#include <optional>

namespace robotweax::srt::peer_authentication {

inline constexpr std::uint16_t record_type = 0x7f16;
inline constexpr std::size_t maximum_payload_size = 1456;
inline constexpr std::uint8_t flag_acp1_controls = 0x01;
inline constexpr std::uint8_t flag_passwordless = 0x02;
inline constexpr std::uint8_t flag_group_bound = 0x04;
[[nodiscard]] constexpr bool valid_flags(std::uint8_t flags) noexcept
{
    return flags == 0x00 || flags == flag_acp1_controls
        || flags == (flag_acp1_controls | flag_passwordless)
        || flags == (flag_group_bound | flag_acp1_controls)
        || flags == (flag_group_bound | flag_acp1_controls | flag_passwordless);
}
using Digest = std::array<std::byte, 32>;
enum class Message : std::uint8_t { offer = 1, response = 2, confirmation = 3 };

struct Record {
    Message message = Message::offer;
    std::uint8_t flags = 0;
    std::uint8_t key_length = 0;
    Digest nonce {};
    std::array<std::byte, 64> public_key {};
    Digest key_identifier {};
    std::array<std::byte, 64> signature {};
    Digest confirmation {};
};

inline constexpr auto ag1_record_type =
    static_cast<HandshakeExtensionType>(0x7f17);
inline constexpr auto ag1_live_flags = HandshakeExtensionFlag::tsbpd_send
    | HandshakeExtensionFlag::tsbpd_receive
    | static_cast<std::uint32_t>(HandshakeExtensionFlag::crypt)
    | static_cast<std::uint32_t>(HandshakeExtensionFlag::too_late_packet_drop)
    | static_cast<std::uint32_t>(HandshakeExtensionFlag::periodic_nak)
    | static_cast<std::uint32_t>(HandshakeExtensionFlag::retransmit_flag);

// Expected binding supplied by the local owner before any flight. CREATE
// starts without an incarnation. Neither operation grants membership.
struct Ag1Binding {
    Digest context {};
    std::array<std::byte, 16> incarnation {};
    std::uint32_t caller_group = 0;
    std::uint32_t listener_group = 0;
    std::uint8_t slot = 0;
};
struct Ag1CreateIds {
    std::array<std::byte, 16> creation {};
    std::array<std::byte, 16> incarnation {};
};

[[nodiscard]] std::size_t content_size(Message message) noexcept;
// Structural codec only: curve validation and proof verification belong to
// admission, before any use of the decoded public key. Spans must not overlap.
[[nodiscard]] Error encode_record(const Record& record,
    std::span<std::byte> output, std::size_t& written) noexcept;
[[nodiscard]] Error decode_record(
    std::span<const std::byte> content, Record& record) noexcept;

// Signatures on the wire are canonical: s is at most half the group order.
// A signer replaces a larger s with n - s, which verifies identically; a
// verifier treats a larger s as an invalid signature. One signature therefore
// has one encoding, and a third party cannot produce a second valid one.
[[nodiscard]] bool canonical_signature(
    std::span<const std::byte, 64> signature) noexcept;
void canonicalize_signature(std::span<std::byte, 64> signature) noexcept;

// Structural full-payload validation shared with the datagram adapter.
// Does not authenticate a proof or validate an elliptic-curve point.
[[nodiscard]] Error validate_payload(
    std::span<const std::byte> input, Message expected) noexcept;

// Inputs begin at the 48-byte handshake field, excluding the SRT packet header.
// Exact received bytes, including unknown extension records, are hashed.
// The caller retains these bytes for retries. No input pointer is retained.
[[nodiscard]] Error listener_transcript(CryptoProvider& provider,
    std::span<const std::byte> offer, std::span<const std::byte> response,
    std::span<std::byte, 32> output) noexcept;
[[nodiscard]] Error caller_transcript(CryptoProvider& provider,
    std::span<const std::byte> offer, std::span<const std::byte> response,
    std::span<const std::byte> confirmation,
    std::span<std::byte, 32> output) noexcept;

// Owns all intermediate secrets. Provider must outlive the schedule. reset()
// is required when admission fails, times out, or is cancelled; destruction
// also erases everything. Methods never expose partially derived keys.
class KeySchedule {
public:
    explicit KeySchedule(CryptoProvider& provider, bool ag1 = false) noexcept
        : provider_(provider)
        , ag1_(ag1)
    {
    }
    void set_ag1(bool ag1) noexcept
    {
        if (state_ == State::empty)
            ag1_ = ag1;
    }
    ~KeySchedule();
    KeySchedule(const KeySchedule&) = delete;
    KeySchedule& operator=(const KeySchedule&) = delete;
    KeySchedule(KeySchedule&&) = delete;
    KeySchedule& operator=(KeySchedule&&) = delete;

    // Agreement and point validation happen outside this component. The owner
    // must erase its ECDH private key and shared-secret input after this call.
    [[nodiscard]] Error start(std::span<const std::byte, 32> shared_secret,
        std::span<const std::byte, 32> listener_hash) noexcept;
    [[nodiscard]] Error listener_confirmation(
        std::span<const std::byte, 64> signature,
        std::span<std::byte, 32> output) noexcept;
    // Call only after verifying the peer's pinned signature. This primitive
    // cannot attest that authentication happened; the admission layer must.
    [[nodiscard]] Error derive_authenticated_keys(
        std::span<const std::byte> passphrase,
        std::span<const std::byte, 32> caller_nonce,
        std::span<const std::byte, 32> listener_nonce,
        std::span<const std::byte, 32> caller_hash, std::uint8_t key_length,
        std::uint8_t flags = 0) noexcept;
    [[nodiscard]] Error caller_confirmation(
        std::span<const std::byte, 64> signature,
        std::span<std::byte, 32> output) noexcept;
    [[nodiscard]] std::span<const std::byte> session_key() const noexcept;
    [[nodiscard]] std::span<const std::byte> wrapping_key(
        bool caller) const noexcept;
    [[nodiscard]] std::span<const std::byte> control_key(
        bool caller) const noexcept;
    [[nodiscard]] std::uint8_t flags() const noexcept;
    void reset() noexcept;

private:
    enum class State { empty, handshake, ready };
    CryptoProvider& provider_;
    bool ag1_ = false;
    State state_ = State::empty;
    std::uint8_t key_length_ = 0;
    std::uint8_t flags_ = 0;
    Digest listener_hash_ {}, caller_hash_ {};
    Digest listener_key_ {}, chaining_salt_ {};
    std::array<Digest, 6> keys_ {};
};

// One Caller/Listener exchange, independent of sockets. Cookie/admission budgets,
// transport negotiation, deadlines and application publication belong to the
// socket layer. Every caller of this component must supply complete encoded
// handshake payloads, including the generated record. Never change those bytes
// after sealing; cached() is the only source for retransmission. Errors are
// internal: the socket layer must use one rejection reason for all M3 failures.
// An M3 that cannot be verified (malformed, wrong key length or an invalid
// signature) consumes the bounded allowance and leaves the attempt pending;
// check failed() before rejecting the pending child. A valid signature with a
// wrong confirmation tag ends the attempt at once.
//
// ready_for_key_exchange() does NOT authenticate the listener's passphrase:
// the caller must verify its first authenticated KM control before DATA/I/O.
class Exchange {
public:
    explicit Exchange(CryptoProvider& provider, bool caller) noexcept
        : provider_(provider)
        , schedule_(provider)
        , caller_(caller)
    {
    }
    [[nodiscard]] std::optional<ObjectId> object_id() const noexcept
    {
        return object_id_;
    }
    ~Exchange();
    Exchange(const Exchange&) = delete;
    Exchange& operator=(const Exchange&) = delete;
    Exchange(Exchange&&) = delete;
    Exchange& operator=(Exchange&&) = delete;
    // Without identifiers every pin is validated and hashed here. An owner
    // that validated the pins when they were set passes their SHA-256
    // identifiers, one per pin in order, and no per-attempt pin work is done.
    [[nodiscard]] Error configure(std::span<const std::byte, 32> identity,
        std::span<const std::byte> pinned_public_keys,
        std::span<const Digest> validated_identifiers = {},
        std::uint8_t expected_flags = 0) noexcept;
    [[nodiscard]] Error select_ag1(
        const Ag1Binding& binding, bool create = false) noexcept;
    [[nodiscard]] Error configure_ag1(std::span<const std::byte, 32> identity,
        std::span<const std::byte> pinned_public_keys,
        const Ag1Binding& binding) noexcept;
    [[nodiscard]] Error configure_ag1_create(
        std::span<const std::byte, 32> identity,
        std::span<const std::byte> pinned_public_keys,
        const Ag1Binding& binding) noexcept;
    // IDs for encoding a locally prepared CREATE flight. No admission result.
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    // Encode the private CREATE binding extension for a prepared listener M2.
    [[nodiscard]] Error encode_live_binding(Message flight,
        std::span<std::byte, extension_header_size + 80> output) const noexcept;
    [[nodiscard]] Error encode_create_response_binding(
        std::span<std::byte, extension_header_size + 80> output) const noexcept;
#endif
    [[nodiscard]] std::optional<Ag1CreateIds> ag1_create_ids(
        Message flight) const noexcept;
    [[nodiscard]] Error prepare_offer(
        std::uint8_t key_length, Record& offer) noexcept;
    [[nodiscard]] Error bind_offer(std::span<const std::byte> offer) noexcept;
    [[nodiscard]] Error prepare_response(std::span<const std::byte> offer,
        std::uint8_t local_key_length, Record& response) noexcept;
    [[nodiscard]] Error seal_response(std::span<std::byte> response) noexcept;
    [[nodiscard]] Error prepare_confirmation(
        std::span<const std::byte> response, Record& confirmation) noexcept;
    [[nodiscard]] Error seal_confirmation(std::span<std::byte> confirmation,
        std::span<const std::byte> passphrase) noexcept;
    [[nodiscard]] Error accept_confirmation(
        std::span<const std::byte> confirmation,
        std::span<const std::byte> passphrase) noexcept;
    // Actual configured local key ID, never a mutable listener-template read.
    // Private copied value; not remote proof or policy authorization.
    [[nodiscard]] std::optional<Digest> selected_local_identity() const noexcept
    {
        if (state_ == State::fresh || state_ == State::failed || !identity_)
            return std::nullopt;
        return identity_identifier_;
    }
    [[nodiscard]] bool ready_for_key_exchange() const noexcept;
    [[nodiscard]] bool is_caller() const noexcept
    {
        return caller_;
    }
    [[nodiscard]] bool is_ag1() const noexcept
    {
        return ag1_.has_value();
    }
    [[nodiscard]] bool failed() const noexcept;
    [[nodiscard]] std::span<const std::byte> cached(
        Message message) const noexcept;
    [[nodiscard]] std::span<const std::byte> peer_public_key() const noexcept;
    [[nodiscard]] std::span<const std::byte> session_key() const noexcept;
    [[nodiscard]] std::span<const std::byte> wrapping_key(
        bool caller) const noexcept;
    [[nodiscard]] std::span<const std::byte> control_key(
        bool caller) const noexcept;
    [[nodiscard]] std::uint8_t agreed_flags() const noexcept;
    [[nodiscard]] bool acp1_controls_enabled() const noexcept;
    [[nodiscard]] bool passwordless() const noexcept;
    [[nodiscard]] bool group_bound() const noexcept;
    // Cancels even a partially completed exchange and destroys private handles.
    void abort() noexcept;

private:
    const std::optional<ObjectId> object_id_ = new_object_id();
    enum class State {
        fresh,
        configured,
        offer_prepared,
        offered,
        response_prepared,
        responded,
        confirmation_prepared,
        ready,
        failed
    };
    struct Flight {
        std::array<std::byte, maximum_payload_size> bytes {};
        std::size_t size = 0;
        void assign(std::span<const std::byte> input) noexcept;
        [[nodiscard]] std::span<const std::byte> view() const noexcept;
    };
    [[nodiscard]] Error fail(Error error) noexcept;
    [[nodiscard]] Error reject_unverified_confirmation(Error error) noexcept;
    [[nodiscard]] Error select_peer(const Digest& identifier) noexcept;
    [[nodiscard]] Error make_share(Record& record) noexcept;
    [[nodiscard]] Error establish(
        const Record& peer, const Digest& hash) noexcept;
    [[nodiscard]] Error configure_ag1_profile(
        std::span<const std::byte, 32> identity,
        std::span<const std::byte> pins, const Ag1Binding& binding,
        bool create) noexcept;
    [[nodiscard]] Error make_ag1_create_id() noexcept;
    [[nodiscard]] Error inspect_flight(std::span<const std::byte> input,
        Message message, Record& record, std::size_t& offset) const noexcept;
    [[nodiscard]] Error hash_flights(std::span<const std::byte> input,
        bool caller_proof, Digest& hash) noexcept;
    CryptoProvider& provider_;
    KeySchedule schedule_;
    bool caller_;
    State state_ = State::fresh;
    std::optional<Ag1Binding> ag1_;
    [[maybe_unused]] bool ag1_create_ = false;
    [[maybe_unused]] std::array<std::byte, 16> ag1_local_id_ {};
    std::unique_ptr<P256Key> identity_, ephemeral_;
    Digest identity_identifier_ {};
    std::array<std::array<std::byte, 64>, 16> pins_ {};
    std::array<Digest, 16> pin_identifiers_ {};
    std::size_t pin_count_ = 0;
    std::array<std::byte, 64> peer_ {};
    std::array<Flight, 3> flights_ {};
    Record offer_ {}, response_ {}, confirmation_ {};
    std::uint8_t expected_flags_ = 0;
    unsigned invalid_confirmations_ = 0;
};

} // namespace robotweax::srt::peer_authentication
#endif
