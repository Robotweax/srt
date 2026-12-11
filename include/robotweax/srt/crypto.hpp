#pragma once

#include "robotweax/srt/session_authentication.hpp"

#include "robotweax/srt/crypto_provider.hpp"
#include "robotweax/srt/packet.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>

namespace robotweax::srt {

inline constexpr std::size_t srt_salt_size = 16;
inline constexpr std::size_t srt_gcm_initialization_vector_size = 12;
inline constexpr std::size_t srt_gcm_additional_data_size = packet_header_size;
inline constexpr std::size_t srt_gcm_authentication_tag_size = 16;
inline constexpr std::size_t minimum_aes_key_size = 16;
inline constexpr std::size_t maximum_aes_key_size = 32;
inline constexpr std::size_t pbkdf2_salt_size = 8;
inline constexpr std::size_t maximum_wrapped_key_size =
    maximum_aes_key_size * 2U + 8U;
inline constexpr std::size_t key_material_header_size = 16;
inline constexpr std::size_t maximum_key_material_size =
    key_material_header_size + srt_salt_size + maximum_wrapped_key_size;
static_assert(maximum_key_material_size <= 128);
inline constexpr std::uint32_t srt_pbkdf2_iterations = 2'048;
inline constexpr std::size_t maximum_passphrase_size = 80;
inline constexpr std::size_t minimum_passphrase_size = 10;
inline constexpr std::uint32_t default_key_refresh_rate = 16'777'216;
// Rotate before a full 31-bit DATA sequence/nonce cycle under one traffic key.
// This also matches the maximum positive public SRTO_KMREFRESHRATE value.
inline constexpr std::uint32_t maximum_key_refresh_rate = SequenceNumber::mask;
// The DATA IV is derived from the salt and the 31-bit sequence number, so one
// traffic key must never cover 2^31 consumed sequence numbers. Sequence
// numbers can be consumed without a packet being sent (TLPKTDROP, message
// TTL), so rotation counts consumed numbers rather than sent packets and is
// capped at half the sequence space. A monotonic send-buffer position lets
// preflight reject larger skipped spans before encryption or UDP submission.
inline constexpr std::uint32_t effective_key_refresh_cap = 1U << 30U;
inline constexpr std::uint64_t maximum_sequences_per_key =
    static_cast<std::uint64_t>(SequenceNumber::mask);
// Hard per-receive-key AES-GCM failed verification limit (2^24 invocations)
// and bounded per-session exhausted-key tombstone capacity (<= 32 KiB).
inline constexpr std::uint64_t maximum_gcm_failed_opens_per_key =
    std::uint64_t {1} << 24U;
inline constexpr std::size_t maximum_exhausted_receive_key_digests = 1'024U;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
// Minimum SRTO_KMREFRESHRATE enforced on every unicast PEERAUTH socket at
// setup (2^16 packet sequence positions).
inline constexpr std::uint32_t minimum_peer_auth_key_refresh_rate =
    std::uint32_t {1} << 16U;
// M2 GROUP_BOUND (0x04) SRTO_KMREFRESHRATE bounds [2^20, 2^24] and hard
// pre-ACK single-key sequence ceiling (<= 2^25 consumed positions).
inline constexpr std::uint32_t minimum_group_bound_peer_auth_key_refresh_rate =
    std::uint32_t {1} << 20U;
inline constexpr std::uint32_t maximum_group_bound_peer_auth_key_refresh_rate =
    std::uint32_t {1} << 24U;
inline constexpr std::uint64_t maximum_group_bound_pre_ack_positions =
    std::uint64_t {1} << 25U;
// Inclusive directional wrapping-key budget under PEERAUTH (setup wrap =
// generation 1; wrap #2^24 succeeds; wrap #(2^24 + 1) fails closed before
// invoking AES-KW). Keeps worst-case AES-ECB calls <= 48 * 2^24 per direction.
inline constexpr std::uint64_t maximum_peer_auth_kek_wraps_per_direction =
    std::uint64_t {1} << 24U;
#endif
inline constexpr std::uint32_t default_key_preannouncement = 4'096;
inline constexpr std::uint16_t key_material_request_subtype = 3;
inline constexpr std::uint16_t key_material_response_subtype = 4;

[[nodiscard]] constexpr std::uint16_t
encryption_field_for_key_length(std::size_t key_length) noexcept
{
    return key_length == 16U ? 2U
        : key_length == 24U ? 3U
        : key_length == 32U ? 4U : 0U;
}

[[nodiscard]] constexpr std::size_t
key_length_for_encryption_field(std::uint16_t field) noexcept
{
    return field == 2U ? 16U
        : field == 3U ? 24U
        : field == 4U ? 32U : 0U;
}

enum class KeyMaterialCipher : std::uint8_t {
    none = 0,
    aes_ctr = 2,
    aes_gcm = 4,
};

enum class KeyMaterialAuthentication : std::uint8_t {
    none = 0,
    aes_gcm = 1,
};

enum class CryptoMode : std::uint8_t {
    automatic = 0,
    aes_ctr = 1,
    aes_gcm = 2,
};

struct CryptoSuite {
    CryptoMode mode = CryptoMode::automatic;
    KeyMaterialCipher cipher = KeyMaterialCipher::none;
    KeyMaterialAuthentication authentication = KeyMaterialAuthentication::none;
    std::size_t initialization_vector_size = 0;
    std::size_t authentication_tag_size = 0;
};

inline constexpr CryptoSuite aes_ctr_crypto_suite {
    .mode = CryptoMode::aes_ctr,
    .cipher = KeyMaterialCipher::aes_ctr,
    .authentication = KeyMaterialAuthentication::none,
    .initialization_vector_size = aes_block_size,
    .authentication_tag_size = 0,
};

inline constexpr CryptoSuite aes_gcm_crypto_suite {
    .mode = CryptoMode::aes_gcm,
    .cipher = KeyMaterialCipher::aes_gcm,
    .authentication = KeyMaterialAuthentication::aes_gcm,
    .initialization_vector_size = srt_gcm_initialization_vector_size,
    .authentication_tag_size = srt_gcm_authentication_tag_size,
};

[[nodiscard]] constexpr const CryptoSuite* crypto_suite_for_mode(
    CryptoMode mode) noexcept
{
    if (mode == CryptoMode::aes_ctr) {
        return &aes_ctr_crypto_suite;
    }
    if (mode == CryptoMode::aes_gcm) {
        return &aes_gcm_crypto_suite;
    }
    return nullptr;
}

[[nodiscard]] constexpr const CryptoSuite* crypto_suite_for_key_material(
    KeyMaterialCipher cipher, KeyMaterialAuthentication authentication) noexcept
{
    if (cipher == KeyMaterialCipher::aes_ctr
        && authentication == KeyMaterialAuthentication::none) {
        return &aes_ctr_crypto_suite;
    }
    if (cipher == KeyMaterialCipher::aes_gcm
        && authentication == KeyMaterialAuthentication::aes_gcm) {
        return &aes_gcm_crypto_suite;
    }
    return nullptr;
}

// One authoritative calculation owns the relationship between the selected
// crypto suite, MSS/address-family overhead, packet-filter reservation, and
// application plaintext. maximum_wire_payload_size includes any authentication
// tag but excludes the FEC control-header reservation. AUTO is not an effective
// wire mode and therefore cannot produce a budget before negotiation resolves.
struct CryptoPayloadBudget {
    Error error = Error::none;
    std::size_t maximum_datagram_payload_size = 0;
    std::size_t packet_filter_overhead_size = 0;
    std::size_t authentication_tag_size = 0;
    std::size_t maximum_wire_payload_size = 0;
    std::size_t maximum_plaintext_payload_size = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

[[nodiscard]] constexpr CryptoPayloadBudget make_crypto_payload_budget(
    CryptoMode effective_mode, std::size_t maximum_segment_size,
    std::size_t transport_overhead_size,
    std::size_t packet_filter_overhead_size = 0U) noexcept
{
    const CryptoSuite* suite = crypto_suite_for_mode(effective_mode);
    if (suite == nullptr) {
        return {.error = Error::unsupported};
    }
    if (maximum_segment_size <= transport_overhead_size) {
        return {.error = Error::invalid_state};
    }
    const std::size_t transport_payload_size =
        maximum_segment_size - transport_overhead_size;
    const std::size_t datagram_payload_size =
        transport_payload_size < maximum_data_payload_size
        ? transport_payload_size
        : maximum_data_payload_size;
    if (packet_filter_overhead_size >= datagram_payload_size) {
        return {.error = Error::invalid_state};
    }
    const std::size_t wire_payload_size =
        datagram_payload_size - packet_filter_overhead_size;
    if (suite->authentication_tag_size >= wire_payload_size) {
        return {.error = Error::invalid_state};
    }
    return {
        .maximum_datagram_payload_size = datagram_payload_size,
        .packet_filter_overhead_size = packet_filter_overhead_size,
        .authentication_tag_size = suite->authentication_tag_size,
        .maximum_wire_payload_size = wire_payload_size,
        .maximum_plaintext_payload_size =
            wire_payload_size - suite->authentication_tag_size,
    };
}

enum class CryptoNegotiationContext : std::uint8_t {
    caller_listener = 0,
    rendezvous = 1,
};

struct CryptoModeSelection {
    CryptoMode effective_mode = CryptoMode::automatic;
    bool compatible = false;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return compatible;
    }
};

// The initiator is a Caller for caller_listener and the cookie-role initiator
// for rendezvous. AUTO initiators retain CTR. An ordinary AUTO Listener may
// adopt an explicit GCM Caller, whereas Rendezvous GCM requires both peers to
// select GCM explicitly.
[[nodiscard]] constexpr CryptoModeSelection negotiate_crypto_mode(
    CryptoNegotiationContext context, CryptoMode initiator,
    CryptoMode responder) noexcept
{
    if ((context != CryptoNegotiationContext::caller_listener
            && context != CryptoNegotiationContext::rendezvous)
        || (initiator != CryptoMode::automatic
            && crypto_suite_for_mode(initiator) == nullptr)
        || (responder != CryptoMode::automatic
            && crypto_suite_for_mode(responder) == nullptr)) {
        return {};
    }
    const CryptoMode selected =
        initiator == CryptoMode::automatic ? CryptoMode::aes_ctr : initiator;
    if (responder == CryptoMode::automatic) {
        if (context == CryptoNegotiationContext::rendezvous
            && selected == CryptoMode::aes_gcm) {
            return {};
        }
        return {.effective_mode = selected, .compatible = true};
    }
    return responder == selected
        ? CryptoModeSelection {
              .effective_mode = selected,
              .compatible = true,
          }
        : CryptoModeSelection {};
}

enum class StreamEncapsulation : std::uint8_t {
    unspecified = 0,
    mpeg_ts_udp = 1,
    mpeg_ts_srt = 2,
};

enum class CryptoState : std::uint8_t {
    unsecured = 0,
    securing = 1,
    secured = 2,
    no_secret = 3,
    bad_secret = 4,
    bad_crypto_mode = 5,
};

// A four-byte KMRSP carries a key-material state instead of key material. The
// reference implementation writes it as a host-order 32-bit value, which on
// the little-endian hosts it is deployed on puts the state into the first
// byte (03 00 00 00 for NOSECRET). Emit that layout and accept either byte
// order on input.
[[nodiscard]] constexpr std::array<std::byte, 4> encode_key_material_state(
    CryptoState state) noexcept
{
    return {static_cast<std::byte>(state), std::byte {0}, std::byte {0},
        std::byte {0}};
}

[[nodiscard]] constexpr std::optional<CryptoState> decode_key_material_state(
    std::span<const std::byte> payload) noexcept
{
    if (payload.size() != 4U || payload[1] != std::byte {0}
        || payload[2] != std::byte {0}) {
        return std::nullopt;
    }
    std::uint8_t value = 0;
    if (payload[3] == std::byte {0}) {
        value = std::to_integer<std::uint8_t>(payload[0]);
    } else if (payload[0] == std::byte {0}) {
        value = std::to_integer<std::uint8_t>(payload[3]);
    } else {
        return std::nullopt;
    }
    if (value > static_cast<std::uint8_t>(CryptoState::bad_crypto_mode)) {
        return std::nullopt;
    }
    return static_cast<CryptoState>(value);
}

/**
 * Non-owning key-material descriptor. `salt` and `wrapped_keys` borrow the
 * encoded bytes supplied by the caller or decoder; copying this value does not
 * extend their lifetime.
 */
struct KeyMaterialView {
    EncryptionKey keys = EncryptionKey::none;
    std::uint32_t key_encrypting_key_index = 0;
    KeyMaterialCipher cipher = KeyMaterialCipher::aes_ctr;
    KeyMaterialAuthentication authentication =
        KeyMaterialAuthentication::none;
    StreamEncapsulation stream_encapsulation =
        StreamEncapsulation::mpeg_ts_srt;
    std::span<const std::byte> salt{};
    std::size_t key_length = 0;
    std::span<const std::byte> wrapped_keys{};

    [[nodiscard]] constexpr std::size_t key_count() const noexcept
    {
        return keys == EncryptionKey::reserved ? 2U : 1U;
    }
};

struct KeyMaterialDecodeResult {
    Error error = Error::none;
    KeyMaterialView key_material{};

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

struct KeyMaterialEncodeResult {
    Error error = Error::none;
    std::size_t bytes_written = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

/** Returns views into `bytes`; the function performs no allocation. */
[[nodiscard]] KeyMaterialDecodeResult decode_key_material(
    std::span<const std::byte> bytes) noexcept;

/** Encodes into caller storage and retains no input/output pointers. */
[[nodiscard]] KeyMaterialEncodeResult encode_key_material(
    const KeyMaterialView& key_material,
    std::span<std::byte> destination) noexcept;

[[nodiscard]] std::array<std::byte, aes_block_size>
make_srt_ctr_initialization_vector(
    SequenceNumber sequence,
    std::span<const std::byte, srt_salt_size> salt) noexcept;

[[nodiscard]] std::array<std::byte, srt_gcm_initialization_vector_size>
make_srt_gcm_initialization_vector(SequenceNumber sequence,
    std::span<const std::byte, srt_salt_size> salt) noexcept;

[[nodiscard]] std::array<std::byte, srt_gcm_additional_data_size>
make_srt_gcm_additional_authenticated_data(const DataHeader& header) noexcept;

struct CryptoConfiguration {
    // Borrowed only during CryptoSession construction; the session copies and
    // later securely erases the passphrase bytes it owns.
    std::string_view passphrase{};
    CryptoMode mode = CryptoMode::automatic;
    CryptoNegotiationContext negotiation_context =
        CryptoNegotiationContext::caller_listener;
    // Explicitly enables the released AES-GCM extension surface. Negotiation
    // still must resolve the configured mode to AES-GCM before DATA uses it.
    bool enable_aes_gcm = false;
    std::size_t key_length = minimum_aes_key_size;
    // Explicit interval below the nonce period; zero/default translation is
    // performed by SocketOptions, not by direct CryptoSession construction.
    std::uint32_t refresh_rate_packets = default_key_refresh_rate;
    std::uint32_t preannouncement_packets =
        default_key_preannouncement;
    // Use the handshake key for both directions, as the reference
    // implementation does, instead of announcing a separate transmit key.
    bool shared_handshake_key = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Enables AES-GCM refresh/preannouncement validation with an empty
    // passphrase for explicit PASSWORDLESS peer authentication.
    bool peer_authentication_passwordless = false;
    // Enforces M2 GROUP_BOUND (0x04) refresh bounds [2^20, 2^24] and
    // pre-ACK single-key sequence ceiling (<= 2^25).
    bool peer_authentication_group_bound = false;
#endif
};

struct KeyMaterialBuffer {
    std::array<std::byte, maximum_key_material_size> bytes{};
    std::size_t size = 0;

    /** Returns storage owned by this object, valid until it is modified. */
    [[nodiscard]] constexpr std::span<const std::byte> view() const noexcept
    {
        return std::span{bytes}.first(size);
    }
};

// One instance owns the independent transmit and receive crypto directions of
// an SRT connection. External connection serialization also serializes this
// class; it intentionally contains no lock in the packet hot path. The
// provider is borrowed and must outlive the session. Public operations are
// noexcept, but concurrent access to one session requires external locking.
/**
 * One traffic-key schedule shared by every member session of a multicast
 * dispatch sender. The group's 31-bit sequence space is split into
 * generations of `refresh_rate_packets` positions counted from `origin`;
 * generation g uses one SEK, selected on the wire by the parity of g, under
 * one salt for the whole group. Because the generation of a packet is a pure
 * function of its group sequence number, the member that transmits the
 * multicast copy and a member that later retransmits the same sequence over
 * unicast encrypt identically without talking to each other, and every
 * (key, IV) pair is used once: a sequence number recurs only after 2^31
 * positions, which is at least two generations later.
 *
 * Keys are generated lazily, once per generation, and the last four
 * generations are retained for retransmission. Instances are shared across
 * runtime threads and internally synchronized.
 */
class SharedTransmitKeySchedule {
public:
    struct Configuration {
        std::size_t key_length = minimum_aes_key_size;
        CryptoMode mode = CryptoMode::aes_ctr;
        std::uint64_t refresh_rate_packets = default_key_refresh_rate;
        std::uint64_t preannouncement_packets = default_key_preannouncement;
        SequenceNumber origin {};
    };
    static constexpr std::size_t retained_generations = 4;

    SharedTransmitKeySchedule(Configuration configuration,
        CryptoProvider& provider = default_crypto_provider()) noexcept;
    ~SharedTransmitKeySchedule();
    SharedTransmitKeySchedule(const SharedTransmitKeySchedule&) = delete;
    SharedTransmitKeySchedule& operator=(
        const SharedTransmitKeySchedule&) = delete;

    /** Draws the salt and the first generation's key. */
    [[nodiscard]] Error initialize() noexcept;
    [[nodiscard]] bool initialized() const noexcept;
    [[nodiscard]] std::size_t key_length() const noexcept;
    [[nodiscard]] CryptoMode mode() const noexcept;
    [[nodiscard]] std::uint64_t refresh_rate_packets() const noexcept;
    [[nodiscard]] std::uint64_t preannouncement_packets() const noexcept;
    void copy_salt(
        std::span<std::byte, srt_salt_size> destination) const noexcept;
    /**
     * Monotonic 64-bit position of `sequence` relative to the origin. The
     * frontier advances with the highest sequence seen; an older sequence
     * (a retransmission) maps behind it.
     */
    [[nodiscard]] std::uint64_t position_of(SequenceNumber sequence) noexcept;
    [[nodiscard]] std::uint64_t frontier_position() const noexcept;
    /**
     * Advance over locally accepted packets with no receivers. Unlike a
     * received sequence, this trusted send operation may skip unused key
     * generations. Prepare the next live generation before publishing the
     * new frontier; failure leaves both the keys and position unchanged.
     */
    [[nodiscard]] Error advance_unused(
        SequenceNumber first, std::uint32_t packets) noexcept;
    [[nodiscard]] std::uint64_t generation_at(
        std::uint64_t position) const noexcept
    {
        return refresh_is_power_of_two_
            ? (position >> refresh_shift_)
            : (position / configuration_.refresh_rate_packets);
    }
    /** Whether `position` lies in the pre-announcement window of its successor. */
    [[nodiscard]] bool announcement_due(std::uint64_t position) const noexcept
    {
        const std::uint64_t offset = refresh_is_power_of_two_
            ? (position & refresh_mask_)
            : (position % configuration_.refresh_rate_packets);
        return offset >= announcement_threshold_;
    }
    [[nodiscard]] static constexpr EncryptionKey selector_of(
        std::uint64_t generation) noexcept
    {
        return (generation & 1U) == 0U ? EncryptionKey::even
                                       : EncryptionKey::odd;
    }
    /**
     * Copies generation `generation`'s key, generating it on first request.
     * A generation older than the retained window is refused with
     * Error::invalid_state; a generation more than one ahead of the newest
     * known is refused too, so a stray sequence cannot burn key material.
     */
    [[nodiscard]] Error key_for(
        std::uint64_t generation, std::span<std::byte> destination) noexcept;

private:
    struct Generation {
        std::uint64_t index = 0;
        std::array<std::byte, maximum_aes_key_size> key {};
        bool valid = false;
    };
    [[nodiscard]] Error generate_locked(std::uint64_t generation) noexcept;

    mutable std::mutex mutex_;
    CryptoProvider& provider_;
    Configuration configuration_;
    std::uint64_t refresh_mask_ = 0;
    std::uint64_t announcement_threshold_ = 0;
    unsigned refresh_shift_ = 0;
    bool refresh_is_power_of_two_ = false;
    std::array<std::byte, srt_salt_size> salt_ {};
    std::array<Generation, retained_generations> generations_ {};
    std::uint64_t newest_generation_ = 0;
    bool initialized_ = false;
    std::uint64_t frontier_position_ = 0;
    SequenceNumber frontier_sequence_ {};
};

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
namespace peer_authentication {
class Exchange;
}
#endif
class CryptoSession {
public:
    explicit CryptoSession(
        CryptoConfiguration configuration,
        CryptoProvider& provider = default_crypto_provider()) noexcept;
    ~CryptoSession();

    CryptoSession(const CryptoSession&) = delete;
    CryptoSession& operator=(const CryptoSession&) = delete;
    CryptoSession(CryptoSession&&) = delete;
    CryptoSession& operator=(CryptoSession&&) = delete;

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Import only a completed private exchange into a fresh session. Generates
    // independent runtime transmit material; authenticated KM confirmation is
    // still required before the socket owner may publish the connection.
    [[nodiscard]] Error start_peer_authentication(
        const peer_authentication::Exchange& exchange) noexcept;
    [[nodiscard]] bool peer_authentication_enabled() const noexcept
    {
        return peer_authentication_;
    }
    // Anchor the initial transmit key of a GROUP_BOUND (0x04) caller at setup
    // position P_0 before any DATA or skip occurs, activating the strict
    // prospective pre-ACK ceiling C = min(2 * R, 2^25) without pausing at R.
    [[nodiscard]] Error anchor_group_bound_pre_ack(
        std::uint64_t initial_position) noexcept;
    // Clear pre-ACK deferral upon validated caller commit while keeping the
    // initial key anchored until it rotates, immediately preparing rotation if
    // already at or past pre-announcement.
    [[nodiscard]] Error complete_group_bound_pre_ack() noexcept;
    [[nodiscard]] bool group_bound_peer_authentication() const noexcept
    {
        return peer_auth_group_bound_;
    }
    [[nodiscard]] bool pre_ack_deferral_active() const noexcept
    {
        return pre_ack_deferral_active_;
    }
    [[nodiscard]] std::uint64_t pre_ack_ceiling() const noexcept;
    [[nodiscard]] std::uint64_t peer_auth_tx_kek_wraps() const noexcept
    {
        return tx_kek_wraps_;
    }
    [[nodiscard]] std::uint64_t peer_auth_rx_kek_unwraps() const noexcept
    {
        return rx_kek_unwraps_;
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    // One traffic key for the life of the session. No successor key is
    // prepared, and sending stops after `positions` consumed sequence
    // numbers. Zero leaves the ordinary rotation in place.
    void set_single_key_limit(std::uint64_t positions) noexcept
    {
        single_key_limit_ = positions;
    }
    [[nodiscard]] std::uint64_t single_key_limit() const noexcept
    {
        return single_key_limit_;
    }
#endif
    [[nodiscard]] Error start_initiator() noexcept;
    [[nodiscard]] Error start_session_authentication(bool caller,
        std::uint8_t version = session_authentication_version) noexcept;
    [[nodiscard]] Error establish_session_authentication(
        const SessionAuthenticationParameters& peer,
        std::uint32_t local_socket_id, std::uint32_t peer_socket_id,
        std::uint32_t local_cookie = 0, std::uint32_t peer_cookie = 0,
        std::span<const std::byte> group_context = {}) noexcept;
    [[nodiscard]] Error establish_and_verify_session_authentication(
        const SessionAuthenticationParameters& peer,
        std::span<const std::byte> initial_material,
        std::uint32_t local_socket_id, std::uint32_t peer_socket_id,
        std::uint32_t local_cookie = 0, std::uint32_t peer_cookie = 0,
        std::span<const std::byte> group_context = {},
        std::span<const std::byte> transcript = {}) noexcept;
    [[nodiscard]] SessionAuthentication* session_authentication() noexcept
    {
        return session_authentication_.get();
    }

    // Installs a peer KMREQ and prepares the byte-identical KMRSP. During an
    // HSv5 initial exchange, clone_for_bidirectional_sender prepares an
    // independent transmit key. DATA remains blocked until its runtime
    // KMREQ is confirmed; a shared handshake key is receive-only compatibility
    // material, never a bidirectional DATA key.
    [[nodiscard]] Error accept_key_material(
        std::span<const std::byte> request,
        bool clone_for_bidirectional_sender) noexcept;
    // Cheap preflight for the runtime's fresh-salt PBKDF2 work budget.
    [[nodiscard]] bool needs_receive_key_derivation(
        std::span<const std::byte> request) const noexcept;

    // During initial bidirectional establishment, preserve the handshake key
    // for legacy reverse reception, then announce fresh local transmit
    // material. A duplicate initial response cannot confirm that new key.
    [[nodiscard]] Error acknowledge_key_material(
        std::span<const std::byte> response,
        bool clone_for_bidirectional_receiver) noexcept;

    // Retract an initial receiver state error before any receive key was
    // installed, so an ignored forged setup packet leaves handshake state clean.
    void retract_unsecured_receiver_failure() noexcept;

    // Optional encryption may fall back only before encrypted key material
    // has been accepted. A local failure preparing a direction must not erase
    // that decision at the public handshake boundary.
    [[nodiscard]] bool allows_plaintext_fallback() const noexcept
    {
        return !unacknowledged_sending_ && !directional_key_pending_
            && !rotation_prepared_ && sender_state_ != CryptoState::secured
            && receiver_state_ != CryptoState::secured
            && receiver_state_ != CryptoState::securing;
    }

    // Optional encryption with a peer that cannot decrypt: it reported
    // NOSECRET or BADSECRET, or never answered the key material. Instead of
    // falling back to plaintext, keep encrypting with a local key, as the
    // reference implementation does. That key is never acknowledged; the
    // peer cannot read anything it protects, so using it discloses nothing.
    // Rotation then happens locally at the refresh point, without KMREQ.
    [[nodiscard]] Error continue_without_peer_key(
        CryptoState reported) noexcept;
    [[nodiscard]] bool sending_without_peer_key() const noexcept
    {
        return unacknowledged_sending_;
    }
    [[nodiscard]] Error prepare_rotation() noexcept;

    // Multicast dispatch: this session's transmit keys come from a schedule
    // shared with the other member sessions of one sender. Attaching after
    // the handshake replaces the directional transmit material that
    // prepare_bidirectional_sender drew locally with the schedule's current
    // generation; the directional KMREQ has not been sent yet at that point.
    // Rotation is then decided per packet from its group sequence through
    // prepare_data_sequence() instead of the consumed-position counters, and
    // the pre-announcement window of the next generation is signalled on
    // this session's own KMREQ to its own receiver. A receiver that has not
    // acknowledged the successor by the time it is used cannot decrypt that
    // generation; DATA does not wait for it, only the initial key is awaited.
    [[nodiscard]] Error attach_shared_transmit_schedule(
        std::shared_ptr<SharedTransmitKeySchedule> schedule) noexcept;
    [[nodiscard]] bool has_shared_transmit_schedule() const noexcept
    {
        return shared_schedule_ != nullptr;
    }
    [[nodiscard]] bool uses_shared_transmit_schedule(
        const std::shared_ptr<SharedTransmitKeySchedule>& schedule)
        const noexcept
    {
        return schedule && shared_schedule_ == schedule;
    }
    [[nodiscard]] Error prepare_data_sequence(SequenceNumber sequence) noexcept;
    // Same as prepare_data_sequence() when the caller has already resolved the
    // shared schedule's monotonic position once for a multi-member batch.
    [[nodiscard]] Error prepare_data_position(std::uint64_t position) noexcept;
    // Key selector a DATA packet with `sequence` carries: the schedule's
    // generation parity when a schedule is attached, else the active key.
    [[nodiscard]] EncryptionKey sender_key_for(
        SequenceNumber sequence) noexcept;
    // Counts every rebuild of the pending KMREQ. A runtime that sends
    // schedule-driven announcements compares it with the value at its last
    // send so new material leaves at once instead of on the retry timer.
    [[nodiscard]] std::uint64_t key_material_revision() const noexcept
    {
        return key_material_revision_;
    }
    // A runtime may announce earlier to cover its observed exchange horizon.
    // This never changes the refresh boundary or the configured minimum.
    void set_preannouncement_floor(std::uint64_t sequence_positions) noexcept;
    [[nodiscard]] Error note_data_packet_sent() noexcept;
    // Before selecting/encrypting new DATA, account for skipped positions in
    // the monotonic send-buffer sequence space. Repeated peeks are idempotent.
    [[nodiscard]] Error prepare_data_packet(
        std::uint64_t sequence_position) noexcept;
    // Skipped sequence positions remaining before an idle path whose active
    // key has already encrypted DATA should advance its anchor and service key
    // rotation, or std::nullopt when no active key is in use or rotation is
    // already waiting on peer acknowledgement past the refresh point.
    [[nodiscard]] std::optional<std::uint64_t>
    idle_skip_rotation_threshold() const noexcept;
    // Account for sequence positions retired while this sender path was idle.
    // Advances the active key's sequence count without counting encrypted
    // overrun packets, switches to an acknowledged successor at the refresh
    // boundary (clearing the anchor so the unused successor does not rotate
    // while idle), and prepares rotation on entering pre-announcement.
    [[nodiscard]] Error note_idle_sequence_skip(
        std::uint64_t next_sequence_position) noexcept;
    // Read-only preflight check: true iff advancing the active key across any
    // skip to `next_sequence_position` satisfies all active ceiling and IV
    // uniqueness bounds without mutating session state.
    [[nodiscard]] bool can_skip_to_position(
        std::uint64_t next_sequence_position) const noexcept;
    [[nodiscard]] bool prepared_sequence_position_known() const noexcept
    {
        return prepared_sequence_position_known_;
    }
    [[nodiscard]] std::uint64_t consumed_sequence_end() const noexcept
    {
        return prepared_sequence_position_ + (prepared_packet_sent_ ? 1U : 0U);
    }
    [[nodiscard]] bool ready_to_send_data() const noexcept;
    // True once the active receive key hit maximum_gcm_failed_opens_per_key or
    // the bounded exhausted-key tombstone set overflowed (> 1,024 entries).
    [[nodiscard]] bool receive_key_exhausted() const noexcept
    {
        return receive_key_exhausted_;
    }
    [[nodiscard]] std::size_t exhausted_receive_key_digest_count() const noexcept
    {
        return exhausted_receive_key_digest_count_;
    }
    [[nodiscard]] std::uint64_t receive_key_failed_gcm_opens(
        EncryptionKey key) const noexcept;

    [[nodiscard]] Error encrypt(
        SequenceNumber sequence,
        std::span<const std::byte> plaintext,
        std::span<std::byte> ciphertext,
        EncryptionKey& key) noexcept;

    // AES-CTR carries no integrity. decrypt() therefore never records the
    // packet sequence for key-generation routing; the caller reports it
    // through note_accepted_receive_sequence() once the reliability layer
    // has accepted the packet inside its receive window. Passing the
    // packet's selector attributes the accepted position to the key
    // generation that decrypted it; the selector-less form attributes it
    // only when the sequence matches the most recent decrypt() call.
    [[nodiscard]] Error decrypt(
        EncryptionKey key,
        SequenceNumber sequence,
        std::span<const std::byte> ciphertext,
        std::span<std::byte> plaintext) noexcept;
    void note_accepted_receive_sequence(SequenceNumber sequence) noexcept;
    void note_accepted_receive_sequence(
        EncryptionKey key, SequenceNumber sequence) noexcept;

    // Authenticated DATA binds the complete canonical SRT data header to the
    // ciphertext. The caller must stamp the active selector into header before
    // sealing; opening publishes plaintext only after the tag is accepted.
    [[nodiscard]] Error seal(const DataHeader& header,
        std::span<const std::byte> plaintext, std::span<std::byte> ciphertext,
        std::span<std::byte> authentication_tag, EncryptionKey& key) noexcept;

    // Opaque token identifying the key generation whose AEAD tag verified
    // during an uncommitted open(). Commit it through commit_receive_position()
    // once the reliability window accepts the packet.
    class PendingReceivePosition {
    public:
        constexpr PendingReceivePosition() noexcept = default;
        [[nodiscard]] constexpr bool valid() const noexcept
        {
            return valid_;
        }

    private:
        friend class CryptoSession;
        EncryptionKey selector_ = EncryptionKey::none;
        SequenceNumber sequence_ {};
        std::uint64_t install_batch_ = 0;
        bool valid_ = false;
    };

    // Accepts at most maximum_data_payload_size ciphertext bytes. On failure,
    // preserves both input spans, including exact/partial destination overlap,
    // and erases destination bytes outside them. On success, writes only the
    // ciphertext-sized prefix of the destination.
    [[nodiscard]] Error open(const DataHeader& header,
        std::span<const std::byte> ciphertext,
        std::span<const std::byte> authentication_tag,
        std::span<std::byte> plaintext) noexcept;
    [[nodiscard]] Error open(const DataHeader& header,
        std::span<const std::byte> ciphertext,
        std::span<const std::byte> authentication_tag,
        std::span<std::byte> plaintext,
        PendingReceivePosition& pending_position) noexcept;
    void commit_receive_position(
        const PendingReceivePosition& pending_position) noexcept;

    // Both accessors return session-owned storage. A returned span is invalid
    // after the next non-const session operation or session destruction.
    [[nodiscard]] std::span<const std::byte>
        pending_key_material() const noexcept;
    [[nodiscard]] std::span<const std::byte>
        key_material_response() const noexcept;

    [[nodiscard]] CryptoState sender_state() const noexcept
    {
        return sender_state_;
    }
    [[nodiscard]] CryptoState receiver_state() const noexcept
    {
        return receiver_state_;
    }
    [[nodiscard]] EncryptionKey active_sender_key() const noexcept
    {
        // With a shared schedule the selector follows the packet prepared
        // last; sender_key_for() gives it for any sequence.
        return shared_schedule_ != nullptr ? shared_prepared_selector_
                                           : active_sender_key_;
    }
    [[nodiscard]] std::uint64_t packets_on_active_key() const noexcept
    {
        return packets_on_active_key_;
    }
    // Sequence positions encrypted past the refresh interval while the
    // successor key awaited acknowledgement. Monotonic and saturating.
    [[nodiscard]] std::uint64_t refresh_overrun_positions() const noexcept
    {
        return refresh_overrun_positions_;
    }
    [[nodiscard]] bool enabled() const noexcept
    {
        return passphrase_size_ != 0U
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            || peer_authentication_ || peer_authentication_passwordless_
#endif
            ;
    }
    [[nodiscard]] bool directional_key_pending() const noexcept
    {
        return directional_key_pending_;
    }
    [[nodiscard]] std::size_t key_length() const noexcept;
    [[nodiscard]] CryptoMode configured_mode() const noexcept
    {
        return configured_mode_;
    }
    [[nodiscard]] CryptoMode effective_mode() const noexcept
    {
        return effective_mode_;
    }
    [[nodiscard]] bool authenticated_data_enabled() const noexcept
    {
        return aes_gcm_enabled_ && effective_mode_ == CryptoMode::aes_gcm;
    }

private:
    // Interoperable passphrase key material uses KEKI zero, so a small bounded
    // content history distinguishes delayed UDP control packets from new keys.
    static constexpr std::size_t key_material_history_capacity = 4;
    using KeyMaterialHistory =
        std::array<KeyMaterialBuffer, key_material_history_capacity>;

    struct KeySlot {
        std::array<std::byte, srt_salt_size> salt{};
        std::array<std::byte, maximum_aes_key_size> key{};
        std::size_t key_length = 0;
        CryptoMode mode = CryptoMode::automatic;
        bool received_payload = false;
        std::uint64_t failed_gcm_opens = 0;
        std::unique_ptr<PayloadCipher> ctr_cipher;
        std::unique_ptr<AuthenticatedPayloadCipher> authenticated_cipher;

        [[nodiscard]] bool ready() const noexcept
        {
            return (mode == CryptoMode::aes_ctr && ctr_cipher != nullptr)
                || (mode == CryptoMode::aes_gcm
                    && authenticated_cipher != nullptr);
        }
    };

    // Lowest and highest receive positions accepted under one key
    // generation. Generations occupy disjoint, ordered sequence ranges, so
    // accepted positions of a companion generation separate the generations
    // that share a selector without inspecting ciphertext or plaintext.
    struct ReceivePositionBounds {
        bool known = false;
        std::int64_t lowest = 0;
        std::int64_t highest = 0;
    };

    struct ReceiveKeyGeneration {
        // A peer may announce a replacement for an even/odd selector while
        // packets encrypted with the previous generation are still eligible
        // for retransmission. The receive frontier at replacement is a floor
        // for the replacement: nothing below it belongs to the newer key.
        KeySlot slot{};
        ReceivePositionBounds accepted {};
        bool sequence_ceiling_known = false;
        std::int64_t sequence_ceiling_position = 0;
        // Receive position at retirement, or the first known frontier for a
        // generation retired before any DATA was accepted. The generation is
        // eligible only while this anchor is within half the sequence space
        // of the frontier; unlike the ceiling it never bounds other
        // generations.
        bool lifetime_anchor_known = false;
        std::int64_t lifetime_anchor_position = 0;
        // Installation batch of this generation's key. Generations of both
        // selectors are ordered by batch: a generation installed earlier
        // than a companion generation lies entirely below its accepted
        // positions, one installed later entirely above them.
        std::uint64_t install_batch = 0;
        // Installation batch of the companion selector's current key when
        // this generation was retired. While that companion generation is
        // still current, a packet above the frontier that could belong to
        // either this generation or its replacement is more likely a late
        // packet of this generation; once the companion is retired as well,
        // the replacement is preferred.
        std::uint64_t companion_batch_at_retirement = 0;
        // A rotation retires a generation while the companion selector
        // carries the generation that follows it; packets of the retired
        // generation may then still arrive above the frontier. Without such
        // a companion the replacement is a re-key and the ceiling also
        // bounds the retired generation from above.
        bool open_above_ceiling = false;
    };

    // Key selectors are reused on every other rotation. A bounded history
    // covers delayed packets across several reuse cycles without allocating
    // in the receive hot path.
    static constexpr std::size_t receive_key_history_capacity = 4;
    struct ReceiveKeyHistory {
        std::array<ReceiveKeyGeneration,
            receive_key_history_capacity> generations{};
        std::size_t size = 0;
        bool discarded_sequence_ceiling_known = false;
        std::int64_t discarded_sequence_ceiling_position = 0;
        // Accepted positions and installation batch of the current slot.
        ReceivePositionBounds current_accepted {};
        std::uint64_t current_install_batch = 0;
    };

    // Outcome of routing one DATA packet to a receive key generation.
    struct ReceiveSelection {
        KeySlot* slot = nullptr;
        ReceivePositionBounds* accepted = nullptr;
        std::uint64_t install_batch = 0;
        std::int64_t position = 0;
        // False when several retained generations remain possible and the
        // slot was chosen by policy; such acceptances never record bounds.
        bool unique = false;
        // The other still-possible generations, newest first. Authenticated
        // reception may verify a tag against them in order; CTR never does.
        std::array<KeySlot*, receive_key_history_capacity> alternatives {};
        std::array<ReceivePositionBounds*, receive_key_history_capacity>
            alternative_accepted {};
        std::array<std::uint64_t, receive_key_history_capacity>
            alternative_batch {};
        std::size_t alternative_count = 0;
    };

    [[nodiscard]] Error validate_configuration() const noexcept;
    [[nodiscard]] Error generate_initial_sender_key(
        std::size_t key_length) noexcept;
    [[nodiscard]] Error prepare_bidirectional_sender(
        std::size_t key_length) noexcept;
    [[nodiscard]] Error generate_next_sender_key() noexcept;
    [[nodiscard]] Error build_sender_key_material(
        EncryptionKey keys) noexcept;
    [[nodiscard]] Error install_key(KeySlot& slot,
        std::span<const std::byte> key,
        std::span<const std::byte, srt_salt_size> salt,
        CryptoMode mode) noexcept;
    [[nodiscard]] Error install_receive_key(EncryptionKey key_selection,
        std::span<const std::byte> key,
        std::span<const std::byte, srt_salt_size> salt,
        CryptoMode mode) noexcept;
    [[nodiscard]] Error clone_key(
        const KeySlot& source, KeySlot& destination) noexcept;
    [[nodiscard]] Error clone_transmit_keys_to_receive() noexcept;
    [[nodiscard]] Error clone_receive_keys_to_transmit() noexcept;
    // Shared-schedule helpers; all require shared_schedule_ != nullptr.
    [[nodiscard]] Error install_shared_generation(
        std::uint64_t generation) noexcept;
    [[nodiscard]] Error prepare_shared_sender() noexcept;
    [[nodiscard]] Error ensure_shared_key(SequenceNumber sequence,
        KeySlot*& slot, EncryptionKey& selector) noexcept;
    std::shared_ptr<SharedTransmitKeySchedule> shared_schedule_;
    std::array<std::uint64_t, 2> shared_slot_generation_ {};
    std::array<bool, 2> shared_slot_known_ {};
    std::uint64_t shared_announced_generation_ = 0;
    bool shared_announced_known_ = false;
    EncryptionKey shared_prepared_selector_ = EncryptionKey::even;
    [[nodiscard]] KeySlot* transmit_slot(EncryptionKey key) noexcept;
    [[nodiscard]] KeySlot* receive_slot(EncryptionKey key) noexcept;
    [[nodiscard]] ReceiveKeyHistory* receive_history(
        EncryptionKey key) noexcept;
    [[nodiscard]] ReceiveSelection select_receive_generation(
        EncryptionKey key, SequenceNumber sequence) noexcept;
    [[nodiscard]] KeySlot* receive_slot_for_packet(
        EncryptionKey key, SequenceNumber sequence) noexcept;
    void commit_accepted_receive_position(
        const ReceiveSelection& selection, SequenceNumber sequence) noexcept;
    void pin_unanchored_retirements() noexcept;
    void note_authenticated_receive_sequence(SequenceNumber sequence) noexcept;
    [[nodiscard]] const KeySlot* transmit_slot(
        EncryptionKey key) const noexcept;
    [[nodiscard]] bool history_contains(
        const KeyMaterialHistory& history,
        std::size_t history_size,
        std::span<const std::byte> material) const noexcept;
    void copy_key_material(
        KeyMaterialBuffer& destination,
        std::span<const std::byte> material) noexcept;
    void remember_key_material(
        KeyMaterialHistory& history,
        std::size_t& history_size,
        std::span<const std::byte> material) noexcept;
    void remember_receive_key(ReceiveKeyHistory& history, KeySlot& slot,
        bool open_above_ceiling, std::uint64_t companion_batch) noexcept;
    // True when this exact key already served the selector and was retired
    // by a later announcement: a replayed old KMREQ, never a fresh key.
    [[nodiscard]] bool is_retired_receive_key(EncryptionKey key_selection,
        std::span<const std::byte> key,
        std::span<const std::byte, srt_salt_size> salt,
        CryptoMode mode) const noexcept;
    void erase_receive_history(ReceiveKeyHistory& history) noexcept;
    void compact_receive_history(ReceiveKeyHistory& history) noexcept;
    void erase_slot(KeySlot& slot) noexcept;
    using ReceiveKeyTombstone = std::array<std::byte, 32>;
    using ReceiveKeyTombstoneTable =
        std::array<ReceiveKeyTombstone, maximum_exhausted_receive_key_digests>;
    [[nodiscard]] Error compute_receive_key_tombstone(
        std::span<const std::byte> key,
        std::span<const std::byte, srt_salt_size> salt,
        ReceiveKeyTombstone& digest) noexcept;
    [[nodiscard]] bool is_exhausted_receive_key(
        std::span<const std::byte> key,
        std::span<const std::byte, srt_salt_size> salt) noexcept;
    [[nodiscard]] bool record_exhausted_receive_key(
        const KeySlot& slot) noexcept;

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Defined only by tests; the library ships no definition.
    friend struct CryptoSessionTestAccess;
    bool peer_authentication_ = false;
    bool peer_authentication_passwordless_ = false;
    bool peer_auth_group_bound_ = false;
    bool pre_ack_deferral_active_ = false;
    std::uint64_t tx_kek_wraps_ = 0;
    std::uint64_t rx_kek_unwraps_ = 0;
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    std::uint64_t single_key_limit_ = 0;
#endif
    CryptoProvider& provider_;
    std::unique_ptr<SessionAuthentication> session_authentication_;
    std::array<std::byte, maximum_passphrase_size> passphrase_{};
    std::size_t passphrase_size_ = 0;
    // One-entry cache of the key-encrypting key. The salt is constant across
    // rotations. A received fresh-salt key replaces this cache only after
    // its KMREQ has been unwrapped and accepted.
    struct KeyEncryptionKeyCache {
        std::array<std::byte, pbkdf2_salt_size> salt {};
        std::array<std::byte, maximum_aes_key_size> key {};
        std::size_t length = 0;
    };
    enum class KeyEncryptionKeyUse : std::uint8_t { transmit, receive };
    // Own and peer direction carry different salts; cache one KEK each.
    std::array<KeyEncryptionKeyCache, 2> kek_cache_ {};
    [[nodiscard]] Error derive_key_encryption_key(KeyEncryptionKeyUse use,
        std::span<const std::byte, pbkdf2_salt_size> salt,
        std::span<std::byte> destination, bool cache_result = true) noexcept;
    void cache_key_encryption_key(KeyEncryptionKeyUse use,
        std::span<const std::byte, pbkdf2_salt_size> salt,
        std::span<const std::byte> key) noexcept;
    CryptoMode configured_mode_ = CryptoMode::automatic;
    CryptoNegotiationContext negotiation_context_ =
        CryptoNegotiationContext::caller_listener;
    bool aes_gcm_enabled_ = false;
    CryptoMode effective_mode_ = CryptoMode::automatic;
    std::size_t configured_key_length_ = minimum_aes_key_size;
    std::uint32_t refresh_rate_packets_ = default_key_refresh_rate;
    std::uint32_t preannouncement_packets_ =
        default_key_preannouncement;
    std::uint64_t preannouncement_floor_ = 0;
    KeySlot transmit_even_{};
    KeySlot transmit_odd_{};
    // Keep retired local secrets for a bounded number of rotations. Compare
    // key bytes independent of selector/salt so relabeling cannot bypass the
    // direction boundary. Initial handshake clones remain receive-only.
    struct RetiredTransmitKey {
        std::array<std::byte, maximum_aes_key_size> key {};
        std::size_t length = 0;
    };
    std::array<RetiredTransmitKey, 8> retired_transmit_keys_ {};
    std::size_t retired_transmit_cursor_ = 0;
    KeySlot receive_even_{};
    KeySlot receive_odd_{};
    ReceiveKeyHistory receive_even_history_{};
    ReceiveKeyHistory receive_odd_history_{};
    std::unique_ptr<ReceiveKeyTombstoneTable> exhausted_receive_key_digests_;
    std::size_t exhausted_receive_key_digest_count_ = 0;
    bool receive_key_exhausted_ = false;
    // Counts key-material acceptances that installed receive keys. Keys from
    // one message share a batch, so their relative order is not asserted.
    std::uint64_t receive_install_batch_ = 0;
    SequenceNumber highest_receive_sequence_{};
    std::int64_t highest_receive_position_ = 0;
    bool highest_receive_sequence_known_ = false;
    // Selector and route outcome of the most recent successful decrypt(), so
    // note_accepted_receive_sequence() can attribute that packet without
    // re-running select_receive_generation(). Invalidated on any receive-key
    // installation or frontier advance.
    bool last_ctr_route_known_ = false;
    bool last_ctr_route_unique_ = false;
    EncryptionKey last_ctr_route_key_ = EncryptionKey::none;
    SequenceNumber last_ctr_route_sequence_ {};
    ReceivePositionBounds* last_ctr_route_accepted_ = nullptr;
    KeyMaterialBuffer pending_key_material_{};
    KeyMaterialBuffer key_material_response_{};
    KeyMaterialHistory received_key_material_history_{};
    std::size_t received_key_material_history_size_ = 0;
    KeyMaterialHistory acknowledged_key_material_history_{};
    std::size_t acknowledged_key_material_history_size_ = 0;
    [[nodiscard]] std::uint64_t effective_refresh_rate() const noexcept;
    [[nodiscard]] std::uint64_t refresh_overrun_limit() const noexcept;
    [[nodiscard]] std::uint64_t effective_preannouncement() const noexcept;
    [[nodiscard]] Error note_sequences_consumed(std::uint64_t count) noexcept;

    EncryptionKey active_sender_key_ = EncryptionKey::even;
    // Sequence numbers consumed under the active key, including numbers that
    // were skipped without a DATA packet being sent.
    std::uint64_t packets_on_active_key_ = 0;
    std::uint64_t refresh_overrun_positions_ = 0;
    std::uint64_t prepared_sequence_position_ = 0;
    bool prepared_sequence_position_known_ = false;
    bool prepared_packet_sent_ = false;
    CryptoState sender_state_ = CryptoState::unsecured;
    CryptoState receiver_state_ = CryptoState::unsecured;
    Error configuration_error_ = Error::none;
    bool rotation_prepared_ = false;
    bool key_material_pending_ = false;
    std::uint64_t key_material_revision_ = 0;
    bool pending_acknowledged_ = false;
    bool directional_key_pending_ = false;
    bool shared_handshake_key_ = false;
    bool unacknowledged_sending_ = false;
};

} // namespace robotweax::srt
