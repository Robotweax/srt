#pragma once

#include "robotweax/srt/error.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/live.hpp"
#include "robotweax/srt/packet_filter.hpp"
#include "robotweax/srt/send_buffer.hpp"
#include "robotweax/srt/udp.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <string_view>

namespace robotweax::srt {

inline constexpr std::size_t default_srt_buffer_capacity_packets = 8'192;
inline constexpr std::size_t default_maximum_segment_size = 1'500;
inline constexpr std::size_t minimum_maximum_segment_size = 76;
inline constexpr std::size_t ipv4_srt_packet_overhead = 44;
inline constexpr std::size_t ipv6_srt_packet_overhead = 64;

enum class TransmissionType : std::uint8_t {
    live = 0,
    file = 1,
    control = 2,
};

// Sender-local parity emission policy for a negotiated FEC filter. `always`
// is today's behaviour: every ready repair packet is sent. `arqfirst` sends
// FEC parity only while a retransmission could not arrive within the latency
// window (parity::Mode::deadline_only); otherwise the sender relies on ARQ.
// Not negotiated; the filter string, handshake and wire format are unchanged.
enum class FecPolicy : std::uint8_t {
    always = 0,
    arqfirst = 1,
};

// Public options for every transport feature currently implemented by Robotweax.
// Integer values make this API straightforward to expose through a stable C ABI.
enum class SocketOption : std::uint16_t {
    input_bandwidth_bytes_per_second,
    minimum_input_bandwidth_bytes_per_second,
    maximum_bandwidth_bytes_per_second,
    overhead_bandwidth_percent,
    receiver_latency_milliseconds,
    peer_latency_milliseconds,
    sender_drop_delay_milliseconds,
    drift_tracer,
    tsbpd_mode,
    too_late_packet_drop,
    periodic_nak,
    retransmit_flag,
    maximum_reorder_tolerance_packets,
    send_buffer_packets,
    receive_buffer_packets,
    flow_window_packets,
    maximum_segment_size,
    maximum_payload_size,
    encryption_key_length,
    key_refresh_rate_packets,
    key_preannouncement_packets,
    enforced_encryption,
    rendezvous,
    message_api,
    transmission_type,
    congestion_controller,
#ifdef ENABLE_AEAD_API_PREVIEW
    crypto_mode,
#endif
#ifdef ENABLE_MAXREXMITBW
    maximum_retransmission_bandwidth_bytes_per_second,
#endif
    session_authentication,
    experimental_acp1,
    // ARQ-first FEC (FecPolicy) and the sender tail loss probe (0/1). Both
    // are sender-local and default to today's behaviour; see
    // SocketOptions::supports_arqfirst_fec for the accepted combination.
    fec_policy,
    sender_tail_probe,
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    peer_authentication_policy,
    peer_authentication_mode,
    peer_authentication_compat_no_acp1,
#endif
};

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
enum class PeerAuthenticationMode : std::uint8_t {
    hybrid_psk = 0,
    passwordless = 1,
};
#endif

struct SocketOptionResult {
    Error error = Error::none;
    std::int64_t value = 0;

    [[nodiscard]] constexpr explicit operator bool() const noexcept
    {
        return error == Error::none;
    }
};

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
// Owns PRE configuration secrets. Copying is needed for accepted children;
// assignment and destruction erase the destination's previous private scalar.
class PeerAuthenticationCredentials {
public:
    PeerAuthenticationCredentials() = default;
    PeerAuthenticationCredentials(
        const PeerAuthenticationCredentials&) = default;
    PeerAuthenticationCredentials& operator=(
        const PeerAuthenticationCredentials&) noexcept;
    ~PeerAuthenticationCredentials();
    [[nodiscard]] Error set_identity(std::span<const std::byte> key) noexcept;
    [[nodiscard]] Error set_trusted(std::span<const std::byte> keys) noexcept;
    [[nodiscard]] Error configure(peer_authentication::Exchange& exchange,
        std::uint8_t expected_flags = 0) const noexcept;
    [[nodiscard]] bool complete() const noexcept
    {
        return has_identity_ && trusted_size_ != 0;
    }
    [[nodiscard]] std::size_t trusted_count() const noexcept
    {
        return trusted_size_ / 64U;
    }
    [[nodiscard]] std::span<const std::byte> trusted() const noexcept
    {
        return std::span {trusted_}.first(trusted_size_);
    }
    // True when the SHA-256 identifier names a pinned key. No public-key work.
    [[nodiscard]] bool trusts(
        std::span<const std::byte, 32> identifier) const noexcept;
    // Erases only the private scalar. A connected socket never signs again,
    // so its owner drops the scalar once admission has consumed it.
    void forget_identity() noexcept;
    void clear() noexcept;

private:
    std::array<std::byte, 32> identity_ {};
    std::array<std::byte, 16 * 64> trusted_ {};
    std::array<std::array<std::byte, 32>, 16> trusted_identifiers_ {};
    std::size_t trusted_size_ = 0;
    bool has_identity_ = false;
};
#endif

class SocketOptions {
public:
    SocketOptions() = default;
    ~SocketOptions();
    SocketOptions(const SocketOptions&) = default;
    SocketOptions& operator=(const SocketOptions&) = default;

    [[nodiscard]] Error set(SocketOption option, std::int64_t value) noexcept;
    [[nodiscard]] SocketOptionResult get(SocketOption option) const noexcept;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    [[nodiscard]] bool peer_authentication_required() const noexcept
    {
        return peer_authentication_required_;
    }
    [[nodiscard]] PeerAuthenticationMode
    peer_authentication_mode() const noexcept
    {
        return peer_authentication_mode_;
    }
    [[nodiscard]] bool peer_authentication_passwordless() const noexcept
    {
        return peer_authentication_required_
            && peer_authentication_mode_
            == PeerAuthenticationMode::passwordless;
    }
    [[nodiscard]] bool peer_authentication_compat_no_acp1() const noexcept
    {
        return peer_authentication_compat_no_acp1_;
    }
    void clear_peer_authentication_compat_no_acp1() noexcept
    {
        peer_authentication_compat_no_acp1_ = false;
    }
    [[nodiscard]] bool peer_authentication_acp1_controls() const noexcept
    {
        return peer_authentication_required_
            && !peer_authentication_compat_no_acp1_;
    }
    [[nodiscard]] std::optional<std::uint8_t> peer_authentication_wire_flags(
        bool group_bound = false) const noexcept
    {
        if (!peer_authentication_required_)
            return std::nullopt;
        if (group_bound) {
            if (peer_authentication_compat_no_acp1_)
                return std::nullopt; // 0x04 / 0x06 unconditionally forbidden
            return peer_authentication_mode_
                    == PeerAuthenticationMode::passwordless
                ? std::uint8_t {0x07}
                : std::uint8_t {0x05};
        }
        if (peer_authentication_mode_ == PeerAuthenticationMode::passwordless) {
            if (peer_authentication_compat_no_acp1_)
                return std::nullopt; // 0x02 unconditionally forbidden
            return std::uint8_t {0x03};
        }
        return peer_authentication_compat_no_acp1_ ? std::uint8_t {0x00}
                                                   : std::uint8_t {0x01};
    }
    [[nodiscard]] std::size_t peer_authentication_pin_count() const noexcept
    {
        return peer_authentication_credentials_.trusted_count();
    }
    [[nodiscard]] bool peer_authentication_configured() const noexcept
    {
        return peer_authentication_required_
            && peer_authentication_credentials_.complete();
    }
    [[nodiscard]] Error validate_peer_authentication_setup(
        bool listener_provisional_child, bool ag1 = false,
        bool group_bound = false) const noexcept;
    [[nodiscard]] Error set_peer_authentication_key(
        std::span<const std::byte> key) noexcept
    {
        return peer_authentication_credentials_.set_identity(key);
    }
    [[nodiscard]] Error set_peer_authentication_trusted(
        std::span<const std::byte> keys) noexcept
    {
        return peer_authentication_credentials_.set_trusted(keys);
    }
    [[nodiscard]] std::span<const std::byte>
    peer_authentication_trusted() const noexcept
    {
        return peer_authentication_credentials_.trusted();
    }
    [[nodiscard]] Error configure_peer_authentication(
        peer_authentication::Exchange& exchange,
        bool group_bound = false) const noexcept;
    [[nodiscard]] bool peer_authentication_trusts(
        std::span<const std::byte, 32> identifier) const noexcept
    {
        return peer_authentication_credentials_.trusts(identifier);
    }
    void forget_peer_authentication_key() noexcept
    {
        peer_authentication_credentials_.forget_identity();
    }
    void clear_peer_authentication() noexcept
    {
        peer_authentication_required_ = false;
        peer_authentication_mode_ = PeerAuthenticationMode::hybrid_psk;
        peer_authentication_compat_no_acp1_ = false;
        peer_authentication_credentials_.clear();
    }
#endif
    [[nodiscard]] Error set_passphrase(
        std::string_view passphrase) noexcept;
    void forget_passphrase() noexcept;
    [[nodiscard]] Error set_packet_filter(
        std::string_view configuration) noexcept;
    [[nodiscard]] Error set_congestion_controller(
        std::string_view name) noexcept;
    void set_effective_packet_filter(
        const PacketFilterConfiguration&
            configuration) noexcept;
    [[nodiscard]] std::string_view passphrase() const noexcept
    {
        return {passphrase_.data(), passphrase_size_};
    }
    [[nodiscard]] std::string_view packet_filter() const noexcept
    {
        return packet_filter_configuration_.view();
    }
    [[nodiscard]] const PacketFilterConfiguration&
    packet_filter_configuration() const noexcept
    {
        return packet_filter_configuration_;
    }

    [[nodiscard]] HandshakeExtensionParameters handshake_parameters() const noexcept;
    [[nodiscard]] LiveRateController::Configuration live_rate_configuration() const noexcept;
    [[nodiscard]] CryptoConfiguration crypto_configuration() const noexcept;
    [[nodiscard]] bool encryption_enabled() const noexcept
    {
        return passphrase_size_ != 0U || passphrase_forgotten_
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            || peer_authentication_passwordless()
#endif
            ;
    }
    [[nodiscard]] bool requires_authenticated_data() const noexcept
    {
#ifdef ENABLE_AEAD_API_PREVIEW
        return (control_profile()
                   || packet_filter_configuration_.sensor_profile())
            && crypto_mode_ == CryptoMode::aes_gcm;
#else
        return false;
#endif
    }
    [[nodiscard]] bool session_authentication() const noexcept
    {
        return session_authentication_;
    }
    [[nodiscard]] bool effective_session_authentication() const noexcept
    {
        return session_authentication_
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            || peer_authentication_required_
#endif
            ;
    }
    [[nodiscard]] bool experimental_acp1() const noexcept
    {
        return experimental_acp1_;
    }
    [[nodiscard]] FecPolicy fec_policy() const noexcept
    {
        return fec_policy_;
    }
    [[nodiscard]] bool sender_tail_probe() const noexcept
    {
        return sender_tail_probe_;
    }
    // The only configuration the ARQ-first evidence covers: live transmission
    // with TSBPD, no rendezvous, and an enabled non-sensor, non-experimental
    // FEC filter whose ARQ level is `always` with a matrix geometry
    // (rows >= 2). Group sockets and file mode are rejected by the compat
    // layer and at connection setup.
    [[nodiscard]] bool supports_arqfirst_fec() const noexcept
    {
        return arqfirst_fec_compatible(packet_filter_configuration_);
    }
    [[nodiscard]] bool enforced_encryption() const noexcept
    {
        return enforced_encryption_;
    }
    [[nodiscard]] bool rendezvous() const noexcept
    {
        return rendezvous_;
    }
    [[nodiscard]] bool message_api() const noexcept
    {
        return message_api_;
    }
    [[nodiscard]] TransmissionType transmission_type() const noexcept
    {
        return transmission_type_;
    }
    [[nodiscard]] bool control_profile() const noexcept
    {
        return transmission_type_ == TransmissionType::control;
    }
    [[nodiscard]] CongestionController
    congestion_controller() const noexcept
    {
        return congestion_controller_;
    }
    [[nodiscard]] std::size_t configured_encryption_key_length() const noexcept
    {
        return encryption_key_length_;
    }
    [[nodiscard]] std::uint64_t reorder_tolerance_revision() const noexcept
    {
        return reorder_tolerance_revision_;
    }

    [[nodiscard]] std::size_t send_buffer_packets() const noexcept
    {
        return send_buffer_packets_;
    }
    [[nodiscard]] std::size_t receive_buffer_packets() const noexcept
    {
        return receive_buffer_packets_;
    }
    [[nodiscard]] Error reserve_npd_prefix(bool enabled) noexcept;
    [[nodiscard]] bool npd_prefix_reserved() const noexcept
    {
        return npd_prefix_reserved_;
    }
    [[nodiscard]] std::size_t maximum_payload_size() const noexcept
    {
        return maximum_payload_size_;
    }
    [[nodiscard]] bool automatic_payload_size() const noexcept
    {
        return requested_maximum_payload_size_ == automatic_payload_size_limit;
    }
    [[nodiscard]] std::size_t maximum_segment_size() const noexcept
    {
        return maximum_segment_size_;
    }
    [[nodiscard]] std::size_t
    maximum_payload_size_limit() const noexcept
    {
        return maximum_payload_size_limit(
#ifdef ENABLE_AEAD_API_PREVIEW
            crypto_mode_ == CryptoMode::aes_gcm ? CryptoMode::aes_gcm
                                                : CryptoMode::aes_ctr
#else
            CryptoMode::aes_ctr
#endif
        );
    }
    [[nodiscard]] CryptoPayloadBudget payload_budget(
        CryptoMode effective_mode) const noexcept
    {
        return make_crypto_payload_budget(effective_mode, maximum_segment_size_,
            packet_header_size_,
            packet_filter_configuration_.extra_header_size()
                + (effective_session_authentication()
                            && packet_filter_configuration_.enabled
                        ? authenticated_fec_overhead
                        : 0U));
    }
    [[nodiscard]] std::size_t maximum_payload_size_limit(
        CryptoMode effective_mode) const noexcept
    {
        const auto budget = payload_budget(effective_mode);
        return budget
                && budget.maximum_plaintext_payload_size
                    > (npd_prefix_reserved_ ? 1U : 0U)
            ? budget.maximum_plaintext_payload_size
                - (npd_prefix_reserved_ ? 1U : 0U)
            : 0U;
    }
    [[nodiscard]] std::size_t
    maximum_payload_size_limit(
        IpAddressFamily family) const noexcept
    {
        return maximum_payload_size_limit(family,
#ifdef ENABLE_AEAD_API_PREVIEW
            crypto_mode_ == CryptoMode::aes_gcm ? CryptoMode::aes_gcm
                                                : CryptoMode::aes_ctr
#else
            CryptoMode::aes_ctr
#endif
        );
    }
    [[nodiscard]] CryptoPayloadBudget payload_budget(
        IpAddressFamily family, CryptoMode effective_mode) const noexcept
    {
        const std::size_t overhead =
            family == IpAddressFamily::ipv6
            ? ipv6_srt_packet_overhead
            : ipv4_srt_packet_overhead;
        return make_crypto_payload_budget(effective_mode, maximum_segment_size_,
            overhead,
            packet_filter_configuration_.extra_header_size()
                + (effective_session_authentication()
                            && packet_filter_configuration_.enabled
                        ? authenticated_fec_overhead
                        : 0U));
    }
    [[nodiscard]] std::size_t maximum_payload_size_limit(
        IpAddressFamily family, CryptoMode effective_mode) const noexcept
    {
        const auto budget = payload_budget(family, effective_mode);
        return budget
                && budget.maximum_plaintext_payload_size
                    > (npd_prefix_reserved_ ? 1U : 0U)
            ? budget.maximum_plaintext_payload_size
                - (npd_prefix_reserved_ ? 1U : 0U)
            : 0U;
    }
    void constrain_to_address_family(
        IpAddressFamily family) noexcept;

private:
    [[nodiscard]] bool arqfirst_fec_compatible(
        const PacketFilterConfiguration& filter) const noexcept
    {
        return transmission_type_ == TransmissionType::live
            && congestion_controller_ == CongestionController::live
            && tsbpd_mode_ && !rendezvous_ && filter.enabled
            && !filter.sensor_profile() && !filter.experimental()
            && filter.arq == PacketFilterArqLevel::always && filter.rows >= 2;
    }
    void apply_sensor_profile_bundle() noexcept;
#ifdef ENABLE_AEAD_API_PREVIEW
    [[nodiscard]] bool supports_aes_gcm_transport_bundle(
        TransmissionType transmission_type,
        CongestionController congestion_controller, bool tsbpd_mode,
        bool message_api) const noexcept;
#endif

    std::uint64_t input_bandwidth_ = 0;
    std::uint64_t minimum_input_bandwidth_ = 0;
    std::int64_t maximum_bandwidth_ = -1;
#ifdef ENABLE_MAXREXMITBW
    std::int64_t maximum_retransmission_bandwidth_ = -1;
#endif
    std::uint32_t overhead_percent_ = 25;
    std::uint16_t receiver_latency_milliseconds_ = 120;
    std::uint16_t peer_latency_milliseconds_ = 0;
    std::int32_t sender_drop_delay_milliseconds_ = 0;
    std::uint32_t maximum_reorder_tolerance_packets_ = 0;
    std::size_t send_buffer_packets_ =
        default_srt_buffer_capacity_packets;
    std::size_t receive_buffer_packets_ =
        default_srt_buffer_capacity_packets;
    std::uint32_t flow_window_packets_ = 25'600;
    std::size_t maximum_segment_size_ =
        default_maximum_segment_size;
    static constexpr std::size_t automatic_payload_size_limit =
        std::numeric_limits<std::size_t>::max();
    std::size_t requested_maximum_payload_size_ =
        maximum_data_payload_size;
    std::size_t maximum_payload_size_ = maximum_data_payload_size;
    std::size_t packet_header_size_ = ipv4_srt_packet_overhead;
    bool tsbpd_mode_ = true;
    bool drift_tracer_ = true;
    bool too_late_packet_drop_ = true;
    bool periodic_nak_ = true;
    bool retransmit_flag_ = true;
    std::uint64_t reorder_tolerance_revision_ = 0;
    std::array<char, maximum_passphrase_size> passphrase_{};
    std::size_t passphrase_size_ = 0;
    bool passphrase_forgotten_ = false;
    std::size_t encryption_key_length_ = 0;
    std::uint32_t key_refresh_rate_packets_ = 0;
    std::uint32_t key_preannouncement_packets_ = 0;
    PacketFilterConfiguration
        packet_filter_configuration_{};
    bool npd_prefix_reserved_ = false;
    bool enforced_encryption_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    PeerAuthenticationCredentials peer_authentication_credentials_;
    bool peer_authentication_required_ = false;
    PeerAuthenticationMode peer_authentication_mode_ =
        PeerAuthenticationMode::hybrid_psk;
    bool peer_authentication_compat_no_acp1_ = false;
#endif
    bool session_authentication_ = false;
    bool experimental_acp1_ = false;
    FecPolicy fec_policy_ = FecPolicy::always;
    bool sender_tail_probe_ = false;
    bool rendezvous_ = false;
    bool message_api_ = true;
    TransmissionType transmission_type_ = TransmissionType::live;
    CongestionController congestion_controller_ =
        CongestionController::live;
#ifdef ENABLE_AEAD_API_PREVIEW
    CryptoMode crypto_mode_ = CryptoMode::automatic;
#endif
};

} // namespace robotweax::srt
