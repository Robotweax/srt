#include "compat/ag1_lock_diagnostics.hpp"
#include "ag1_r6_crypto_fixtures.hpp"
#include "robotweax/srt/crypto.hpp"

#include "robotweax/srt/codec.hpp"
#include "peer_authentication_test_hooks.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "peer_authentication.hpp"
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>

namespace robotweax::srt {
namespace {

inline constexpr std::byte key_material_first_byte{0x12};
inline constexpr std::uint16_t key_material_signature = 0x2029;

[[nodiscard]] bool valid_aes_key_size(std::size_t size) noexcept
{
    return size == 16U || size == 24U || size == 32U;
}

[[nodiscard]] std::uint16_t read_u16(const std::byte* bytes) noexcept
{
    return static_cast<std::uint16_t>(
        (std::to_integer<std::uint16_t>(bytes[0]) << 8U)
        | std::to_integer<std::uint16_t>(bytes[1]));
}

[[nodiscard]] std::uint32_t read_u32(const std::byte* bytes) noexcept
{
    return (std::to_integer<std::uint32_t>(bytes[0]) << 24U)
        | (std::to_integer<std::uint32_t>(bytes[1]) << 16U)
        | (std::to_integer<std::uint32_t>(bytes[2]) << 8U)
        | std::to_integer<std::uint32_t>(bytes[3]);
}

void write_u16(std::byte* bytes, std::uint16_t value) noexcept
{
    bytes[0] = static_cast<std::byte>((value >> 8U) & 0xffU);
    bytes[1] = static_cast<std::byte>(value & 0xffU);
}

void write_u32(std::byte* bytes, std::uint32_t value) noexcept
{
    bytes[0] = static_cast<std::byte>((value >> 24U) & 0xffU);
    bytes[1] = static_cast<std::byte>((value >> 16U) & 0xffU);
    bytes[2] = static_cast<std::byte>((value >> 8U) & 0xffU);
    bytes[3] = static_cast<std::byte>(value & 0xffU);
}

[[nodiscard]] EncryptionKey other_key(EncryptionKey key) noexcept
{
    return key == EncryptionKey::even
        ? EncryptionKey::odd : EncryptionKey::even;
}

[[nodiscard]] bool constant_time_equal(
    std::span<const std::byte> left, std::span<const std::byte> right) noexcept
{
    if (left.size() != right.size()) {
        return false;
    }
    unsigned difference = 0;
    for (std::size_t index = 0; index < left.size(); ++index) {
        difference |= std::to_integer<unsigned>(left[index] ^ right[index]);
    }
#if defined(__GNUC__) || defined(__clang__)
    asm volatile("" : "+r"(difference));
    return difference == 0;
#elif defined(_MSC_VER)
    volatile unsigned sink = difference;
    return sink == 0;
#else
    return difference == 0;
#endif
}

} // namespace

KeyMaterialDecodeResult decode_key_material(
    std::span<const std::byte> bytes) noexcept
{
    if (bytes.size() < key_material_header_size) {
        return {.error = Error::invalid_key_material};
    }
    const auto keys = static_cast<EncryptionKey>(
        std::to_integer<std::uint8_t>(bytes[3]) & 0x03U);
    const auto cipher =
        static_cast<KeyMaterialCipher>(std::to_integer<std::uint8_t>(bytes[8]));
    const auto authentication = static_cast<KeyMaterialAuthentication>(
        std::to_integer<std::uint8_t>(bytes[9]));
    const CryptoSuite* suite =
        crypto_suite_for_key_material(cipher, authentication);
    const std::size_t salt_size =
        static_cast<std::size_t>(
            std::to_integer<std::uint8_t>(bytes[14]))
        * 4U;
    const std::size_t key_size =
        static_cast<std::size_t>(
            std::to_integer<std::uint8_t>(bytes[15]))
        * 4U;
    const std::size_t key_count =
        keys == EncryptionKey::reserved ? 2U : 1U;
    if (bytes[0] != key_material_first_byte
        || read_u16(bytes.data() + 1) != key_material_signature
        || (std::to_integer<std::uint8_t>(bytes[3]) & 0xfcU) != 0U
        || keys == EncryptionKey::none || read_u32(bytes.data() + 4) != 0U
        || suite == nullptr
        || bytes[10] != static_cast<std::byte>(StreamEncapsulation::mpeg_ts_srt)
        || bytes[11] != std::byte {0} || read_u16(bytes.data() + 12) != 0U
        || salt_size != srt_salt_size || !valid_aes_key_size(key_size)) {
        return {.error = Error::invalid_key_material};
    }
    const std::size_t wrapped_size = key_count * key_size + 8U;
    const std::size_t required =
        key_material_header_size + salt_size + wrapped_size;
    if (bytes.size() != required) {
        return {.error = Error::invalid_key_material};
    }
    return {
        .key_material =
            {
                .keys = keys,
                .key_encrypting_key_index = 0,
                .cipher = cipher,
                .authentication = authentication,
                .stream_encapsulation = StreamEncapsulation::mpeg_ts_srt,
                .salt = bytes.subspan(key_material_header_size, salt_size),
                .key_length = key_size,
                .wrapped_keys = bytes.subspan(
                    key_material_header_size + salt_size, wrapped_size),
            },
    };
}

KeyMaterialEncodeResult encode_key_material(
    const KeyMaterialView& key_material,
    std::span<std::byte> destination) noexcept
{
    const CryptoSuite* suite = crypto_suite_for_key_material(
        key_material.cipher, key_material.authentication);
    if ((key_material.keys != EncryptionKey::even
            && key_material.keys != EncryptionKey::odd
            && key_material.keys != EncryptionKey::reserved)
        || key_material.key_encrypting_key_index != 0U || suite == nullptr
        || key_material.stream_encapsulation != StreamEncapsulation::mpeg_ts_srt
        || key_material.salt.size() != srt_salt_size
        || !valid_aes_key_size(key_material.key_length)
        || key_material.wrapped_keys.size()
            != key_material.key_count() * key_material.key_length + 8U) {
        return {.error = Error::invalid_key_material};
    }
    const std::size_t required = key_material_header_size
        + key_material.salt.size()
        + key_material.wrapped_keys.size();
    if (destination.size() < required) {
        return {.error = Error::buffer_too_small};
    }
    auto output = destination.first(required);
    std::fill(output.begin(), output.end(), std::byte{0});
    output[0] = key_material_first_byte;
    write_u16(output.data() + 1, key_material_signature);
    output[3] = static_cast<std::byte>(key_material.keys);
    write_u32(output.data() + 4,
        key_material.key_encrypting_key_index);
    output[8] = static_cast<std::byte>(key_material.cipher);
    output[9] = static_cast<std::byte>(key_material.authentication);
    output[10] =
        static_cast<std::byte>(key_material.stream_encapsulation);
    output[14] = static_cast<std::byte>(
        key_material.salt.size() / 4U);
    output[15] = static_cast<std::byte>(
        key_material.key_length / 4U);
    std::copy(key_material.salt.begin(), key_material.salt.end(),
        output.subspan(key_material_header_size).begin());
    std::copy(key_material.wrapped_keys.begin(),
        key_material.wrapped_keys.end(),
        output.subspan(key_material_header_size
            + key_material.salt.size()).begin());
    return {.bytes_written = required};
}

std::array<std::byte, aes_block_size>
make_srt_ctr_initialization_vector(
    SequenceNumber sequence,
    std::span<const std::byte, srt_salt_size> salt) noexcept
{
    std::array<std::byte, aes_block_size> result{};
    std::copy_n(salt.begin(), 14, result.begin());
    const std::uint32_t value = sequence.value();
    result[10] ^= static_cast<std::byte>((value >> 24U) & 0xffU);
    result[11] ^= static_cast<std::byte>((value >> 16U) & 0xffU);
    result[12] ^= static_cast<std::byte>((value >> 8U) & 0xffU);
    result[13] ^= static_cast<std::byte>(value & 0xffU);
    return result;
}

std::array<std::byte, srt_gcm_initialization_vector_size>
make_srt_gcm_initialization_vector(SequenceNumber sequence,
    std::span<const std::byte, srt_salt_size> salt) noexcept
{
    std::array<std::byte, srt_gcm_initialization_vector_size> result {};
    std::copy_n(salt.begin(), result.size(), result.begin());
    const std::uint32_t value = sequence.value();
    result[8] ^= static_cast<std::byte>((value >> 24U) & 0xffU);
    result[9] ^= static_cast<std::byte>((value >> 16U) & 0xffU);
    result[10] ^= static_cast<std::byte>((value >> 8U) & 0xffU);
    result[11] ^= static_cast<std::byte>(value & 0xffU);
    return result;
}

std::array<std::byte, srt_gcm_additional_data_size>
make_srt_gcm_additional_authenticated_data(const DataHeader& header) noexcept
{
    std::array<std::byte, srt_gcm_additional_data_size> result;
    const std::uint32_t word0 = header.sequence.value();
    // Canonical DATA header with the retransmission bit (bit 26) cleared.
    const std::uint32_t word1 =
        (static_cast<std::uint32_t>(header.boundary) << 30U)
        | (static_cast<std::uint32_t>(header.in_order) << 29U)
        | (static_cast<std::uint32_t>(header.encryption_key) << 27U)
        | (header.message_number & 0x03ff'ffffU);
    write_u32(result.data(), word0);
    write_u32(result.data() + 4U, word1);
    write_u32(result.data() + 8U, header.timestamp.value());
    write_u32(result.data() + 12U, header.destination_socket_id);
    return result;
}

CryptoSession::CryptoSession(
    CryptoConfiguration configuration, CryptoProvider& provider) noexcept
    :
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    peer_authentication_passwordless_(
        configuration.peer_authentication_passwordless)
    , peer_auth_group_bound_(configuration.peer_authentication_group_bound)
    ,
#endif
    provider_(provider)
    , configured_mode_(configuration.mode)
    , negotiation_context_(configuration.negotiation_context)
    , aes_gcm_enabled_(configuration.enable_aes_gcm)
    , configured_key_length_(configuration.key_length)
    , refresh_rate_packets_(configuration.refresh_rate_packets)
    , preannouncement_packets_(configuration.preannouncement_packets)
    , shared_handshake_key_(configuration.shared_handshake_key)
{
    if (configuration.passphrase.size() > passphrase_.size()) {
        configuration_error_ = Error::invalid_state;
        return;
    }
    passphrase_size_ = configuration.passphrase.size();
    for (std::size_t index = 0; index < passphrase_size_; ++index) {
        passphrase_[index] = static_cast<std::byte>(
            static_cast<unsigned char>(
                configuration.passphrase[index]));
    }
    configuration_error_ = validate_configuration();
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
Error CryptoSession::start_peer_authentication(
    const peer_authentication::Exchange& exchange) noexcept
{
    bool schedule_attached = shared_schedule_ != nullptr;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (ag1_r6::schedule_guard_mutant.load(std::memory_order_acquire)
        == ag1_r6::ScheduleGuardMutant::start_ignores_schedule)
        schedule_attached = false;
    ag1_r6::start_refused_by_schedule_guard.store(
        schedule_attached, std::memory_order_release);
#endif
    const bool group_bound = peer_auth_group_bound_
        || ((exchange.agreed_flags() & peer_authentication::flag_group_bound)
            != 0U);
    const std::uint32_t minimum_refresh = group_bound
        ? effective_group_bound_peer_auth_minimum_refresh_rate()
        : effective_peer_auth_minimum_refresh_rate();
    const std::uint32_t maximum_refresh = group_bound
        ? maximum_group_bound_peer_auth_key_refresh_rate
        : maximum_key_refresh_rate;
    if (!exchange.ready_for_key_exchange()
        || configuration_error_ != Error::none
        || refresh_rate_packets_ < minimum_refresh
        || refresh_rate_packets_ > maximum_refresh
        || exchange.passwordless() != peer_authentication_passwordless_
        || (!peer_authentication_passwordless_ && passphrase_size_ == 0U)
        || peer_authentication_ || session_authentication_
        || configured_mode_ != CryptoMode::aes_gcm || !aes_gcm_enabled_
        || negotiation_context_ != CryptoNegotiationContext::caller_listener
        || schedule_attached || sender_state_ != CryptoState::unsecured
        || receiver_state_ != CryptoState::unsecured)
        return Error::invalid_state;
    const auto transmit = exchange.wrapping_key(exchange.is_caller());
    const auto receive = exchange.wrapping_key(!exchange.is_caller());
    const auto root = exchange.session_key();
    const auto caller_control = exchange.control_key(true);
    const auto listener_control = exchange.control_key(false);
    if (!valid_aes_key_size(transmit.size())
        || transmit.size() != receive.size() || root.size() != 32U
        || (exchange.acp1_controls_enabled()
            && (caller_control.size() != 32U || listener_control.size() != 32U))
        || (!exchange.acp1_controls_enabled()
            && (!caller_control.empty() || !listener_control.empty())))
        return Error::invalid_state;
    auto authentication = std::unique_ptr<SessionAuthentication>(
        new (std::nothrow) SessionAuthentication(provider_));
    if (!authentication)
        return Error::cryptographic_failure;
    const auto imported = authentication->import_peer_key(exchange.is_caller(),
        std::span<const std::byte, 32>(root.data(), 32), exchange.is_ag1(),
        caller_control, listener_control);
    if (imported != Error::none)
        return imported;
    // Salt is IV material only in this profile, never input to a runtime PBKDF.
    std::copy(transmit.begin(), transmit.end(), kek_cache_[0].key.begin());
    std::copy(receive.begin(), receive.end(), kek_cache_[1].key.begin());
    kek_cache_[0].length = kek_cache_[1].length = transmit.size();
    configured_key_length_ = transmit.size();
    effective_mode_ = CryptoMode::aes_gcm;
    peer_authentication_ = true;
    peer_auth_group_bound_ = group_bound;
    provider_.secure_erase(passphrase_);
    passphrase_size_ = 0;
    session_authentication_ = std::move(authentication);
    const auto result = prepare_bidirectional_sender(configured_key_length_);
    if (result != Error::none) {
        session_authentication_.reset();
        for (auto& cache : kek_cache_) {
            provider_.secure_erase(cache.key);
            cache.length = 0;
        }
        erase_slot(transmit_even_);
        erase_slot(transmit_odd_);
        peer_authentication_ = false;
        configuration_error_ = result; // terminal; never fall back to PBKDF
    }
    return result;
}

Error CryptoSession::anchor_group_bound_pre_ack(
    std::uint64_t initial_position) noexcept
{
    if (!enabled() || !authenticated_data_enabled()
        || shared_schedule_ != nullptr || configuration_error_ != Error::none
        || prepared_sequence_position_known_ || packets_on_active_key_ != 0U
        || rotation_prepared_ || unacknowledged_sending_
        || refresh_rate_packets_
            < effective_group_bound_peer_auth_minimum_refresh_rate()
        || refresh_rate_packets_
            > maximum_group_bound_peer_auth_key_refresh_rate) {
        return Error::invalid_state;
    }
    peer_auth_group_bound_ = true;
    pre_ack_deferral_active_ = true;
    prepared_sequence_position_known_ = true;
    prepared_sequence_position_ = initial_position;
    prepared_packet_sent_ = false;
    packets_on_active_key_ = 0U;
    return Error::none;
}

Error CryptoSession::complete_group_bound_pre_ack() noexcept
{
    if (!pre_ack_deferral_active_) {
        return Error::none;
    }
    if (packets_on_active_key_ >= pre_ack_ceiling()) {
        return Error::cryptographic_failure;
    }
    pre_ack_deferral_active_ = false;
    return prepare_rotation();
}

std::uint64_t CryptoSession::pre_ack_ceiling() const noexcept
{
    return std::min<std::uint64_t>(
        refresh_overrun_limit(), maximum_group_bound_pre_ack_positions);
}
#endif

Error CryptoSession::start_session_authentication(
    bool caller, std::uint8_t version) noexcept
{
    if (session_authentication_ != nullptr || !enabled()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        || peer_authentication_ || peer_authentication_passwordless_
#endif
    )
        return Error::invalid_state;
    auto candidate = std::unique_ptr<SessionAuthentication>(
        new (std::nothrow) SessionAuthentication(provider_));
    if (!candidate)
        return Error::cryptographic_failure;
    const auto result = candidate->start(caller, version);
    if (result == Error::none)
        session_authentication_ = std::move(candidate);
    return result;
}

Error CryptoSession::establish_session_authentication(
    const SessionAuthenticationParameters& peer, std::uint32_t local_socket_id,
    std::uint32_t peer_socket_id, std::uint32_t local_cookie,
    std::uint32_t peer_cookie,
    std::span<const std::byte> group_context) noexcept
{
    if (!session_authentication_)
        return Error::invalid_state;
    return session_authentication_->establish(
        std::span {passphrase_}.first(passphrase_size_), peer, local_socket_id,
        peer_socket_id, local_cookie, peer_cookie, group_context);
}

Error CryptoSession::establish_and_verify_session_authentication(
    const SessionAuthenticationParameters& peer,
    std::span<const std::byte> initial_material, std::uint32_t local_socket_id,
    std::uint32_t peer_socket_id, std::uint32_t local_cookie,
    std::uint32_t peer_cookie, std::span<const std::byte> group_context,
    std::span<const std::byte> transcript) noexcept
{
    if (!session_authentication_)
        return Error::invalid_state;
    return session_authentication_->establish_and_verify(
        std::span {passphrase_}.first(passphrase_size_), peer, initial_material,
        local_socket_id, peer_socket_id, local_cookie, peer_cookie,
        group_context, transcript);
}

SharedTransmitKeySchedule::SharedTransmitKeySchedule(
    Configuration configuration, CryptoProvider& provider) noexcept
    : provider_(provider)
    , configuration_(configuration)
    , frontier_sequence_(configuration.origin)
{
    // Keep the generation period inside the IV budget and the announcement
    // window strictly inside the period, as CryptoSession does.
    configuration_.refresh_rate_packets = std::clamp<std::uint64_t>(
        configuration_.refresh_rate_packets, 2U, effective_key_refresh_cap);
    configuration_.preannouncement_packets =
        std::min<std::uint64_t>(configuration_.preannouncement_packets,
            (configuration_.refresh_rate_packets - 1U) / 2U);
    announcement_threshold_ = configuration_.refresh_rate_packets
        - configuration_.preannouncement_packets;
    refresh_is_power_of_two_ = (configuration_.refresh_rate_packets
                                   & (configuration_.refresh_rate_packets - 1U))
        == 0U;
    if (refresh_is_power_of_two_) {
        refresh_mask_ = configuration_.refresh_rate_packets - 1U;
        std::uint64_t value = configuration_.refresh_rate_packets;
        unsigned shift = 0;
        while (value > 1U) {
            value >>= 1U;
            ++shift;
        }
        refresh_shift_ = shift;
    }
}

SharedTransmitKeySchedule::~SharedTransmitKeySchedule()
{
    for (auto& generation : generations_) {
        provider_.secure_erase(generation.key);
    }
    provider_.secure_erase(salt_);
}

Error SharedTransmitKeySchedule::initialize() noexcept
{
    ::robotweax::srt::compat::lks::NativeGuard lock(mutex_);
    if (initialized_) {
        return Error::none;
    }
    if (configuration_.key_length < minimum_aes_key_size
        || configuration_.key_length > maximum_aes_key_size
        || (configuration_.mode != CryptoMode::aes_ctr
            && configuration_.mode != CryptoMode::aes_gcm)) {
        return Error::invalid_state;
    }
    const Error salted = provider_.random_bytes(salt_);
    if (salted != Error::none) {
        return salted;
    }
    const Error generated = generate_locked(0U);
    if (generated != Error::none) {
        provider_.secure_erase(salt_);
        return generated;
    }
    initialized_ = true;
    return Error::none;
}

bool SharedTransmitKeySchedule::initialized() const noexcept
{
    ::robotweax::srt::compat::lks::NativeGuard lock(mutex_);
    return initialized_;
}

std::size_t SharedTransmitKeySchedule::key_length() const noexcept
{
    return configuration_.key_length;
}

CryptoMode SharedTransmitKeySchedule::mode() const noexcept
{
    return configuration_.mode;
}

std::uint64_t SharedTransmitKeySchedule::refresh_rate_packets() const noexcept
{
    return configuration_.refresh_rate_packets;
}

std::uint64_t
SharedTransmitKeySchedule::preannouncement_packets() const noexcept
{
    return configuration_.preannouncement_packets;
}

void SharedTransmitKeySchedule::copy_salt(
    std::span<std::byte, srt_salt_size> destination) const noexcept
{
    ::robotweax::srt::compat::lks::NativeGuard lock(mutex_);
    std::copy(salt_.begin(), salt_.end(), destination.begin());
}

std::uint64_t SharedTransmitKeySchedule::position_of(
    SequenceNumber sequence) noexcept
{
    ::robotweax::srt::compat::lks::NativeGuard lock(mutex_);
    const std::int64_t distance = sequence.distance_from(frontier_sequence_);
    if (distance > 0) {
        frontier_position_ += static_cast<std::uint64_t>(distance);
        frontier_sequence_ = sequence;
        return frontier_position_;
    }
    const auto behind = static_cast<std::uint64_t>(-distance);
    return behind > frontier_position_ ? 0U : frontier_position_ - behind;
}

std::uint64_t SharedTransmitKeySchedule::frontier_position() const noexcept
{
    ::robotweax::srt::compat::lks::NativeGuard lock(mutex_);
    return frontier_position_;
}

Error SharedTransmitKeySchedule::advance_unused(
    SequenceNumber first, std::uint32_t packets) noexcept
{
    ::robotweax::srt::compat::lks::NativeGuard lock(mutex_);
    const auto distance = first.distance_from(frontier_sequence_);
    if (!initialized_ || packets == 0U || packets >= SequenceNumber::half_range
        || distance < 0) {
        return Error::invalid_state;
    }
    const auto advance = static_cast<std::uint64_t>(distance) + packets;
    if (advance
        > std::numeric_limits<std::uint64_t>::max() - frontier_position_) {
        return Error::invalid_state;
    }
    const auto position = frontier_position_ + advance;
    const auto generation = generation_at(position);
    const auto& slot = generations_[generation % retained_generations];
    if (!slot.valid || slot.index != generation) {
        // No packet in this range was emitted. Only its next live key is
        // needed, so work stays bounded even across many unused rotations.
        const Error generated = generate_locked(generation);
        if (generated != Error::none) {
            return generated;
        }
    }
    frontier_position_ = position;
    frontier_sequence_ = first.advanced(packets);
    return Error::none;
}

Error SharedTransmitKeySchedule::generate_locked(
    std::uint64_t generation) noexcept
{
    std::array<std::byte, maximum_aes_key_size> key {};
    const Error result = provider_.random_bytes(
        std::span {key}.first(configuration_.key_length));
    if (result != Error::none) {
        provider_.secure_erase(key);
        return result;
    }
    auto& slot = generations_[generation % retained_generations];
    provider_.secure_erase(slot.key);
    slot.key = key;
    provider_.secure_erase(key);
    slot.index = generation;
    slot.valid = true;
    newest_generation_ = std::max(newest_generation_, generation);
    return Error::none;
}

Error SharedTransmitKeySchedule::key_for(
    std::uint64_t generation, std::span<std::byte> destination) noexcept
{
    ::robotweax::srt::compat::lks::NativeGuard lock(mutex_);
    if (!initialized_ || destination.size() < configuration_.key_length) {
        return Error::invalid_state;
    }
    auto& slot = generations_[generation % retained_generations];
    if (!slot.valid || slot.index != generation) {
        // Only the next generation may be created on demand; anything
        // older fell out of the retained window and anything further ahead
        // would let a corrupt sequence consume key material.
        if (generation > newest_generation_ + 1U
            || (generation + retained_generations <= newest_generation_)) {
            return Error::invalid_state;
        }
        const Error generated = generate_locked(generation);
        if (generated != Error::none) {
            return generated;
        }
    }
    std::copy_n(
        slot.key.begin(), configuration_.key_length, destination.begin());
    return Error::none;
}

CryptoSession::~CryptoSession()
{
    erase_slot(transmit_even_);
    erase_slot(transmit_odd_);
    erase_slot(receive_even_);
    erase_slot(receive_odd_);
    erase_receive_history(receive_even_history_);
    erase_receive_history(receive_odd_history_);
    for (auto& retired : retired_transmit_keys_) {
        provider_.secure_erase(retired.key);
        retired.length = 0;
    }
    provider_.secure_erase(passphrase_);
    for (auto& cache : kek_cache_) {
        provider_.secure_erase(cache.key);
        provider_.secure_erase(cache.salt);
        cache.length = 0;
    }
    provider_.secure_erase(pending_key_material_.bytes);
    provider_.secure_erase(key_material_response_.bytes);
    for (auto& material : received_key_material_history_) {
        provider_.secure_erase(material.bytes);
        material.size = 0;
    }
    for (auto& material : acknowledged_key_material_history_) {
        provider_.secure_erase(material.bytes);
        material.size = 0;
    }
}

Error CryptoSession::validate_configuration() const noexcept
{
    if ((configured_mode_ != CryptoMode::automatic
            && crypto_suite_for_mode(configured_mode_) == nullptr)
        || (negotiation_context_ != CryptoNegotiationContext::caller_listener
            && negotiation_context_ != CryptoNegotiationContext::rendezvous)) {
        return Error::invalid_state;
    }
    const bool passwordless_peer_auth =
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        peer_authentication_passwordless_;
#else
        false;
#endif
    const bool group_bound_peer_auth =
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        peer_auth_group_bound_;
#else
        false;
#endif
    if (passphrase_size_ == 0U && !passwordless_peer_auth) {
        return group_bound_peer_auth ? Error::invalid_state : Error::none;
    }
    if ((passwordless_peer_auth || group_bound_peer_auth)
        && (configured_mode_ != CryptoMode::aes_gcm || shared_handshake_key_)) {
        return Error::invalid_state;
    }
    if (passwordless_peer_auth && passphrase_size_ != 0U) {
        return Error::invalid_state;
    }
    if (configured_mode_ == CryptoMode::aes_gcm
        && (!aes_gcm_enabled_ || !provider_.supports_aes_gcm())) {
        return Error::unsupported;
    }
    // One key and salt in both directions repeat the IV for equal sequence
    // numbers. A repeated AES-GCM nonce forfeits authenticity.
    if (shared_handshake_key_ && configured_mode_ == CryptoMode::aes_gcm) {
        return Error::unsupported;
    }
    const std::uint32_t minimum_refresh =
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        group_bound_peer_auth
        ? effective_group_bound_peer_auth_minimum_refresh_rate()
        : passwordless_peer_auth ? effective_peer_auth_minimum_refresh_rate()
                                 :
#endif
                                 3U;
    const std::uint32_t maximum_refresh =
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        group_bound_peer_auth ? maximum_group_bound_peer_auth_key_refresh_rate :
#endif
                              maximum_key_refresh_rate;
    if ((!passwordless_peer_auth
            && (passphrase_size_ < minimum_passphrase_size
                || passphrase_size_ > maximum_passphrase_size))
        || !valid_aes_key_size(configured_key_length_)
        || refresh_rate_packets_ < minimum_refresh
        || refresh_rate_packets_ > maximum_refresh
        || preannouncement_packets_ == 0U
        || preannouncement_packets_ > (refresh_rate_packets_ - 1U) / 2U) {
        return Error::invalid_state;
    }
    return Error::none;
}

CryptoSession::KeySlot* CryptoSession::transmit_slot(
    EncryptionKey key) noexcept
{
    if (key == EncryptionKey::even) return &transmit_even_;
    if (key == EncryptionKey::odd) return &transmit_odd_;
    return nullptr;
}

const CryptoSession::KeySlot* CryptoSession::transmit_slot(
    EncryptionKey key) const noexcept
{
    if (key == EncryptionKey::even) return &transmit_even_;
    if (key == EncryptionKey::odd) return &transmit_odd_;
    return nullptr;
}

CryptoSession::KeySlot* CryptoSession::receive_slot(
    EncryptionKey key) noexcept
{
    if (key == EncryptionKey::even) return &receive_even_;
    if (key == EncryptionKey::odd) return &receive_odd_;
    return nullptr;
}

CryptoSession::ReceiveKeyHistory* CryptoSession::receive_history(
    EncryptionKey key) noexcept
{
    if (key == EncryptionKey::even) {
        return &receive_even_history_;
    }
    if (key == EncryptionKey::odd) {
        return &receive_odd_history_;
    }
    return nullptr;
}

bool CryptoSession::history_contains(
    const KeyMaterialHistory& history,
    std::size_t history_size,
    std::span<const std::byte> material) const noexcept
{
    for (std::size_t index = 0; index < history_size; ++index) {
        if (constant_time_equal(history[index].view(), material)) {
            return true;
        }
    }
    return false;
}

void CryptoSession::copy_key_material(
    KeyMaterialBuffer& destination,
    std::span<const std::byte> material) noexcept
{
    provider_.secure_erase(destination.bytes);
    std::copy(material.begin(), material.end(),
        destination.bytes.begin());
    destination.size = material.size();
}

void CryptoSession::remember_key_material(
    KeyMaterialHistory& history,
    std::size_t& history_size,
    std::span<const std::byte> material) noexcept
{
    const std::size_t last =
        std::min(history_size, history.size() - 1U);
    for (std::size_t index = last; index > 0U; --index) {
        history[index] = history[index - 1U];
    }
    copy_key_material(history[0], material);
    history_size = std::min(history_size + 1U, history.size());
}

void CryptoSession::erase_slot(KeySlot& slot) noexcept
{
    slot.received_payload = false;
    slot.failed_gcm_opens = 0;
    slot.ctr_cipher.reset();
    slot.authenticated_cipher.reset();
    provider_.secure_erase(slot.key);
    provider_.secure_erase(slot.salt);
    slot.key_length = 0;
    slot.mode = CryptoMode::automatic;
}

void CryptoSession::compact_receive_history(ReceiveKeyHistory& history) noexcept
{
    std::size_t write = 0;
    for (std::size_t read = 0; read < history.size; ++read) {
        if (!history.generations[read].slot.ready()) {
            erase_slot(history.generations[read].slot);
            history.generations[read] = {};
            continue;
        }
        if (write != read) {
            history.generations[write] = std::move(history.generations[read]);
            erase_slot(history.generations[read].slot);
            history.generations[read] = {};
        }
        ++write;
    }
    history.size = write;
}

Error CryptoSession::compute_receive_key_tombstone(
    std::span<const std::byte> key,
    std::span<const std::byte, srt_salt_size> salt,
    ReceiveKeyTombstone& digest) noexcept
{
    if (!valid_aes_key_size(key.size())) {
        return Error::invalid_key_material;
    }
    std::array<std::byte, maximum_aes_key_size + srt_salt_size> input {};
    std::copy(key.begin(), key.end(), input.begin());
    std::copy(salt.begin(), salt.end(), input.begin() + key.size());
    const auto view = std::span {input}.first(key.size() + srt_salt_size);
    Error result = Error::unsupported;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    result = provider_.sha256(view, digest);
    if (result == Error::unsupported) {
        result = default_crypto_provider().sha256(view, digest);
    }
#else
    static constexpr std::array<std::byte, 32> tombstone_domain_key {
        std::byte {'r'},
        std::byte {'w'},
        std::byte {'x'},
        std::byte {'-'},
        std::byte {'r'},
        std::byte {'x'},
        std::byte {'-'},
        std::byte {'k'},
        std::byte {'e'},
        std::byte {'y'},
        std::byte {'-'},
        std::byte {'e'},
        std::byte {'x'},
        std::byte {'h'},
        std::byte {'a'},
        std::byte {'u'},
        std::byte {'s'},
        std::byte {'t'},
        std::byte {'e'},
        std::byte {'d'},
        std::byte {'-'},
        std::byte {'v'},
        std::byte {'1'},
        std::byte {0},
        std::byte {0},
        std::byte {0},
        std::byte {0},
        std::byte {0},
        std::byte {0},
        std::byte {0},
        std::byte {0},
        std::byte {0},
    };
    result = provider_.hmac_sha256(tombstone_domain_key, view, digest);
    if (result == Error::unsupported) {
        result = default_crypto_provider().hmac_sha256(
            tombstone_domain_key, view, digest);
    }
#endif
    provider_.secure_erase(input);
    return result;
}

bool CryptoSession::is_exhausted_receive_key(std::span<const std::byte> key,
    std::span<const std::byte, srt_salt_size> salt) noexcept
{
    if (exhausted_receive_key_digest_count_ == 0U) {
        return false;
    }
    if (exhausted_receive_key_digests_ == nullptr) {
        return true;
    }
    ReceiveKeyTombstone digest {};
    if (compute_receive_key_tombstone(key, salt, digest) != Error::none) {
        return true; // fail closed if digest computation fails
    }
    for (std::size_t index = 0; index < exhausted_receive_key_digest_count_;
        ++index) {
        if (constant_time_equal(
                digest, (*exhausted_receive_key_digests_)[index])) {
            return true;
        }
    }
    return false;
}

bool CryptoSession::record_exhausted_receive_key(const KeySlot& slot) noexcept
{
    if (!valid_aes_key_size(slot.key_length)) {
        return false;
    }
    ReceiveKeyTombstone digest {};
    if (compute_receive_key_tombstone(
            std::span {slot.key}.first(slot.key_length), slot.salt, digest)
        != Error::none) {
        return false;
    }
    if (exhausted_receive_key_digests_ != nullptr) {
        for (std::size_t index = 0; index < exhausted_receive_key_digest_count_;
            ++index) {
            if (constant_time_equal(
                    digest, (*exhausted_receive_key_digests_)[index])) {
                return true;
            }
        }
    }
    if (exhausted_receive_key_digest_count_
        >= maximum_exhausted_receive_key_digests) {
        return false;
    }
    if (exhausted_receive_key_digests_ == nullptr) {
        exhausted_receive_key_digests_.reset(
            new (std::nothrow) ReceiveKeyTombstoneTable {});
        if (exhausted_receive_key_digests_ == nullptr) {
            return false;
        }
    }
    (*exhausted_receive_key_digests_)[exhausted_receive_key_digest_count_++] =
        digest;
    return true;
}

std::uint64_t CryptoSession::receive_key_failed_gcm_opens(
    EncryptionKey key) const noexcept
{
    const KeySlot* slot = key == EncryptionKey::even ? &receive_even_
        : key == EncryptionKey::odd                  ? &receive_odd_
                                                     : nullptr;
    return slot != nullptr && slot->ready() ? slot->failed_gcm_opens : 0U;
}

void CryptoSession::erase_receive_history(
    ReceiveKeyHistory& history) noexcept
{
    for (auto& generation : history.generations) {
        erase_slot(generation.slot);
        generation.accepted = {};
        generation.sequence_ceiling_known = false;
        generation.sequence_ceiling_position = 0;
        generation.lifetime_anchor_known = false;
        generation.lifetime_anchor_position = 0;
        generation.install_batch = 0;
        generation.companion_batch_at_retirement = 0;
        generation.open_above_ceiling = false;
    }
    history.size = 0;
    history.discarded_sequence_ceiling_known = false;
    history.discarded_sequence_ceiling_position = 0;
    history.current_accepted = {};
    history.current_install_batch = 0;
}

void CryptoSession::remember_receive_key(ReceiveKeyHistory& history,
    KeySlot& slot, bool open_above_ceiling,
    std::uint64_t companion_batch) noexcept
{
    const std::size_t last =
        std::min(history.size, history.generations.size() - 1U);
    if (history.size == history.generations.size()) {
        const auto& discarded = history.generations[last];
        if (discarded.sequence_ceiling_known) {
            history.discarded_sequence_ceiling_known = true;
            history.discarded_sequence_ceiling_position =
                discarded.sequence_ceiling_position;
        }
        erase_slot(history.generations[last].slot);
    }
    for (std::size_t index = last; index > 0U; --index) {
        erase_slot(history.generations[index].slot);
        history.generations[index] =
            std::move(history.generations[index - 1U]);
        erase_slot(history.generations[index - 1U].slot);
    }

    auto& newest = history.generations[0];
    erase_slot(newest.slot);
    newest.slot = std::move(slot);
    erase_slot(slot);
    newest.accepted = history.current_accepted;
    history.current_accepted = {};
    newest.sequence_ceiling_known =
        newest.slot.ready() && highest_receive_sequence_known_;
    if (newest.sequence_ceiling_known) {
        newest.sequence_ceiling_position = highest_receive_position_;
    }
    newest.lifetime_anchor_known = newest.sequence_ceiling_known;
    newest.lifetime_anchor_position = newest.sequence_ceiling_position;
    newest.install_batch = history.current_install_batch;
    newest.companion_batch_at_retirement = companion_batch;
    newest.open_above_ceiling = open_above_ceiling;
    history.size =
        std::min(history.size + 1U, history.generations.size());
}

Error CryptoSession::derive_key_encryption_key(KeyEncryptionKeyUse use,
    std::span<const std::byte, pbkdf2_salt_size> salt,
    std::span<std::byte> destination, bool cache_result) noexcept
{
    auto& cache = kek_cache_[static_cast<std::size_t>(use)];
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_) {
        if (cache.length != destination.size()) {
            provider_.secure_erase(destination);
            return Error::invalid_key_material;
        }
        std::copy_n(cache.key.begin(), destination.size(), destination.begin());
        return Error::none;
    }
    if (peer_authentication_passwordless_) {
        provider_.secure_erase(destination);
        return Error::invalid_state;
    }
#endif
    // Under passphrase mode (never PEERAUTH), KEK is a deterministic function
    // of (passphrase, salt, key_length) independent of direction. Reuse either
    // cached entry to avoid a duplicate PBKDF2 on initial bidirectional KM.
    for (const auto& entry : kek_cache_) {
        if (entry.length == destination.size()
            && std::equal(salt.begin(), salt.end(), entry.salt.begin())) {
            std::copy_n(
                entry.key.begin(), destination.size(), destination.begin());
            if (cache_result && &entry != &cache) {
                cache_key_encryption_key(use, salt, destination);
            }
            return Error::none;
        }
    }
    const Error result = provider_.pbkdf2_hmac_sha1(
        std::span {passphrase_}.first(passphrase_size_), salt,
        srt_pbkdf2_iterations, destination);
    if (result != Error::none) {
        return result;
    }
    if (cache_result) {
        cache_key_encryption_key(use, salt, destination);
    }
    return Error::none;
}

void CryptoSession::cache_key_encryption_key(KeyEncryptionKeyUse use,
    std::span<const std::byte, pbkdf2_salt_size> salt,
    std::span<const std::byte> key) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_)
        return;
#endif
    auto& cache = kek_cache_[static_cast<std::size_t>(use)];
    provider_.secure_erase(cache.key);
    std::copy_n(key.begin(), key.size(), cache.key.begin());
    std::copy(salt.begin(), salt.end(), cache.salt.begin());
    cache.length = key.size();
}

Error CryptoSession::install_key(KeySlot& slot, std::span<const std::byte> key,
    std::span<const std::byte, srt_salt_size> salt, CryptoMode mode) noexcept
{
    if (!valid_aes_key_size(key.size())
        || crypto_suite_for_mode(mode) == nullptr) {
        return Error::invalid_key_material;
    }
    std::unique_ptr<PayloadCipher> ctr_cipher;
    std::unique_ptr<AuthenticatedPayloadCipher> authenticated_cipher;
    Error prepared = Error::none;
    if (mode == CryptoMode::aes_ctr) {
        prepared = provider_.make_aes_ctr_cipher(key, ctr_cipher);
    } else if (!provider_.supports_aes_gcm()) {
        prepared = Error::unsupported;
    } else {
        prepared = provider_.make_aes_gcm_cipher(key, authenticated_cipher);
    }
    const bool prepared_cipher_missing = mode == CryptoMode::aes_ctr
        ? ctr_cipher == nullptr
        : authenticated_cipher == nullptr;
    if (prepared != Error::none || prepared_cipher_missing) {
        return prepared == Error::none
            ? Error::cryptographic_failure : prepared;
    }
    erase_slot(slot);
    std::copy(key.begin(), key.end(), slot.key.begin());
    std::copy(salt.begin(), salt.end(), slot.salt.begin());
    slot.key_length = key.size();
    slot.mode = mode;
    slot.ctr_cipher = std::move(ctr_cipher);
    slot.authenticated_cipher = std::move(authenticated_cipher);
    return Error::none;
}

bool CryptoSession::is_retired_receive_key(EncryptionKey key_selection,
    std::span<const std::byte> key,
    std::span<const std::byte, srt_salt_size> salt,
    CryptoMode mode) const noexcept
{
    const ReceiveKeyHistory* history = key_selection == EncryptionKey::even
        ? &receive_even_history_
        : key_selection == EncryptionKey::odd ? &receive_odd_history_
                                              : nullptr;
    if (history == nullptr) {
        return false;
    }
    for (std::size_t index = 0; index < history->size; ++index) {
        const KeySlot& retired = history->generations[index].slot;
        if (retired.ready() && retired.mode == mode
            && constant_time_equal(
                key, std::span {retired.key}.first(retired.key_length))
            && constant_time_equal(salt, retired.salt)) {
            return true;
        }
    }
    return false;
}

Error CryptoSession::install_receive_key(EncryptionKey key_selection,
    std::span<const std::byte> key,
    std::span<const std::byte, srt_salt_size> salt, CryptoMode mode) noexcept
{
    if (receive_key_exhausted_ || is_exhausted_receive_key(key, salt)) {
        return Error::cryptographic_failure;
    }
    KeySlot* current = receive_slot(key_selection);
    ReceiveKeyHistory* history = receive_history(key_selection);
    if (current == nullptr || history == nullptr) {
        return Error::invalid_key_material;
    }
    if (current->ready() && current->mode == mode
        && constant_time_equal(
            key, std::span {current->key}.first(current->key_length))
        && constant_time_equal(salt, current->salt)) {
        return Error::none;
    }
    last_ctr_route_known_ = false;

    KeySlot replacement;
    const Error result = install_key(replacement, key, salt, mode);
    if (result != Error::none) {
        return result;
    }
    // A fresh companion key can authorize restoring a displaced generation.
    // Remove the restored key and all newer intervening generations from the
    // history: their ceilings would otherwise route its retransmissions to
    // the key that displaced it. Older legitimate generations stay available.
    std::size_t restored = history->size;
    for (std::size_t index = 0; index < history->size; ++index) {
        const auto& retired = history->generations[index].slot;
        if (retired.ready() && retired.mode == mode
            && constant_time_equal(
                key, std::span {retired.key}.first(retired.key_length))
            && constant_time_equal(salt, retired.salt)) {
            restored = index;
            break;
        }
    }
    std::uint64_t install_batch = receive_install_batch_;
    if (restored != history->size) {
        const std::uint64_t restored_failed_opens =
            history->generations[restored].slot.failed_gcm_opens;
        if (restored_failed_opens
            >= effective_maximum_gcm_failed_opens_per_key()) {
            if (!record_exhausted_receive_key(
                    history->generations[restored].slot)) {
                receive_key_exhausted_ = true;
            }
            erase_slot(history->generations[restored].slot);
            compact_receive_history(*history);
            erase_slot(replacement);
            return Error::cryptographic_failure;
        }
        // Preserve the lifetime failed-open counter verbatim across restoration
        // before erasing the history entry and moving replacement into current.
        replacement.failed_gcm_opens = restored_failed_opens;
        const std::size_t removed = restored + 1U;
        // The restored generation keeps the positions it already received
        // and its place in the generation order.
        history->current_accepted = history->generations[restored].accepted;
        install_batch = history->generations[restored].install_batch;
        for (std::size_t index = 0; index < removed; ++index) {
            erase_slot(history->generations[index].slot);
        }
        for (std::size_t index = removed; index < history->size; ++index) {
            history->generations[index - removed] =
                std::move(history->generations[index]);
            erase_slot(history->generations[index].slot);
        }
        history->size -= removed;
        erase_slot(*current);
    } else if (current->ready()) {
        // A rotation replaces a selector while the companion selector holds
        // the generation announced after the retiring one. Delayed packets of
        // the retiring generation may still arrive above the receive
        // frontier, so that frontier must not route them to the replacement.
        // Without such a companion, because it is older than the retiring
        // generation or is replaced by this same announcement (a fresh key
        // pair), the replacement is a re-key and the frontier closes the
        // retired generation as before.
        const EncryptionKey companion_selector =
            key_selection == EncryptionKey::even ? EncryptionKey::odd
                                                 : EncryptionKey::even;
        const KeySlot* companion = receive_slot(companion_selector);
        const ReceiveKeyHistory* companion_history =
            receive_history(companion_selector);
        const bool open_above_ceiling = companion != nullptr
            && companion_history != nullptr && companion->ready()
            && companion_history->current_install_batch
                >= history->current_install_batch
            && companion_history->current_install_batch != install_batch;
        remember_receive_key(*history, *current, open_above_ceiling,
            companion_history != nullptr
                ? companion_history->current_install_batch
                : 0U);
    } else {
        erase_slot(*current);
        history->current_accepted = {};
    }
    *current = std::move(replacement);
    erase_slot(replacement);
    history->current_install_batch = install_batch;
    return Error::none;
}

Error CryptoSession::clone_key(
    const KeySlot& source, KeySlot& destination) noexcept
{
    if (!source.ready()) {
        erase_slot(destination);
        return Error::none;
    }
    return install_key(destination,
        std::span {source.key}.first(source.key_length), source.salt,
        source.mode);
}

Error CryptoSession::clone_transmit_keys_to_receive() noexcept
{
    erase_receive_history(receive_even_history_);
    erase_receive_history(receive_odd_history_);
    highest_receive_position_ = 0;
    highest_receive_sequence_known_ = false;
    last_ctr_route_known_ = false;
    Error result = clone_key(transmit_even_, receive_even_);
    if (result != Error::none) return result;
    result = clone_key(transmit_odd_, receive_odd_);
    if (result != Error::none) return result;
    ++receive_install_batch_;
    receive_even_history_.current_install_batch = receive_install_batch_;
    receive_odd_history_.current_install_batch = receive_install_batch_;
    receiver_state_ = CryptoState::secured;
    return Error::none;
}

Error CryptoSession::clone_receive_keys_to_transmit() noexcept
{
    Error result = clone_key(receive_even_, transmit_even_);
    if (result != Error::none)
        return result;
    result = clone_key(receive_odd_, transmit_odd_);
    if (result != Error::none)
        return result;
    active_sender_key_ =
        transmit_even_.ready() ? EncryptionKey::even : EncryptionKey::odd;
    packets_on_active_key_ = 0;
    rotation_prepared_ = false;
    directional_key_pending_ = false;
    key_material_pending_ = false;
    pending_acknowledged_ = true;
    sender_state_ = CryptoState::secured;
    return Error::none;
}

Error CryptoSession::prepare_bidirectional_sender(
    std::size_t key_length) noexcept
{
    // Legacy peers can use the initial handshake key in either direction.
    // Retain it only for reception and announce fresh local transmit material
    // using ordinary runtime KMREQ/KMRSP before releasing any DATA.
    sender_state_ = CryptoState::securing;
    directional_key_pending_ = true;
    pending_acknowledged_ = false;
    rotation_prepared_ = false;
    packets_on_active_key_ = 0;
    active_sender_key_ = EncryptionKey::even;
    erase_slot(transmit_even_);
    erase_slot(transmit_odd_);
    if (shared_schedule_ != nullptr) {
        return prepare_shared_sender();
    }
    // Announce the key the way an ordinary refresh does: under the selector
    // the handshake key does not use, and with the handshake salt. Peers
    // that keep one key state per connection refuse a request for the
    // selector in use (gosrt 0.11.0) or adopt its salt for the handshake key
    // they keep sending with (zsiec/srtgo 0.4.0).
    const KeySlot* handshake = receive_even_.ready() ? &receive_even_
        : receive_odd_.ready()                       ? &receive_odd_
                                                     : nullptr;
    const EncryptionKey selector =
        handshake == &receive_odd_ ? EncryptionKey::even : EncryptionKey::odd;
    active_sender_key_ = selector;
    std::array<std::byte, srt_salt_size> salt {};
    std::array<std::byte, maximum_aes_key_size> key {};
    Error result = provider_.random_bytes(std::span {key}.first(key_length));
    if (result == Error::none && handshake == nullptr) {
        result = provider_.random_bytes(salt);
    } else if (result == Error::none) {
        salt = handshake->salt;
    }
    if (result == Error::none) {
        result = install_key(*transmit_slot(selector),
            std::span {key}.first(key_length), salt, effective_mode_);
    }
    provider_.secure_erase(key);
    provider_.secure_erase(salt);
    if (result == Error::none) {
        result = build_sender_key_material(selector);
    }
    return result;
}

Error CryptoSession::install_shared_generation(
    std::uint64_t generation) noexcept
{
    const EncryptionKey selector =
        SharedTransmitKeySchedule::selector_of(generation);
    KeySlot* slot = transmit_slot(selector);
    const std::size_t index = selector == EncryptionKey::even ? 0U : 1U;
    if (slot == nullptr) {
        return Error::invalid_state;
    }
    if (shared_slot_known_[index]
        && shared_slot_generation_[index] == generation && slot->ready()) {
        return Error::none;
    }
    std::array<std::byte, maximum_aes_key_size> key {};
    std::array<std::byte, srt_salt_size> salt {};
    const std::size_t length = shared_schedule_->key_length();
    Error result =
        shared_schedule_->key_for(generation, std::span {key}.first(length));
    if (result == Error::none) {
        shared_schedule_->copy_salt(salt);
        if (slot->ready()) {
            auto& retired = retired_transmit_keys_[retired_transmit_cursor_];
            provider_.secure_erase(retired.key);
            retired.key = slot->key;
            retired.length = slot->key_length;
            retired_transmit_cursor_ =
                (retired_transmit_cursor_ + 1U) % retired_transmit_keys_.size();
        }
        result = install_key(*slot, std::span {key}.first(length), salt,
            shared_schedule_->mode());
    }
    provider_.secure_erase(key);
    provider_.secure_erase(salt);
    if (result == Error::none) {
        shared_slot_generation_[index] = generation;
        shared_slot_known_[index] = true;
    }
    return result;
}

Error CryptoSession::prepare_shared_sender() noexcept
{
    const std::uint64_t position = shared_schedule_->frontier_position();
    const std::uint64_t generation = shared_schedule_->generation_at(position);
    Error result = install_shared_generation(generation);
    if (result != Error::none) {
        return result;
    }
    active_sender_key_ = SharedTransmitKeySchedule::selector_of(generation);
    shared_prepared_selector_ = active_sender_key_;
    if (shared_schedule_->announcement_due(position)) {
        // Joining inside the pre-announcement window: announce both.
        result = install_shared_generation(generation + 1U);
        if (result != Error::none) {
            return result;
        }
        shared_announced_generation_ = generation + 1U;
        shared_announced_known_ = true;
        return build_sender_key_material(EncryptionKey::reserved);
    }
    shared_announced_generation_ = generation;
    shared_announced_known_ = true;
    return build_sender_key_material(active_sender_key_);
}

Error CryptoSession::attach_shared_transmit_schedule(
    std::shared_ptr<SharedTransmitKeySchedule> schedule) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool authenticated = peer_authentication_;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (ag1_r6::schedule_guard_mutant.load(std::memory_order_acquire)
        == ag1_r6::ScheduleGuardMutant::attach_ignores_peer_authentication)
        authenticated = false;
#endif
    if (authenticated)
        return Error::invalid_state;
#endif

    if (schedule == nullptr || !enabled() || shared_schedule_ != nullptr) {
        return Error::invalid_state;
    }
    if (!schedule->initialized()) {
        const Error initialized = schedule->initialize();
        if (initialized != Error::none) {
            return initialized;
        }
    }
    // One mode and key length for the whole group: the shared copy is
    // decrypted by every receiver with the same material.
    // key_length() is the directional transmit key drawn so far, which
    // follows the receiver's negotiated key length; a member whose receiver
    // negotiated another length than the group's cannot share its key.
    if (schedule->mode() != effective_mode_
        || schedule->key_length() != key_length()) {
        return Error::invalid_state;
    }
    // Only the directional transmit material that has not been announced
    // yet may be replaced; a session that already secured a key of its own
    // cannot switch keys underneath its receiver.
    if (!directional_key_pending_ || pending_acknowledged_) {
        return Error::invalid_state;
    }
    shared_schedule_ = std::move(schedule);
    shared_slot_known_ = {};
    shared_announced_known_ = false;
    return prepare_bidirectional_sender(shared_schedule_->key_length());
}

Error CryptoSession::ensure_shared_key(
    SequenceNumber sequence, KeySlot*& slot, EncryptionKey& selector) noexcept
{
    const std::uint64_t generation = shared_schedule_->generation_at(
        shared_schedule_->position_of(sequence));
    const Error installed = install_shared_generation(generation);
    if (installed != Error::none) {
        return installed;
    }
    selector = SharedTransmitKeySchedule::selector_of(generation);
    slot = transmit_slot(selector);
    return slot != nullptr && slot->ready() ? Error::none
                                            : Error::invalid_state;
}

Error CryptoSession::prepare_data_position(std::uint64_t position) noexcept
{
    if (!enabled() || shared_schedule_ == nullptr) {
        return Error::none;
    }
    const std::uint64_t generation = shared_schedule_->generation_at(position);
    const Error installed = install_shared_generation(generation);
    if (installed != Error::none) {
        return installed;
    }
    const EncryptionKey selector =
        SharedTransmitKeySchedule::selector_of(generation);
    KeySlot* const slot = transmit_slot(selector);
    if (slot == nullptr || !slot->ready()) {
        return Error::invalid_state;
    }
    shared_prepared_selector_ = selector;
    active_sender_key_ = selector;
    if (shared_schedule_->announcement_due(position)
        && (!shared_announced_known_
            || shared_announced_generation_ < generation + 1U)) {
        const Error next = install_shared_generation(generation + 1U);
        if (next != Error::none) {
            return next;
        }
        const Error built = build_sender_key_material(EncryptionKey::reserved);
        if (built != Error::none) {
            return built;
        }
        shared_announced_generation_ = generation + 1U;
        shared_announced_known_ = true;
        rotation_prepared_ = true;
        pending_acknowledged_ = false;
        if (sender_state_ == CryptoState::secured) {
            sender_state_ = CryptoState::securing;
        }
    }
    return Error::none;
}

Error CryptoSession::prepare_data_sequence(SequenceNumber sequence) noexcept
{
    if (!enabled() || shared_schedule_ == nullptr) {
        return Error::none;
    }
    return prepare_data_position(shared_schedule_->position_of(sequence));
}

EncryptionKey CryptoSession::sender_key_for(SequenceNumber sequence) noexcept
{
    if (!enabled()) {
        return EncryptionKey::none;
    }
    if (shared_schedule_ == nullptr) {
        return active_sender_key_;
    }
    return SharedTransmitKeySchedule::selector_of(
        shared_schedule_->generation_at(
            shared_schedule_->position_of(sequence)));
}

Error CryptoSession::generate_initial_sender_key(
    std::size_t key_length) noexcept
{
    std::array<std::byte, srt_salt_size> salt{};
    std::array<std::byte, maximum_aes_key_size> key{};
    Error result = provider_.random_bytes(salt);
    if (result == Error::none) {
        result = provider_.random_bytes(std::span {key}.first(key_length));
    }
    if (result == Error::none) {
        result = install_key(transmit_even_, std::span {key}.first(key_length),
            salt, effective_mode_);
    }
    provider_.secure_erase(key);
    provider_.secure_erase(salt);
    return result;
}

Error CryptoSession::start_initiator() noexcept
{
    if (configuration_error_ != Error::none) {
        if (configuration_error_ == Error::unsupported) {
            sender_state_ = CryptoState::bad_crypto_mode;
        }
        return configuration_error_;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_ || peer_authentication_passwordless_) {
        return Error::invalid_state;
    }
#endif
    if (!enabled()) {
        sender_state_ = CryptoState::unsecured;
        receiver_state_ = CryptoState::unsecured;
        return Error::none;
    }
    if (transmit_even_.ready() || transmit_odd_.ready()) {
        return Error::invalid_state;
    }
    effective_mode_ = configured_mode_ == CryptoMode::automatic
        ? CryptoMode::aes_ctr
        : configured_mode_;
    Error result = generate_initial_sender_key(configured_key_length_);
    if (result == Error::none) {
        active_sender_key_ = EncryptionKey::even;
        result = build_sender_key_material(EncryptionKey::even);
    }
    if (result != Error::none) {
        sender_state_ = result == Error::unsupported
            ? CryptoState::bad_crypto_mode
            : CryptoState::no_secret;
        return result;
    }
    sender_state_ = CryptoState::securing;
    pending_acknowledged_ = false;
    return Error::none;
}

Error CryptoSession::build_sender_key_material(
    EncryptionKey keys) noexcept
{
    const KeySlot* primary = nullptr;
    std::array<std::byte, maximum_aes_key_size * 2U> plaintext{};
    std::size_t plaintext_size = 0;
    if (keys == EncryptionKey::reserved) {
        if (!transmit_even_.ready() || !transmit_odd_.ready()
            || transmit_even_.key_length != transmit_odd_.key_length
            || transmit_even_.mode != transmit_odd_.mode
            || transmit_even_.salt != transmit_odd_.salt) {
            return Error::invalid_state;
        }
        primary = &transmit_even_;
        std::copy_n(transmit_even_.key.begin(),
            transmit_even_.key_length, plaintext.begin());
        std::copy_n(transmit_odd_.key.begin(),
            transmit_odd_.key_length,
            plaintext.begin() + transmit_even_.key_length);
        plaintext_size = transmit_even_.key_length
            + transmit_odd_.key_length;
    } else {
        primary = transmit_slot(keys);
        if (primary == nullptr || !primary->ready()) {
            return Error::invalid_state;
        }
        std::copy_n(primary->key.begin(), primary->key_length,
            plaintext.begin());
        plaintext_size = primary->key_length;
    }

    const CryptoSuite* suite = crypto_suite_for_mode(primary->mode);
    if (suite == nullptr) {
        return Error::invalid_state;
    }

    std::array<std::byte, maximum_aes_key_size> kek{};
    const auto pbkdf_salt = std::span {primary->salt}.last<pbkdf2_salt_size>();
    Error result = derive_key_encryption_key(KeyEncryptionKeyUse::transmit,
        pbkdf_salt, std::span {kek}.first(primary->key_length));
    std::array<std::byte, maximum_wrapped_key_size> wrapped{};
    std::size_t wrapped_size = 0;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (result == Error::none && peer_authentication_) {
        if (tx_kek_wraps_ >= maximum_peer_auth_kek_wraps_per_direction) {
            result = Error::cryptographic_failure;
        } else {
            ++tx_kek_wraps_;
        }
    }
#endif
    if (result == Error::none) {
        result = provider_.wrap_key(
            std::span{kek}.first(primary->key_length),
            std::span{plaintext}.first(plaintext_size),
            wrapped, wrapped_size);
    }
    if (result == Error::none) {
        const KeyMaterialView view {
            .keys = keys,
            .cipher = suite->cipher,
            .authentication = suite->authentication,
            .salt = primary->salt,
            .key_length = primary->key_length,
            .wrapped_keys = std::span {wrapped}.first(wrapped_size),
        };
        const auto encoded = encode_key_material(
            view, pending_key_material_.bytes);
        result = encoded.error;
        pending_key_material_.size =
            encoded ? encoded.bytes_written : 0U;
        key_material_pending_ = static_cast<bool>(encoded);
        ++key_material_revision_;
    }
    provider_.secure_erase(kek);
    provider_.secure_erase(plaintext);
    provider_.secure_erase(wrapped);
    return result;
}

bool CryptoSession::needs_receive_key_derivation(
    std::span<const std::byte> request) const noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_)
        return false;
#endif
    if (history_contains(received_key_material_history_,
            received_key_material_history_size_, request)) {
        return false;
    }
    const auto decoded = decode_key_material(request);
    if (!decoded) {
        return false;
    }
    const auto salt = decoded.key_material.salt.last<pbkdf2_salt_size>();
    for (const auto& cache : kek_cache_) {
        if (cache.length == decoded.key_material.key_length
            && std::equal(salt.begin(), salt.end(), cache.salt.begin())) {
            return false;
        }
    }
    return true;
}

Error CryptoSession::accept_key_material(
    std::span<const std::byte> request,
    bool clone_for_bidirectional_sender) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_ && clone_for_bidirectional_sender)
        return Error::invalid_state;
#endif

    const bool preserve_secured_state =
        receiver_state_ == CryptoState::secured
        || receiver_state_ == CryptoState::securing;
    const auto reject = [&](Error error,
                            CryptoState state) noexcept {
        if (!preserve_secured_state) {
            receiver_state_ = state;
        }
        return error;
    };
    if (configuration_error_ != Error::none) {
        return reject(configuration_error_,
            configuration_error_ == Error::unsupported
                ? CryptoState::bad_crypto_mode
                : CryptoState::no_secret);
    }
    if (!enabled()) {
        receiver_state_ = CryptoState::no_secret;
        return Error::cryptographic_failure;
    }
    if (receive_key_exhausted_) {
        return reject(Error::cryptographic_failure, CryptoState::bad_secret);
    }
    if (history_contains(received_key_material_history_,
            received_key_material_history_size_, request)) {
        copy_key_material(key_material_response_, request);
        return Error::none;
    }
    const auto decoded = decode_key_material(request);
    if (!decoded) {
        return reject(
            decoded.error, CryptoState::bad_crypto_mode);
    }
    const auto& material = decoded.key_material;
    const CryptoSuite* suite =
        crypto_suite_for_key_material(material.cipher, material.authentication);
    const CryptoModeSelection selection = suite == nullptr
        ? CryptoModeSelection {}
        : negotiate_crypto_mode(
              negotiation_context_, suite->mode, configured_mode_);
    if (!selection
        || (effective_mode_ != CryptoMode::automatic
            && effective_mode_ != selection.effective_mode)
        || (selection.effective_mode == CryptoMode::aes_gcm
            && (!aes_gcm_enabled_ || !provider_.supports_aes_gcm()
                || shared_handshake_key_))) {
        return reject(Error::unsupported, CryptoState::bad_crypto_mode);
    }
    std::array<std::byte, maximum_aes_key_size> kek{};
    const auto pbkdf_salt = material.salt.last<pbkdf2_salt_size>();
    Error result = derive_key_encryption_key(KeyEncryptionKeyUse::receive,
        pbkdf_salt, std::span {kek}.first(material.key_length), false);
    std::array<std::byte, maximum_aes_key_size * 2U> plaintext{};
    std::size_t plaintext_size = 0;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (result == Error::none && peer_authentication_) {
        if (rx_kek_unwraps_ >= maximum_peer_auth_kek_wraps_per_direction) {
            provider_.secure_erase(kek);
            provider_.secure_erase(plaintext);
            return reject(
                Error::cryptographic_failure, CryptoState::bad_secret);
        }
        ++rx_kek_unwraps_;
    }
#endif
    if (result == Error::none) {
        result = provider_.unwrap_key(
            std::span{kek}.first(material.key_length),
            material.wrapped_keys, plaintext, plaintext_size);
    }
    if (result != Error::none
        || plaintext_size
            != material.key_count() * material.key_length) {
        provider_.secure_erase(kek);
        provider_.secure_erase(plaintext);
        return reject(Error::cryptographic_failure,
            CryptoState::bad_secret);
    }
    std::array<std::byte, srt_salt_size> salt {};
    std::copy(material.salt.begin(), material.salt.end(), salt.begin());
    // Wrapped key bytes authenticate neither the complete salt nor the
    // selector. A known key must retain its original receive identity across
    // current slots and both bounded histories.
    const auto changes_identity = [&](EncryptionKey selector,
                                      std::span<const std::byte> key) {
        const auto conflicts = [&](EncryptionKey known_selector,
                                   const KeySlot& known) {
            return known.ready()
                && constant_time_equal(
                    key, std::span {known.key}.first(known.key_length))
                && (selector != known_selector
                    || known.mode != selection.effective_mode
                    || !constant_time_equal(salt, known.salt));
        };
        if (conflicts(EncryptionKey::even, receive_even_)
            || conflicts(EncryptionKey::odd, receive_odd_)) {
            return true;
        }
        for (const auto known_selector :
            {EncryptionKey::even, EncryptionKey::odd}) {
            const auto* history = receive_history(known_selector);
            if (history == nullptr) {
                return true;
            }
            for (std::size_t index = 0; index < history->size; ++index) {
                if (conflicts(
                        known_selector, history->generations[index].slot)) {
                    return true;
                }
            }
        }
        return false;
    };
    const bool replays_even = (material.keys == EncryptionKey::even
                                  || material.keys == EncryptionKey::reserved)
        && is_retired_receive_key(EncryptionKey::even,
            std::span {plaintext}.first(material.key_length), salt,
            selection.effective_mode);
    const bool replays_odd = (material.keys == EncryptionKey::odd
                                 || material.keys == EncryptionKey::reserved)
        && is_retired_receive_key(EncryptionKey::odd,
            std::span {plaintext}.subspan(
                material.keys == EncryptionKey::reserved ? material.key_length
                                                         : 0U,
                material.key_length),
            salt, selection.effective_mode);
    const auto matches_current = [&](EncryptionKey selector,
                                     std::span<const std::byte> key) {
        const KeySlot* current = receive_slot(selector);
        return current != nullptr && current->ready()
            && current->mode == selection.effective_mode
            && constant_time_equal(
                key, std::span {current->key}.first(current->key_length))
            && constant_time_equal(salt, current->salt);
    };
    const bool has_even = material.keys == EncryptionKey::even
        || material.keys == EncryptionKey::reserved;
    const bool has_odd = material.keys == EncryptionKey::odd
        || material.keys == EncryptionKey::reserved;
    const auto even_key = std::span {plaintext}.first(material.key_length);
    const auto odd_key = std::span {plaintext}.subspan(
        material.keys == EncryptionKey::reserved ? material.key_length : 0U,
        material.key_length);
    const auto reflects_transmit_key = [&](std::span<const std::byte> key) {
        for (const auto* local : {&transmit_even_, &transmit_odd_}) {
            if (local->ready()
                && constant_time_equal(
                    key, std::span {local->key}.first(local->key_length)))
                return true;
        }
        for (const auto& retired : retired_transmit_keys_) {
            if (constant_time_equal(
                    key, std::span {retired.key}.first(retired.length)))
                return true;
        }
        return false;
    };
    // With a shared handshake key the peer legitimately re-announces the key
    // both ends already hold when it adds its successor.
    const auto shared_current = [&](EncryptionKey selector,
                                    std::span<const std::byte> key) {
        return shared_handshake_key_ && matches_current(selector, key);
    };
    if ((has_even && reflects_transmit_key(even_key)
            && !shared_current(EncryptionKey::even, even_key))
        || (has_odd && reflects_transmit_key(odd_key)
            && !shared_current(EncryptionKey::odd, odd_key))
        || (has_even && changes_identity(EncryptionKey::even, even_key))
        || (has_odd && changes_identity(EncryptionKey::odd, odd_key))
        || (has_even && has_odd && constant_time_equal(even_key, odd_key))) {
        provider_.secure_erase(kek);
        provider_.secure_erase(plaintext);
        provider_.secure_erase(salt);
        return reject(Error::invalid_key_material, CryptoState::bad_secret);
    }
    const bool fresh_even = has_even && !replays_even
        && !matches_current(EncryptionKey::even, even_key);
    const bool fresh_odd = has_odd && !replays_odd
        && !matches_current(EncryptionKey::odd, odd_key);
    const auto restore_would_erase_received_generation =
        [&](EncryptionKey selector, std::span<const std::byte> key) {
            const auto* current = receive_slot(selector);
            const auto* history = receive_history(selector);
            if (current == nullptr || history == nullptr
                || current->received_payload) {
                return true;
            }
            for (std::size_t index = 0; index < history->size; ++index) {
                const auto& known = history->generations[index].slot;
                if (known.ready() && known.mode == selection.effective_mode
                    && constant_time_equal(
                        key, std::span {known.key}.first(known.key_length))
                    && constant_time_equal(salt, known.salt)) {
                    return false;
                }
                if (known.received_payload) {
                    return true;
                }
            }
            return true;
        };
    // A fresh companion is not evidence that a retired key is newer. Permit
    // recovery from unused provisional replacements, but never erase a
    // generation already used to receive DATA. CTR reception is not proof of
    // authenticity; this is a bounded rollback guard, not replay protection.
    if (((replays_even || replays_odd) && !fresh_even && !fresh_odd)
        || (replays_even
            && restore_would_erase_received_generation(
                EncryptionKey::even, even_key))
        || (replays_odd
            && restore_would_erase_received_generation(
                EncryptionKey::odd, odd_key))) {
        provider_.secure_erase(kek);
        provider_.secure_erase(plaintext);
        provider_.secure_erase(salt);
        return reject(Error::invalid_key_material, CryptoState::bad_secret);
    }
    if ((has_even && is_exhausted_receive_key(even_key, salt))
        || (has_odd && is_exhausted_receive_key(odd_key, salt))) {
        provider_.secure_erase(kek);
        provider_.secure_erase(plaintext);
        provider_.secure_erase(salt);
        return reject(Error::cryptographic_failure, CryptoState::bad_secret);
    }
    ++receive_install_batch_;
    if (has_even) {
        result = install_receive_key(
            EncryptionKey::even, even_key, salt, selection.effective_mode);
    }
    if (result == Error::none && has_odd) {
        result = install_receive_key(
            EncryptionKey::odd, odd_key, salt, selection.effective_mode);
    }
    if (result != Error::none) {
        provider_.secure_erase(kek);
        provider_.secure_erase(plaintext);
        provider_.secure_erase(salt);
        return reject(result,
            result == Error::unsupported ? CryptoState::bad_crypto_mode
                                         : CryptoState::no_secret);
    }
    effective_mode_ = selection.effective_mode;
    receiver_state_ = CryptoState::secured;
    // unwrap_key() and key installation succeeded: cache the validated receive
    // KEK before prepare_bidirectional_sender() so reusing the handshake salt
    // does not run a second PBKDF2.
    cache_key_encryption_key(KeyEncryptionKeyUse::receive, pbkdf_salt,
        std::span {kek}.first(material.key_length));
    if (clone_for_bidirectional_sender
        && !transmit_even_.ready()
        && !transmit_odd_.ready()) {
        result = shared_handshake_key_
            ? clone_receive_keys_to_transmit()
            : prepare_bidirectional_sender(key_length());
        if (result != Error::none) {
            provider_.secure_erase(kek);
            provider_.secure_erase(plaintext);
            provider_.secure_erase(salt);
            return result;
        }
    }
    provider_.secure_erase(kek);
    provider_.secure_erase(plaintext);
    provider_.secure_erase(salt);
    remember_key_material(received_key_material_history_,
        received_key_material_history_size_, request);
    copy_key_material(key_material_response_, request);
    return Error::none;
}

Error CryptoSession::acknowledge_key_material(
    std::span<const std::byte> response,
    bool clone_for_bidirectional_receiver) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_ && clone_for_bidirectional_receiver)
        return Error::invalid_state;
#endif

    // A confirmed encrypted handshake must not downgrade while confirming
    // directional keys or rotating established keys. Only the original
    // optional-encryption negotiation may accept NOSECRET as a fallback.
    const bool preserve_secured_state = sender_state_ == CryptoState::secured
        || (sender_state_ == CryptoState::securing
            && (rotation_prepared_ || directional_key_pending_));
    if (response.size() == 4U) {
        const auto state = decode_key_material_state(response);
        if (!preserve_secured_state) {
            sender_state_ = state.value_or(CryptoState::bad_secret);
        }
        return Error::cryptographic_failure;
    }
    if (history_contains(acknowledged_key_material_history_,
            acknowledged_key_material_history_size_, response)) {
        return Error::none;
    }
    if (pending_key_material_.size == 0U
        || !constant_time_equal(response, pending_key_material_.view())) {
        if (!preserve_secured_state) {
            sender_state_ = CryptoState::bad_secret;
        }
        return Error::invalid_key_material;
    }
    if (pending_acknowledged_ && !key_material_pending_) {
        return Error::none;
    }
    pending_acknowledged_ = true;
    key_material_pending_ = false;
    sender_state_ = CryptoState::secured;
    directional_key_pending_ = false;
    if (shared_schedule_ != nullptr) {
        // The switch itself is decided by the group sequence; the receiver
        // now holds both generations.
        rotation_prepared_ = false;
    }
    remember_key_material(acknowledged_key_material_history_,
        acknowledged_key_material_history_size_, response);
    if (clone_for_bidirectional_receiver
        && !receive_even_.ready()
        && !receive_odd_.ready()) {
        if (shared_handshake_key_) {
            const Error result = clone_transmit_keys_to_receive();
            if (result == Error::none) {
                remember_key_material(received_key_material_history_,
                    received_key_material_history_size_, response);
            }
            return result;
        }
        sender_state_ = CryptoState::securing;
        directional_key_pending_ = true;
        const std::size_t sender_key_length = key_length();
        const Error result = clone_transmit_keys_to_receive();
        if (result != Error::none)
            return result;
        remember_key_material(received_key_material_history_,
            received_key_material_history_size_, response);
        return prepare_bidirectional_sender(sender_key_length);
    }
    return Error::none;
}

Error CryptoSession::generate_next_sender_key() noexcept
{
    const EncryptionKey next = other_key(active_sender_key_);
    const KeySlot* current = transmit_slot(active_sender_key_);
    KeySlot* destination = transmit_slot(next);
    if (current == nullptr || destination == nullptr
        || !current->ready()) {
        return Error::invalid_state;
    }
    std::array<std::byte, maximum_aes_key_size> key{};
    Error result = provider_.random_bytes(
        std::span{key}.first(current->key_length));
    if (result == Error::none) {
        if (destination->ready()) {
            auto& retired = retired_transmit_keys_[retired_transmit_cursor_];
            provider_.secure_erase(retired.key);
            retired.key = destination->key;
            retired.length = destination->key_length;
            retired_transmit_cursor_ =
                (retired_transmit_cursor_ + 1U) % retired_transmit_keys_.size();
        }
        result = install_key(*destination,
            std::span {key}.first(current->key_length), current->salt,
            current->mode);
    }
    provider_.secure_erase(key);
    return result;
}

void CryptoSession::retract_unsecured_receiver_failure() noexcept
{
    if (!receive_even_.ready() && !receive_odd_.ready()
        && receiver_state_ != CryptoState::secured
        && receiver_state_ != CryptoState::securing) {
        receiver_state_ = CryptoState::unsecured;
    }
}

Error CryptoSession::continue_without_peer_key(CryptoState reported) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_)
        return Error::invalid_state;
#endif

    if (!enabled()) {
        return Error::invalid_state;
    }
    if (configuration_error_ != Error::none) {
        return configuration_error_;
    }
    if (effective_mode_ == CryptoMode::automatic) {
        effective_mode_ = configured_mode_ == CryptoMode::automatic
            ? CryptoMode::aes_ctr
            : configured_mode_;
    }
    const KeySlot* active = transmit_slot(active_sender_key_);
    if (active == nullptr || !active->ready()) {
        erase_slot(transmit_even_);
        erase_slot(transmit_odd_);
        active_sender_key_ = EncryptionKey::even;
        packets_on_active_key_ = 0;
        const Error generated =
            generate_initial_sender_key(configured_key_length_);
        if (generated != Error::none) {
            return generated;
        }
    }
    sender_state_ = reported == CryptoState::bad_secret
            || reported == CryptoState::bad_crypto_mode
        ? reported
        : CryptoState::no_secret;
    unacknowledged_sending_ = true;
    directional_key_pending_ = false;
    rotation_prepared_ = false;
    pending_acknowledged_ = false;
    key_material_pending_ = false;
    provider_.secure_erase(pending_key_material_.bytes);
    pending_key_material_ = {};
    return Error::none;
}

Error CryptoSession::prepare_rotation() noexcept
{
    if (!enabled() || shared_schedule_ != nullptr)
        return Error::none;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (pre_ack_deferral_active_) {
        return packets_on_active_key_ >= pre_ack_ceiling()
            ? Error::cryptographic_failure
            : Error::none;
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (single_key_limit_ != 0U) {
        // One key for the life of the session: never prepare a successor.
        return Error::none;
    }
#endif
    if (unacknowledged_sending_) {
        // No peer can acknowledge a successor; rotation happens locally.
        return Error::none;
    }
    if (sender_state_ != CryptoState::secured
        && sender_state_ != CryptoState::securing) {
        return Error::invalid_state;
    }
    const std::uint64_t announcement_at =
        effective_refresh_rate() - effective_preannouncement();
    if (rotation_prepared_
        || packets_on_active_key_ < announcement_at) {
        return Error::none;
    }
    Error result = generate_next_sender_key();
    if (result == Error::none) {
        result = build_sender_key_material(
            EncryptionKey::reserved);
    }
    if (result != Error::none) {
        return result;
    }
    rotation_prepared_ = true;
    pending_acknowledged_ = false;
    sender_state_ = CryptoState::securing;
    return Error::none;
}

std::uint64_t CryptoSession::effective_refresh_rate() const noexcept
{
    return std::min<std::uint64_t>(
        refresh_rate_packets_, effective_key_refresh_cap);
}

std::uint64_t CryptoSession::effective_preannouncement() const noexcept
{
    const std::uint64_t refresh = effective_refresh_rate();
    return std::min<std::uint64_t>(
        std::max<std::uint64_t>(
            preannouncement_packets_, preannouncement_floor_),
        (refresh - 1U) / 2U);
}

void CryptoSession::set_preannouncement_floor(std::uint64_t positions) noexcept
{
    preannouncement_floor_ =
        std::min(positions, (effective_refresh_rate() - 1U) / 2U);
}

Error CryptoSession::note_data_packet_sent() noexcept
{
    if (!enabled() || shared_schedule_ != nullptr)
        return Error::none;
    prepared_packet_sent_ = true;
    return note_sequences_consumed(1U);
}

Error CryptoSession::prepare_data_packet(std::uint64_t position) noexcept
{
    if (!enabled() || shared_schedule_ != nullptr)
        return Error::none;
    if (prepared_sequence_position_known_) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (pre_ack_deferral_active_) {
            const std::uint64_t consumed_end =
                prepared_sequence_position_ + (prepared_packet_sent_ ? 1U : 0U);
            if (position < consumed_end) {
                return Error::cryptographic_failure;
            }
            const std::uint64_t skipped = position - consumed_end;
            const std::uint64_t ceiling = pre_ack_ceiling();
            // Prospective total (including this packet) must remain strictly
            // below C before mutating any state or sealing.
            if (skipped >= ceiling
                || packets_on_active_key_ >= ceiling - skipped
                || packets_on_active_key_ + skipped + 1U >= ceiling) {
                return Error::cryptographic_failure;
            }
            if (position == prepared_sequence_position_
                && !prepared_packet_sent_) {
                return Error::none;
            }
            packets_on_active_key_ += skipped;
            prepared_packet_sent_ = false;
            prepared_sequence_position_ = position;
            prepared_sequence_position_known_ = true;
            return prepare_rotation();
        }
#endif
        if (position < prepared_sequence_position_)
            return Error::cryptographic_failure;
        if (position == prepared_sequence_position_)
            return Error::none;
        const auto skipped = position - prepared_sequence_position_
            - (prepared_packet_sent_ ? 1U : 0U);
        // Include the prospective packet before it can be encrypted or sent.
        if (skipped >= maximum_sequences_per_key
            || packets_on_active_key_ >= maximum_sequences_per_key - skipped) {
            return Error::cryptographic_failure;
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_auth_group_bound_ && !unacknowledged_sending_
            && !(rotation_prepared_ && pending_acknowledged_)) {
            const std::uint64_t overrun = refresh_overrun_limit();
            if (skipped >= overrun
                || packets_on_active_key_ >= overrun - skipped
                || packets_on_active_key_ + skipped + 1U >= overrun) {
                return Error::cryptographic_failure;
            }
        }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (single_key_limit_ != 0U
            && (skipped >= single_key_limit_
                || packets_on_active_key_ >= single_key_limit_ - skipped)) {
            return Error::cryptographic_failure;
        }
#endif
        packets_on_active_key_ += skipped;
    }
    prepared_packet_sent_ = false;
    prepared_sequence_position_ = position;
    prepared_sequence_position_known_ = true;
    return prepare_rotation();
}

std::optional<std::uint64_t>
CryptoSession::idle_skip_rotation_threshold() const noexcept
{
    if (!enabled() || shared_schedule_ != nullptr || directional_key_pending_
        || !prepared_sequence_position_known_) {
        return std::nullopt;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (pre_ack_deferral_active_) {
        return std::nullopt;
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (single_key_limit_ != 0U) {
        return std::nullopt;
    }
#endif
    const std::uint64_t refresh = effective_refresh_rate();
    if (unacknowledged_sending_) {
        return packets_on_active_key_ < refresh
            ? refresh - packets_on_active_key_
            : 1U;
    }
    if (sender_state_ != CryptoState::secured
        && sender_state_ != CryptoState::securing) {
        return std::nullopt;
    }
    if (!rotation_prepared_) {
        const std::uint64_t announcement_at =
            refresh - effective_preannouncement();
        return packets_on_active_key_ < announcement_at
            ? announcement_at - packets_on_active_key_
            : 1U;
    }
    if (packets_on_active_key_ < refresh) {
        return refresh - packets_on_active_key_;
    }
    if (pending_acknowledged_) {
        return 1U;
    }
    // Rotation is already announced past the refresh boundary; keep waiting on
    // peer KMRSP via poll() retries instead of re-stepping on every packet.
    return std::nullopt;
}

bool CryptoSession::can_skip_to_position(
    std::uint64_t next_sequence_position) const noexcept
{
    if (!enabled() || shared_schedule_ != nullptr || directional_key_pending_
        || !prepared_sequence_position_known_) {
        return true;
    }
    const std::uint64_t consumed_end =
        prepared_sequence_position_ + (prepared_packet_sent_ ? 1U : 0U);
    if (next_sequence_position < consumed_end) {
        return false;
    }
    const std::uint64_t skipped = next_sequence_position - consumed_end;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (pre_ack_deferral_active_) {
        const std::uint64_t ceiling = pre_ack_ceiling();
        return skipped < ceiling && packets_on_active_key_ < ceiling - skipped;
    }
#endif
    if (skipped == 0U) {
        return true;
    }
    if (skipped >= maximum_sequences_per_key
        || packets_on_active_key_ >= maximum_sequences_per_key - skipped) {
        return false;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (single_key_limit_ != 0U
        && (skipped >= single_key_limit_
            || packets_on_active_key_ >= single_key_limit_ - skipped)) {
        return false;
    }
#endif
    const bool enforce_overrun = !unacknowledged_sending_
        && ((rotation_prepared_ && !pending_acknowledged_)
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            || (peer_auth_group_bound_
                && !(rotation_prepared_ && pending_acknowledged_))
#endif
        );
    if (enforce_overrun) {
        const std::uint64_t overrun = refresh_overrun_limit();
        if (skipped >= overrun || packets_on_active_key_ >= overrun - skipped) {
            return false;
        }
    }
    return true;
}

Error CryptoSession::note_idle_sequence_skip(
    std::uint64_t next_sequence_position) noexcept
{
    if (!enabled() || shared_schedule_ != nullptr || directional_key_pending_
        || !prepared_sequence_position_known_) {
        return Error::none;
    }
    if (!can_skip_to_position(next_sequence_position)) {
        return Error::cryptographic_failure;
    }
    const std::uint64_t consumed_end =
        prepared_sequence_position_ + (prepared_packet_sent_ ? 1U : 0U);
    const std::uint64_t skipped = next_sequence_position - consumed_end;
    if (skipped == 0U) {
        return Error::none;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (pre_ack_deferral_active_) {
        packets_on_active_key_ += skipped;
        prepared_sequence_position_ = next_sequence_position - 1U;
        prepared_packet_sent_ = true;
        return Error::none;
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (single_key_limit_ != 0U) {
        packets_on_active_key_ += skipped;
        prepared_sequence_position_ = next_sequence_position - 1U;
        prepared_packet_sent_ = true;
        return Error::none;
    }
#endif
    packets_on_active_key_ += skipped;
    if (packets_on_active_key_ >= effective_refresh_rate()) {
        if (unacknowledged_sending_) {
            const Error generated = generate_next_sender_key();
            if (generated != Error::none) {
                return generated;
            }
            active_sender_key_ = other_key(active_sender_key_);
            packets_on_active_key_ = 0;
            prepared_sequence_position_known_ = false;
            prepared_packet_sent_ = false;
            return Error::none;
        }
        if (rotation_prepared_ && pending_acknowledged_) {
            active_sender_key_ = other_key(active_sender_key_);
            packets_on_active_key_ = 0;
            rotation_prepared_ = false;
            pending_acknowledged_ = false;
            sender_state_ = CryptoState::secured;
            // The fresh key has encrypted zero packets; clear the anchor so
            // further idle skips do not burn its sequence budget or rotate it
            // before DATA resumes on this path.
            prepared_sequence_position_known_ = false;
            prepared_packet_sent_ = false;
            return Error::none;
        }
    }
    prepared_sequence_position_ = next_sequence_position - 1U;
    prepared_packet_sent_ = true;
    return prepare_rotation();
}

Error CryptoSession::note_sequences_consumed(std::uint64_t count) noexcept
{
    // Fail closed before one key could cover a sequence number twice: the IV
    // would repeat and CTR/GCM confidentiality or integrity would be lost.
    if (packets_on_active_key_ > maximum_sequences_per_key - count) {
        return Error::cryptographic_failure;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (pre_ack_deferral_active_) {
        const std::uint64_t ceiling = pre_ack_ceiling();
        if (count >= ceiling || packets_on_active_key_ >= ceiling - count) {
            return Error::cryptographic_failure;
        }
        const std::uint64_t refresh = effective_refresh_rate();
        const std::uint64_t before = packets_on_active_key_;
        packets_on_active_key_ += count;
        if (packets_on_active_key_ > refresh) {
            const std::uint64_t overrun =
                packets_on_active_key_ - std::max(before, refresh);
            refresh_overrun_positions_ =
                overrun > std::numeric_limits<std::uint64_t>::max()
                        - refresh_overrun_positions_
                ? std::numeric_limits<std::uint64_t>::max()
                : refresh_overrun_positions_ + overrun;
        }
        return Error::none;
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (single_key_limit_ != 0U) {
        // Fail closed at the limit instead of rotating.
        if (count > single_key_limit_
            || packets_on_active_key_ > single_key_limit_ - count) {
            return Error::cryptographic_failure;
        }
        packets_on_active_key_ += count;
        return Error::none;
    }
#endif
    const std::uint64_t refresh = effective_refresh_rate();
    const std::uint64_t before = packets_on_active_key_;
    packets_on_active_key_ += count;
    if (packets_on_active_key_ > refresh) {
        const std::uint64_t overrun =
            packets_on_active_key_ - std::max(before, refresh);
        refresh_overrun_positions_ =
            overrun > std::numeric_limits<std::uint64_t>::max()
                    - refresh_overrun_positions_
            ? std::numeric_limits<std::uint64_t>::max()
            : refresh_overrun_positions_ + overrun;
    }
    if (packets_on_active_key_ < effective_refresh_rate()) {
        return Error::none;
    }
    if (unacknowledged_sending_) {
        // The peer cannot decrypt either key, so there is nothing to
        // announce; switch to a fresh local key within the same IV budget.
        const Error generated = generate_next_sender_key();
        if (generated != Error::none) {
            return generated;
        }
        active_sender_key_ = other_key(active_sender_key_);
        packets_on_active_key_ = 0;
        return Error::none;
    }
    if (!rotation_prepared_ || !pending_acknowledged_) {
        // The successor key is not acknowledged yet: a slow KMRSP or a
        // sequence gap carried the count past the refresh point. The active
        // key still has ample IV space, so keep it; ready_to_send_data()
        // bounds the overrun and switches after acknowledgement.
        return Error::none;
    }
    active_sender_key_ = other_key(active_sender_key_);
    packets_on_active_key_ = 0;
    rotation_prepared_ = false;
    pending_acknowledged_ = false;
    sender_state_ = CryptoState::secured;
    return Error::none;
}

bool CryptoSession::ready_to_send_data() const noexcept
{
    if (!enabled()) {
        return true;
    }
    if (effective_mode_ == CryptoMode::aes_gcm) {
        if (!authenticated_data_enabled()) {
            return false;
        }
    }
    if (unacknowledged_sending_) {
        // Rotation is local (note_sequences_consumed), so nothing waits on
        // the peer.
        return true;
    }
    if (sender_state_ != CryptoState::secured
        && sender_state_ != CryptoState::securing) {
        return false;
    }
    if (shared_schedule_ != nullptr) {
        // The initial key must be acknowledged; a later generation is used
        // from its boundary whether or not this receiver confirmed it.
        return sender_state_ == CryptoState::secured || rotation_prepared_;
    }
    // Runtime key negotiation can begin after the transport handshake.
    // SECURING therefore does not imply that a peer owns the first key. A
    // prepared rotation is different: its already-acknowledged active key
    // remains usable until the refresh boundary. That does not hold while
    // the directional key itself is unconfirmed; a rotation prepared then
    // only replaces the pending request.
    if (sender_state_ == CryptoState::securing
        && (!rotation_prepared_ || directional_key_pending_)) {
        return false;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (pre_ack_deferral_active_) {
        return packets_on_active_key_ + 1U < pre_ack_ceiling();
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (single_key_limit_ != 0U)
        return packets_on_active_key_ < single_key_limit_;
#endif
    const std::uint64_t next_packet_count =
        packets_on_active_key_ + 1U;
    if (next_packet_count < effective_refresh_rate()
        || (rotation_prepared_ && pending_acknowledged_)) {
        return true;
    }
    // The successor key has been announced but not yet confirmed. Keep the
    // active key for at most one further refresh period instead of stalling
    // Live DATA behind the KMREQ/KMRSP round trip. The 31-bit IV space
    // remains a hard limit; past the overrun bound, new DATA pauses.
    return rotation_prepared_ && next_packet_count < refresh_overrun_limit();
}

std::uint64_t CryptoSession::refresh_overrun_limit() const noexcept
{
    const std::uint64_t cap =
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        peer_auth_group_bound_ ? maximum_group_bound_pre_ack_positions :
#endif
                               maximum_sequences_per_key;
    return std::min<std::uint64_t>(2U * effective_refresh_rate(), cap);
}

std::size_t CryptoSession::key_length() const noexcept
{
    const KeySlot* sender = transmit_slot(active_sender_key_);
    if (sender != nullptr && sender->ready()) {
        return sender->key_length;
    }
    if (receive_even_.ready()) {
        return receive_even_.key_length;
    }
    if (receive_odd_.ready()) {
        return receive_odd_.key_length;
    }
    return enabled() ? configured_key_length_ : 0U;
}

Error CryptoSession::encrypt(
    SequenceNumber sequence,
    std::span<const std::byte> plaintext,
    std::span<std::byte> ciphertext,
    EncryptionKey& key) noexcept
{
    if (!enabled()) {
        if (ciphertext.size() < plaintext.size()) {
            return Error::buffer_too_small;
        }
        if (!plaintext.empty()) {
            std::memmove(ciphertext.data(), plaintext.data(), plaintext.size());
        }
        key = EncryptionKey::none;
        return Error::none;
    }
    if (!unacknowledged_sending_ && sender_state_ != CryptoState::secured
        && sender_state_ != CryptoState::securing) {
        return Error::cryptographic_failure;
    }
    EncryptionKey selector = active_sender_key_;
    KeySlot* slot = transmit_slot(active_sender_key_);
    if (shared_schedule_ != nullptr) {
        const Error shared = ensure_shared_key(sequence, slot, selector);
        if (shared != Error::none) {
            return shared;
        }
    }
    if (slot == nullptr || !slot->ready()) {
        return Error::invalid_state;
    }
    if (slot->mode != CryptoMode::aes_ctr || slot->ctr_cipher == nullptr) {
        // AES-GCM DATA must use the header-bound seal() interface. The legacy
        // tagless transform remains CTR-only.
        return Error::unsupported;
    }
    if (!ready_to_send_data()) {
        return Error::cryptographic_failure;
    }
    const auto iv =
        make_srt_ctr_initialization_vector(sequence, slot->salt);
    const Error result = slot->ctr_cipher->transform(iv, plaintext, ciphertext);
    if (result == Error::none) {
        key = selector;
    }
    return result;
}

CryptoSession::ReceiveSelection CryptoSession::select_receive_generation(
    EncryptionKey key, SequenceNumber sequence) noexcept
{
    ReceiveSelection selection;
    KeySlot* current = receive_slot(key);
    ReceiveKeyHistory* history = receive_history(key);
    if (current == nullptr || history == nullptr) {
        return selection;
    }
    selection.slot = current;
    selection.accepted = &history->current_accepted;
    selection.install_batch = history->current_install_batch;
    selection.unique = true;
    if (!highest_receive_sequence_known_) {
        // Nothing has been accepted, so no position separates the
        // generations. Policy keeps the current key; authenticated reception
        // may verify the tag against the retained generations as well.
        for (std::size_t index = 0; index < history->size; ++index) {
            auto& generation = history->generations[index];
            if (generation.slot.ready()) {
                selection.alternatives[selection.alternative_count] =
                    &generation.slot;
                selection.alternative_accepted[selection.alternative_count] =
                    &generation.accepted;
                selection.alternative_batch[selection.alternative_count] =
                    generation.install_batch;
                ++selection.alternative_count;
            }
        }
        selection.unique = selection.alternative_count == 0U;
        return selection;
    }
    const EncryptionKey companion_selector =
        key == EncryptionKey::even ? EncryptionKey::odd : EncryptionKey::even;
    const ReceiveKeyHistory* companion = receive_history(companion_selector);

    // Haivision stores encrypted packets in its send buffer. A
    // retransmission therefore retains both its original selector and
    // ciphertext even after that selector has been reused several times.
    // Generations occupy disjoint sequence ranges in installation order and
    // the companion selector's generation lies between two generations of
    // this selector. Positions accepted under retained generations therefore
    // decide, without inspecting ciphertext or plaintext, which generation a
    // delayed packet can belong to. Modular comparisons against an old
    // position reverse direction after half the sequence space. Compare
    // positions relative to the receive frontier instead, and only use
    // positions still within that half range.
    const std::int64_t frontier = highest_receive_position_;
    const std::int64_t position =
        frontier + sequence.distance_from(highest_receive_sequence_);
    selection.position = position;
    if (history->size == 0U && !history->discarded_sequence_ceiling_known
        && current->ready()
        && (companion == nullptr
            || (companion->size == 0U && !companion->current_accepted.known))) {
        return selection;
    }
    const auto recent = [frontier](std::int64_t value) {
        return value > frontier - SequenceNumber::half_range;
    };
    const auto bounded = [&recent](const ReceivePositionBounds& bounds) {
        return bounds.known && recent(bounds.highest);
    };
    if (history->discarded_sequence_ceiling_known
        && recent(history->discarded_sequence_ceiling_position)
        && position <= history->discarded_sequence_ceiling_position) {
        selection.slot = nullptr;
        selection.accepted = nullptr;
        return selection;
    }

    // Candidate generations of this selector, oldest first. Each knows the
    // generation it replaced, whose ceiling is the candidate's floor.
    struct Candidate {
        KeySlot* slot = nullptr;
        ReceivePositionBounds* accepted = nullptr;
        const ReceiveKeyGeneration* retired = nullptr;
        const ReceiveKeyGeneration* predecessor = nullptr;
        std::uint64_t batch = 0;
    };
    std::array<Candidate, receive_key_history_capacity + 1U> candidates {};
    std::size_t candidate_count = 0;
    for (std::size_t index = history->size; index > 0U; --index) {
        auto& generation = history->generations[index - 1U];
        if (!generation.slot.ready()) {
            continue;
        }
        candidates[candidate_count++] = {&generation.slot, &generation.accepted,
            &generation,
            index < history->size ? &history->generations[index] : nullptr,
            generation.install_batch};
    }
    if (current->ready()) {
        candidates[candidate_count++] = {current, &history->current_accepted,
            nullptr, history->size != 0U ? &history->generations[0] : nullptr,
            history->current_install_batch};
    }

    // Accepted ranges of the companion selector's generations, with the
    // batch that installed each generation's key.
    struct CompanionRange {
        const ReceivePositionBounds* bounds = nullptr;
        std::uint64_t batch = 0;
    };
    std::array<CompanionRange, receive_key_history_capacity + 1U>
        companion_bounds {};
    std::size_t companion_count = 0;
    if (companion != nullptr) {
        if (bounded(companion->current_accepted)) {
            companion_bounds[companion_count++] = {
                &companion->current_accepted, companion->current_install_batch};
        }
        for (std::size_t index = 0; index < companion->size; ++index) {
            const auto& generation = companion->generations[index];
            if (generation.slot.ready() && bounded(generation.accepted)) {
                companion_bounds[companion_count++] = {
                    &generation.accepted, generation.install_batch};
            }
        }
    }

    const auto inside = [position](const ReceivePositionBounds& bounds) {
        return position >= bounds.lowest && position <= bounds.highest;
    };
    // Whether a generation with `bounds` lies strictly between the
    // candidate's accepted range and the packet position.
    const auto separates = [position](const ReceivePositionBounds& own,
                               const ReceivePositionBounds& bounds) {
        if (position > own.highest) {
            return bounds.lowest > own.highest && bounds.highest < position;
        }
        if (position < own.lowest) {
            return bounds.highest < own.lowest && bounds.lowest > position;
        }
        return false;
    };
    const auto possible = [&](std::size_t index) {
        const Candidate& candidate = candidates[index];
        const ReceiveKeyGeneration* predecessor = candidate.predecessor;
        if (predecessor != nullptr && predecessor->sequence_ceiling_known
            && recent(predecessor->sequence_ceiling_position)
            && position <= predecessor->sequence_ceiling_position) {
            return false;
        }
        // A retired generation stays eligible only while its lifetime anchor
        // lies within half the sequence space of the frontier: beyond that
        // its finite sequences are being reused and an old packet, even one
        // that authenticates, must not be accepted as new data. A re-key
        // without a rotated companion also closes the generation at its
        // ceiling.
        const ReceiveKeyGeneration* retired = candidate.retired;
        if (retired != nullptr
            && (!retired->lifetime_anchor_known
                || !recent(retired->lifetime_anchor_position)
                || (!retired->open_above_ceiling
                    && (!retired->sequence_ceiling_known
                        || position > retired->sequence_ceiling_position)))) {
            return false;
        }
        // Keys installed in distinct batches are ordered: a generation
        // installed before a companion generation ends before that
        // generation's first accepted position, one installed after it
        // starts after its last. Keys installed together carry no order.
        for (std::size_t other = 0; other < companion_count; ++other) {
            const CompanionRange& range = companion_bounds[other];
            if ((candidate.batch < range.batch
                    && position >= range.bounds->lowest)
                || (candidate.batch > range.batch
                    && position <= range.bounds->highest)) {
                return false;
            }
        }
        const ReceivePositionBounds& own = *candidate.accepted;
        if (bounded(own)) {
            for (std::size_t other = 0; other < candidate_count; ++other) {
                const ReceivePositionBounds& bounds =
                    *candidates[other].accepted;
                if (other != index && bounded(bounds)
                    && (inside(bounds) || separates(own, bounds))) {
                    return false;
                }
            }
            for (std::size_t other = 0; other < companion_count; ++other) {
                const ReceivePositionBounds& bounds =
                    *companion_bounds[other].bounds;
                if (inside(bounds) || separates(own, bounds)) {
                    return false;
                }
            }
            return true;
        }
        // Nothing accepted under this generation yet: it lies above every
        // older and below every newer accepted generation of its selector.
        bool floor_known = false;
        bool limit_known = false;
        std::int64_t floor = 0;
        std::int64_t limit = 0;
        for (std::size_t other = 0; other < candidate_count; ++other) {
            const ReceivePositionBounds& bounds = *candidates[other].accepted;
            if (other == index || !bounded(bounds)) {
                continue;
            }
            if (other < index) {
                floor = floor_known ? std::max(floor, bounds.highest)
                                    : bounds.highest;
                floor_known = true;
            } else {
                limit = limit_known ? std::min(limit, bounds.lowest)
                                    : bounds.lowest;
                limit_known = true;
            }
        }
        if ((floor_known && position <= floor)
            || (limit_known && position >= limit)) {
            return false;
        }
        for (std::size_t other = 0; other < companion_count; ++other) {
            const ReceivePositionBounds& bounds =
                *companion_bounds[other].bounds;
            if (inside(bounds)
                || (floor_known && bounds.highest <= floor
                    && position < bounds.lowest)
                || (limit_known && bounds.lowest >= limit
                    && position > bounds.highest)) {
                return false;
            }
        }
        return true;
    };

    std::size_t possible_count = 0;
    std::size_t chosen = candidate_count;
    std::size_t newest_possible = candidate_count;
    std::array<bool, receive_key_history_capacity + 1U> is_possible {};
    for (std::size_t index = 0; index < candidate_count; ++index) {
        if (!possible(index)) {
            continue;
        }
        is_possible[index] = true;
        ++possible_count;
        newest_possible = index;
        // Several generations remain possible only until a companion
        // position separates them. While the companion generation that
        // followed a retired generation is still current, a missing
        // retransmission of that retired generation, already seen at the
        // frontier, is the smallest loss that explains such a packet; prefer
        // it over a never-seen generation. Once that companion is retired as
        // well, the whole companion generation was missed and the newest key
        // is preferred, as it always is otherwise.
        const Candidate& candidate = candidates[index];
        const bool companion_unchanged = candidate.retired == nullptr
            || (companion != nullptr
                && candidate.retired->companion_batch_at_retirement
                    == companion->current_install_batch);
        if (chosen == candidate_count && bounded(*candidate.accepted)
            && companion_unchanged) {
            chosen = index;
        }
    }
    if (possible_count == 0U) {
        selection.slot = nullptr;
        selection.accepted = nullptr;
        return selection;
    }
    if (chosen == candidate_count) {
        chosen = newest_possible;
    }
    selection.slot = candidates[chosen].slot;
    selection.accepted = candidates[chosen].accepted;
    selection.install_batch = candidates[chosen].batch;
    selection.unique = possible_count == 1U;
    for (std::size_t index = candidate_count; index > 0U; --index) {
        const std::size_t other = index - 1U;
        if (other != chosen && is_possible[other]) {
            selection.alternatives[selection.alternative_count] =
                candidates[other].slot;
            selection.alternative_accepted[selection.alternative_count] =
                candidates[other].accepted;
            selection.alternative_batch[selection.alternative_count] =
                candidates[other].batch;
            ++selection.alternative_count;
        }
    }
    return selection;
}

CryptoSession::KeySlot* CryptoSession::receive_slot_for_packet(
    EncryptionKey key, SequenceNumber sequence) noexcept
{
    return select_receive_generation(key, sequence).slot;
}

void CryptoSession::pin_unanchored_retirements() noexcept
{
    // A generation retired before any DATA was accepted has no retirement
    // position. Anchor its lifetime at the first known frontier so it expires
    // like every other retired generation. Its routing ceiling stays unknown:
    // the first accepted packet says nothing about where its DATA ends.
    for (auto* history : {&receive_even_history_, &receive_odd_history_}) {
        for (std::size_t index = 0; index < history->size; ++index) {
            auto& generation = history->generations[index];
            if (generation.slot.ready() && !generation.lifetime_anchor_known) {
                generation.lifetime_anchor_known = true;
                generation.lifetime_anchor_position = highest_receive_position_;
            }
        }
    }
}

void CryptoSession::commit_accepted_receive_position(
    const ReceiveSelection& selection, SequenceNumber sequence) noexcept
{
    if (!highest_receive_sequence_known_) {
        highest_receive_sequence_ = sequence;
        highest_receive_position_ = 0;
        highest_receive_sequence_known_ = true;
        pin_unanchored_retirements();
    }
    // Only an unambiguous routing may extend a generation's accepted range:
    // a policy choice between still-possible generations would otherwise
    // record a wrong position and exclude genuine packets later.
    if (selection.unique && selection.accepted != nullptr) {
        const std::int64_t position = highest_receive_position_
            + sequence.distance_from(highest_receive_sequence_);
        ReceivePositionBounds& bounds = *selection.accepted;
        if (!bounds.known) {
            bounds.known = true;
            bounds.lowest = position;
            bounds.highest = position;
        } else {
            bounds.lowest = std::min(bounds.lowest, position);
            bounds.highest = std::max(bounds.highest, position);
        }
    }
    note_authenticated_receive_sequence(sequence);
}

void CryptoSession::note_accepted_receive_sequence(
    SequenceNumber sequence) noexcept
{
    if (last_ctr_route_known_ && last_ctr_route_sequence_ == sequence) {
        note_accepted_receive_sequence(last_ctr_route_key_, sequence);
        return;
    }
    note_authenticated_receive_sequence(sequence);
}

void CryptoSession::note_accepted_receive_sequence(
    EncryptionKey key, SequenceNumber sequence) noexcept
{
    const bool hit = last_ctr_route_known_ && last_ctr_route_key_ == key
        && last_ctr_route_sequence_ == sequence;
    const bool cached_unique = last_ctr_route_unique_;
    ReceivePositionBounds* const cached_accepted = last_ctr_route_accepted_;
    last_ctr_route_known_ = false;
    last_ctr_route_accepted_ = nullptr;
    if (key == EncryptionKey::none || effective_mode_ == CryptoMode::aes_gcm) {
        note_authenticated_receive_sequence(sequence);
        return;
    }
    if (hit) {
        ReceiveSelection cached;
        cached.accepted = cached_accepted;
        cached.unique = cached_unique;
        commit_accepted_receive_position(cached, sequence);
        return;
    }
    // Route again exactly as decrypt() did for this packet when the cached
    // selection is absent or was invalidated.
    const ReceiveSelection selection = select_receive_generation(key, sequence);
    if (selection.slot == nullptr) {
        note_authenticated_receive_sequence(sequence);
        return;
    }
    commit_accepted_receive_position(selection, sequence);
}

void CryptoSession::note_authenticated_receive_sequence(
    SequenceNumber sequence) noexcept
{
    last_ctr_route_known_ = false;
    last_ctr_route_accepted_ = nullptr;
    if (!highest_receive_sequence_known_) {
        highest_receive_sequence_ = sequence;
        highest_receive_position_ = 0;
        highest_receive_sequence_known_ = true;
        pin_unanchored_retirements();
        return;
    }
    const std::int32_t advance =
        sequence.distance_from(highest_receive_sequence_);
    if (advance > 0) {
        // Rebase long-lived sessions before their absolute position can
        // overflow. Old routing ceilings can expire without erasing the key
        // slots retained for KMREQ replay detection.
        if (highest_receive_position_ > std::numeric_limits<std::int64_t>::max()
                - advance - SequenceNumber::half_range) {
            const auto rebase_bounds = [this](ReceivePositionBounds& bounds) {
                if (!bounds.known) {
                    return;
                }
                if (bounds.highest
                    <= highest_receive_position_ - SequenceNumber::half_range) {
                    bounds = {};
                } else {
                    bounds.lowest -= highest_receive_position_;
                    bounds.highest -= highest_receive_position_;
                }
            };
            const auto rebase = [this, &rebase_bounds](
                                    ReceiveKeyHistory& history) {
                for (auto& generation : history.generations) {
                    if (generation.sequence_ceiling_known) {
                        if (generation.sequence_ceiling_position
                            <= highest_receive_position_
                                - SequenceNumber::half_range) {
                            generation.sequence_ceiling_known = false;
                        } else {
                            generation.sequence_ceiling_position -=
                                highest_receive_position_;
                        }
                    }
                    if (generation.lifetime_anchor_known) {
                        if (generation.lifetime_anchor_position
                            <= highest_receive_position_
                                - SequenceNumber::half_range) {
                            generation.lifetime_anchor_known = false;
                        } else {
                            generation.lifetime_anchor_position -=
                                highest_receive_position_;
                        }
                    }
                    rebase_bounds(generation.accepted);
                }
                rebase_bounds(history.current_accepted);
                if (history.discarded_sequence_ceiling_known) {
                    if (history.discarded_sequence_ceiling_position
                        <= highest_receive_position_
                            - SequenceNumber::half_range) {
                        history.discarded_sequence_ceiling_known = false;
                    } else {
                        history.discarded_sequence_ceiling_position -=
                            highest_receive_position_;
                    }
                }
            };
            rebase(receive_even_history_);
            rebase(receive_odd_history_);
            highest_receive_position_ = 0;
        }
        highest_receive_position_ += advance;
        highest_receive_sequence_ = sequence;
    }
}

Error CryptoSession::decrypt(
    EncryptionKey key,
    SequenceNumber sequence,
    std::span<const std::byte> ciphertext,
    std::span<std::byte> plaintext) noexcept
{
    if (key == EncryptionKey::none) {
        if (enabled() && receiver_state_ == CryptoState::secured) {
            return Error::cryptographic_failure;
        }
        if (plaintext.size() < ciphertext.size()) {
            return Error::buffer_too_small;
        }
        if (!ciphertext.empty()) {
            std::memmove(
                plaintext.data(), ciphertext.data(), ciphertext.size());
        }
        return Error::none;
    }
    if (effective_mode_ == CryptoMode::aes_gcm) {
        provider_.secure_erase(plaintext);
        return Error::unsupported;
    }
    last_ctr_route_known_ = false;
    last_ctr_route_accepted_ = nullptr;
    const ReceiveSelection selection = select_receive_generation(key, sequence);
    KeySlot* slot = selection.slot;
    if (slot == nullptr || !slot->ready()) {
        return Error::cryptographic_failure;
    }
    if (slot->mode != CryptoMode::aes_ctr || slot->ctr_cipher == nullptr) {
        provider_.secure_erase(plaintext);
        // See encrypt(): authenticated DATA requires header-bound open().
        return Error::unsupported;
    }
    const auto iv =
        make_srt_ctr_initialization_vector(sequence, slot->salt);
    const auto result = slot->ctr_cipher->transform(iv, ciphertext, plaintext);
    if (result == Error::none) {
        slot->received_payload = true;
        last_ctr_route_known_ = true;
        last_ctr_route_unique_ = selection.unique;
        last_ctr_route_key_ = key;
        last_ctr_route_sequence_ = sequence;
        last_ctr_route_accepted_ = selection.accepted;
    }
    return result;
}

Error CryptoSession::seal(const DataHeader& header,
    std::span<const std::byte> plaintext, std::span<std::byte> ciphertext,
    std::span<std::byte> authentication_tag, EncryptionKey& key) noexcept
{
    key = EncryptionKey::none;
    const auto reject = [&](Error error) noexcept {
        provider_.secure_erase(ciphertext);
        provider_.secure_erase(authentication_tag);
        return error;
    };
    if (!enabled() || !authenticated_data_enabled()) {
        return reject(Error::unsupported);
    }
    if (!ready_to_send_data()) {
        return reject(Error::cryptographic_failure);
    }
    EncryptionKey selector = active_sender_key_;
    KeySlot* slot = transmit_slot(active_sender_key_);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire)
        == ag1_r6::KeyLifetimeMutant::ag1_seal_uses_receive_key) {
        if (KeySlot* wrong = receive_slot(active_sender_key_);
            wrong != nullptr && wrong->ready())
            slot = wrong;
    }
#endif
    if (shared_schedule_ != nullptr) {
        const Error shared = ensure_shared_key(header.sequence, slot, selector);
        if (shared != Error::none) {
            return reject(shared);
        }
    }
    if (slot == nullptr || slot->mode != CryptoMode::aes_gcm
        || slot->authenticated_cipher == nullptr
        || header.encryption_key != selector) {
        return reject(Error::invalid_state);
    }
    const auto iv =
        make_srt_gcm_initialization_vector(header.sequence, slot->salt);
    const auto aad = make_srt_gcm_additional_authenticated_data(header);
    const Error result = slot->authenticated_cipher->seal(
        iv, aad, plaintext, ciphertext, authentication_tag);
    if (result == Error::none) {
        key = selector;
    } else {
        provider_.secure_erase(ciphertext);
        provider_.secure_erase(authentication_tag);
    }
    return result;
}

Error CryptoSession::open(const DataHeader& header,
    std::span<const std::byte> ciphertext,
    std::span<const std::byte> authentication_tag,
    std::span<std::byte> plaintext) noexcept
{
    PendingReceivePosition pending;
    const Error result =
        open(header, ciphertext, authentication_tag, plaintext, pending);
    if (result == Error::none) {
        commit_receive_position(pending);
    }
    return result;
}

Error CryptoSession::open(const DataHeader& header,
    std::span<const std::byte> ciphertext,
    std::span<const std::byte> authentication_tag,
    std::span<std::byte> plaintext,
    PendingReceivePosition& pending_position) noexcept
{
    pending_position = {};
    // A failed open leaves the encrypted input available for another attempt,
    // including when the destination overlaps either input span. Destination
    // bytes outside the inputs are erased.
    const auto reject = [&](Error error) noexcept {
        // The part of the destination covered by an input, as offsets into
        // the destination. Two interval intersections replace a per-byte
        // test so a rejected packet costs no more than an accepted one.
        struct Overlap {
            std::size_t first = 0;
            std::size_t last = 0;
        };
        const auto overlap = [&](std::span<const std::byte> input) noexcept {
            const auto begin =
                reinterpret_cast<std::uintptr_t>(plaintext.data());
            const auto input_begin =
                reinterpret_cast<std::uintptr_t>(input.data());
            const auto end = begin + plaintext.size();
            const auto input_end = input_begin + input.size();
            const auto first = std::max(begin, input_begin);
            const auto last = std::min(end, input_end);
            return first < last
                ? Overlap {.first = first - begin, .last = last - begin}
                : Overlap {};
        };
        Overlap lower = overlap(ciphertext);
        Overlap upper = overlap(authentication_tag);
        if (upper.first < lower.first) {
            std::swap(lower, upper);
        }
        std::size_t run = 0;
        for (const auto& kept : {lower, upper}) {
            if (kept.first == kept.last) {
                continue;
            }
            if (kept.first > run) {
                provider_.secure_erase(
                    plaintext.subspan(run, kept.first - run));
            }
            run = std::max(run, kept.last);
        }
        if (run < plaintext.size()) {
            provider_.secure_erase(plaintext.subspan(run));
        }
        return error;
    };
    if (!enabled() || !authenticated_data_enabled()) {
        return reject(Error::unsupported);
    }
    if (receive_key_exhausted_) {
        return reject(Error::cryptographic_failure);
    }
    ReceiveSelection selection =
        select_receive_generation(header.encryption_key, header.sequence);
    KeySlot* const current_slot = receive_slot(header.encryption_key);
    ReceiveKeyHistory* const history = receive_history(header.encryption_key);
    KeySlot* slot = selection.slot;
    if (slot == nullptr || slot->mode != CryptoMode::aes_gcm
        || slot->authenticated_cipher == nullptr) {
        return reject(Error::cryptographic_failure);
    }
    if (ciphertext.size() > maximum_data_payload_size) {
        return reject(Error::invalid_payload_size);
    }
    if (plaintext.size() < ciphertext.size()) {
        return reject(Error::buffer_too_small);
    }
    if (authentication_tag.size() != srt_gcm_authentication_tag_size) {
        return reject(Error::authentication_failure);
    }
    const auto aad = make_srt_gcm_additional_authenticated_data(header);
    // When destination overlaps either input, decrypt into bounded scratch so
    // a failed attempt leaves encrypted input untouched. When disjoint (the
    // common runtime path), decrypt directly into plaintext and erase the full
    // destination via reject() on any failure before returning.
    const auto overlaps_output =
        [&](std::span<const std::byte> input) noexcept {
            if (input.empty() || ciphertext.empty()) {
                return false;
            }
            const auto begin =
                reinterpret_cast<std::uintptr_t>(plaintext.data());
            const auto end = begin + ciphertext.size();
            const auto input_begin =
                reinterpret_cast<std::uintptr_t>(input.data());
            const auto input_end = input_begin + input.size();
            return std::max(begin, input_begin) < std::min(end, input_end);
        };
    const bool use_scratch =
        overlaps_output(ciphertext) || overlaps_output(authentication_tag);
    std::array<std::byte, maximum_data_payload_size> scratch;
    const auto output = use_scratch
        ? std::span {scratch}.first(ciphertext.size())
        : plaintext.first(ciphertext.size());
    const std::uint64_t failure_limit =
        effective_maximum_gcm_failed_opens_per_key();
    bool history_needs_compaction = false;
    bool fatal_exhaustion = false;
    const auto attempt = [&](KeySlot& candidate) noexcept {
        if (!candidate.ready()) {
            return Error::cryptographic_failure;
        }
        const auto iv =
            make_srt_gcm_initialization_vector(header.sequence, candidate.salt);
        const Error open_result = candidate.authenticated_cipher->open(
            iv, aad, ciphertext, authentication_tag, output);
        if (open_result == Error::authentication_failure) {
            ++candidate.failed_gcm_opens;
            if (candidate.failed_gcm_opens >= failure_limit) {
                const bool tombstoned = record_exhausted_receive_key(candidate);
                erase_slot(candidate);
                if (!tombstoned || &candidate == current_slot) {
                    receive_key_exhausted_ = true;
                    fatal_exhaustion = true;
                    return Error::cryptographic_failure;
                }
                history_needs_compaction = true;
            }
        }
        return open_result;
    };
    Error result = attempt(*slot);
    // Until a companion position separates them, several retained
    // generations of one selector can remain possible and the routing above
    // chose one by policy. The authentication tag identifies the key among
    // exactly those still-eligible generations, so verify it against the
    // others in order. Keys outside the position and lifetime rules are never
    // tried, CTR never tries anything, and only an authentication failure
    // continues; a provider error or active-key exhaustion stops.
    for (std::size_t index = 0; result == Error::authentication_failure
        && !fatal_exhaustion && index < selection.alternative_count;
        ++index) {
        KeySlot* alternative = selection.alternatives[index];
        if (alternative == nullptr || alternative->mode != CryptoMode::aes_gcm
            || alternative->authenticated_cipher == nullptr) {
            continue;
        }
        provider_.secure_erase(output);
        result = attempt(*alternative);
        if (result == Error::none) {
            slot = alternative;
            selection.accepted = selection.alternative_accepted[index];
            selection.install_batch = selection.alternative_batch[index];
        }
    }
    if (history_needs_compaction && history != nullptr) {
        compact_receive_history(*history);
    }
    if (result == Error::none) {
        if (use_scratch) {
            std::copy(output.begin(), output.end(), plaintext.begin());
        }
        // A verified tag identifies the generation even where the position
        // alone left several possible. Callers using this overload commit the
        // position once their receive window accepts the packet.
        pending_position.selector_ = header.encryption_key;
        pending_position.sequence_ = header.sequence;
        pending_position.install_batch_ = selection.install_batch;
        pending_position.valid_ = true;
    }
    if (use_scratch) {
        provider_.secure_erase(output);
    }
    if (result != Error::none) {
        return reject(result);
    }
    return result;
}

void CryptoSession::commit_receive_position(
    const PendingReceivePosition& pending_position) noexcept
{
    if (!pending_position.valid_) {
        return;
    }
    KeySlot* current = receive_slot(pending_position.selector_);
    ReceiveKeyHistory* history = receive_history(pending_position.selector_);
    ReceiveSelection selection;
    if (current != nullptr && history != nullptr) {
        if (current->ready()
            && history->current_install_batch
                == pending_position.install_batch_) {
            selection.slot = current;
            selection.accepted = &history->current_accepted;
            selection.unique = true;
        } else {
            for (std::size_t index = 0; index < history->size; ++index) {
                auto& generation = history->generations[index];
                if (generation.slot.ready()
                    && generation.install_batch
                        == pending_position.install_batch_) {
                    selection.slot = &generation.slot;
                    selection.accepted = &generation.accepted;
                    selection.unique = true;
                    break;
                }
            }
        }
    }
    if (selection.slot != nullptr) {
        selection.slot->received_payload = true;
    }
    commit_accepted_receive_position(selection, pending_position.sequence_);
}

std::span<const std::byte>
CryptoSession::pending_key_material() const noexcept
{
    return key_material_pending_
        ? pending_key_material_.view()
        : std::span<const std::byte>{};
}

std::span<const std::byte>
CryptoSession::key_material_response() const noexcept
{
    return key_material_response_.view();
}

} // namespace robotweax::srt
