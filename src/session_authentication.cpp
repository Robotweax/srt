#include "robotweax/srt/session_authentication.hpp"

#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/standby_rtt.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
#include "compat/hybrid/hybrid_control.hpp"
#endif

#include <algorithm>
#include <limits>

namespace robotweax::srt {
namespace {
bool hybrid_version(std::uint8_t version) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    return version == hybrid_control_session_version;
#else
    (void)version;
    return false;
#endif
}
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
bool control_version(std::uint8_t version) noexcept
{
    return is_acp1_session_version(version) || hybrid_version(version);
}
#endif
bool zero(std::span<const std::byte> bytes) noexcept
{
    std::byte value {};
    for (const auto byte : bytes)
        value |= byte;
    return value == std::byte {};
}
bool equal(
    std::span<const std::byte> left, std::span<const std::byte> right) noexcept
{
    if (left.size() != right.size())
        return false;
    unsigned difference = 0;
    for (std::size_t i = 0; i < left.size(); ++i)
        difference |= std::to_integer<unsigned>(left[i] ^ right[i]);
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
void put64(std::span<std::byte, 8> out, std::uint64_t value) noexcept
{
    for (unsigned i = 0; i < 8; ++i)
        out[i] = std::byte(value >> (56U - 8U * i));
}
std::uint64_t get64(std::span<const std::byte, 8> in) noexcept
{
    std::uint64_t value = 0;
    for (const auto byte : in)
        value = (value << 8U) | std::to_integer<unsigned>(byte);
    return value;
}
constexpr std::array<std::byte, 16> domain_label {std::byte {'R'},
    std::byte {'W'}, std::byte {'S'}, std::byte {'R'}, std::byte {'T'},
    std::byte {'-'}, std::byte {'S'}, std::byte {'E'}, std::byte {'S'},
    std::byte {'S'}, std::byte {'I'}, std::byte {'O'}, std::byte {'N'},
    std::byte {'-'}, std::byte {'2'}, std::byte {0}};
}

bool SessionAuthenticationParameters::is_offer() const noexcept
{
    return !zero(caller_nonce) && zero(listener_nonce) && zero(proof);
}
bool SessionAuthenticationParameters::is_proof() const noexcept
{
    return !zero(caller_nonce) && !zero(listener_nonce) && !zero(proof);
}
bool SessionAuthenticationParameters::matches(
    const SessionAuthenticationParameters& peer) const noexcept
{
    return version == peer.version
        && (static_cast<unsigned>(equal(caller_nonce, peer.caller_nonce))
               & static_cast<unsigned>(
                   equal(listener_nonce, peer.listener_nonce))
               & static_cast<unsigned>(equal(proof, peer.proof)))
        != 0;
}
void SessionAuthentication::prepare_mac_contexts() noexcept
{
    clear_mac_contexts();
    (void)provider_.make_hmac_sha256(key_, mac_context_);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    const bool controls = control_version(parameters_.version)
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        || peer_authentication_acp1_
#endif
        ;
    if (controls) {
        (void)provider_.make_hmac_sha256(
            caller_control_key_, caller_control_mac_context_);
        (void)provider_.make_hmac_sha256(
            listener_control_key_, listener_control_mac_context_);
    }
#endif
}

void SessionAuthentication::clear_mac_contexts() noexcept
{
    mac_context_.reset();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    caller_control_mac_context_.reset();
    listener_control_mac_context_.reset();
#endif
}

SessionAuthentication::~SessionAuthentication()
{
    clear_mac_contexts();
    provider_.secure_erase(key_);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    provider_.secure_erase(caller_control_key_);
    provider_.secure_erase(listener_control_key_);
#endif
    provider_.secure_erase(last_sent_);
    provider_.secure_erase(last_received_);
}
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
Error SessionAuthentication::import_peer_key(bool caller,
    std::span<const std::byte, 32> key, bool ag1,
    std::span<const std::byte> caller_control_key,
    std::span<const std::byte> listener_control_key) noexcept
{
    if (started_)
        return Error::invalid_state;
    const bool has_controls =
        !caller_control_key.empty() || !listener_control_key.empty();
    if (has_controls) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        if (ag1 || caller_control_key.size() != 32U
            || listener_control_key.size() != 32U)
            return Error::invalid_state;
        std::copy(caller_control_key.begin(), caller_control_key.end(),
            caller_control_key_.begin());
        std::copy(listener_control_key.begin(), listener_control_key.end(),
            listener_control_key_.begin());
        peer_authentication_acp1_ = true;
#else
        return Error::unsupported;
#endif
    }
    std::copy(key.begin(), key.end(), key_.begin());
    caller_ = caller;
    parameters_.version = session_authentication_version;
    started_ = ready_ = peer_authentication_ = true;
    peer_authentication_ag1_ = ag1;
    prepare_mac_contexts();
    return Error::none;
}
#endif
Error SessionAuthentication::start(bool caller, std::uint8_t version) noexcept
{
    if (version != session_authentication_version
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
        && !is_acp1_session_version(version) && !hybrid_version(version)
#endif
    )
        return Error::invalid_state;
    if (started_)
        return Error::invalid_state;
    caller_ = caller;
    parameters_.version = version;
    auto& nonce =
        caller ? parameters_.caller_nonce : parameters_.listener_nonce;
    const auto result = provider_.random_bytes(nonce);
    if (result != Error::none || zero(nonce)) {
        provider_.secure_erase(nonce);
        return Error::cryptographic_failure;
    }
    started_ = true;
    return Error::none;
}
Error SessionAuthentication::establish(std::span<const std::byte> passphrase,
    const SessionAuthenticationParameters& peer, std::uint32_t local_socket_id,
    std::uint32_t peer_socket_id, std::uint32_t local_cookie,
    std::uint32_t peer_cookie,
    std::span<const std::byte> group_context) noexcept
{
    if (!started_ || ready_ || passphrase.empty() || !local_socket_id
        || !peer_socket_id)
        return Error::invalid_state;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_version(parameters_.version) && hybrid_revoked_)
        return Error::invalid_state;
#endif
    const bool rendezvous =
        parameters_.version == acp1_rendezvous_session_version
        || parameters_.version == acp1_group_rendezvous_session_version;
    if (rendezvous
            ? (!local_cookie || !peer_cookie || local_cookie == peer_cookie)
            : (local_cookie != 0 || peer_cookie != 0))
        return Error::invalid_key_material;
    const auto context_size = parameters_.version == acp1_group_session_version
        ? acp1_group_context_size
        : parameters_.version == acp1_group_rendezvous_session_version
        ? acp1_group_rendezvous_context_size
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        : hybrid_version(parameters_.version) ? hybrid_control_context_size
#endif
                                              : 0U;
    if (group_context.size() != context_size)
        return Error::invalid_key_material;
    if (peer.version != parameters_.version)
        return Error::invalid_key_material;
    if (caller_) {
        if (!equal(peer.caller_nonce, parameters_.caller_nonce)
            || zero(peer.listener_nonce))
            return Error::invalid_key_material;
    } else {
        if (!peer.is_offer())
            return Error::invalid_key_material;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    compat::hybrid::Context hybrid_context;
    if (hybrid_version(parameters_.version)
        && !compat::hybrid::decode(group_context, hybrid_context))
        return Error::invalid_key_material;
    std::array<std::byte, 112 + hybrid_control_context_size> salt {};
#else
    std::array<std::byte, 112 + acp1_group_rendezvous_context_size> salt {};
#endif
    const auto& caller_nonce =
        caller_ ? parameters_.caller_nonce : peer.caller_nonce;
    const auto& listener_nonce =
        caller_ ? peer.listener_nonce : parameters_.listener_nonce;
    std::copy(domain_label.begin(), domain_label.end(), salt.begin());
    salt[14] =
        std::byte {static_cast<unsigned char>('0' + parameters_.version)};
    std::copy(caller_nonce.begin(), caller_nonce.end(), salt.begin() + 16);
    std::copy(listener_nonce.begin(), listener_nonce.end(), salt.begin() + 48);
    put64(std::span {salt}.subspan<80, 8>(),
        caller_ ? local_socket_id : peer_socket_id);
    put64(std::span {salt}.subspan<88, 8>(),
        caller_ ? peer_socket_id : local_socket_id);
    if (rendezvous) {
        put64(std::span {salt}.subspan<96, 8>(),
            caller_ ? local_cookie : peer_cookie);
        put64(std::span {salt}.subspan<104, 8>(),
            caller_ ? peer_cookie : local_cookie);
    }
    const auto context_offset = rendezvous ? 112U : 96U;
    std::copy(group_context.begin(), group_context.end(),
        salt.begin() + context_offset);
    const auto salt_size = context_offset + group_context.size();
    std::array<std::byte, 32> candidate_key {};
    const auto result = provider_.pbkdf2_hmac_sha1(
        passphrase, std::span {salt}.first(salt_size), 2048, candidate_key);
    if (result != Error::none) {
        provider_.secure_erase(candidate_key);
        return result;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    std::array<std::byte, 32> candidate_caller_control {};
    std::array<std::byte, 32> candidate_listener_control {};
    if (control_version(parameters_.version)) {
        // RFC 5869 single-block Expand, with the session root as PRK.
        std::array<std::byte, 18> info {};
        constexpr char label[] = "RWSRT-ACP1-1";
        for (std::size_t i = 0; i < sizeof(label) - 1; ++i)
            info[i] = std::byte {static_cast<unsigned char>(label[i])};
        info[17] = std::byte {1};
        for (const bool caller : {true, false}) {
            info[16] = std::byte {static_cast<unsigned char>(caller ? 1 : 2)};
            const auto derived = provider_.hmac_sha256(candidate_key, info,
                caller ? candidate_caller_control : candidate_listener_control);
            if (derived != Error::none) {
                provider_.secure_erase(candidate_key);
                provider_.secure_erase(candidate_caller_control);
                provider_.secure_erase(candidate_listener_control);
                return derived;
            }
        }
    }
#endif
    if (caller_) {
        parameters_.listener_nonce = peer.listener_nonce;
    } else {
        parameters_.caller_nonce = peer.caller_nonce;
    }
    key_ = candidate_key;
    provider_.secure_erase(candidate_key);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    if (control_version(parameters_.version)) {
        caller_control_key_ = candidate_caller_control;
        listener_control_key_ = candidate_listener_control;
        provider_.secure_erase(candidate_caller_control);
        provider_.secure_erase(candidate_listener_control);
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_version(parameters_.version)) {
        std::copy(group_context.begin(), group_context.end(),
            hybrid_context_.begin());
        hybrid_local_socket_id_ = local_socket_id;
        hybrid_peer_socket_id_ = peer_socket_id;
    }
#endif
    ready_ = true;
    prepare_mac_contexts();
    return Error::none;
}
Error SessionAuthentication::retract_unverified() noexcept
{
    if (!caller_ || !ready_ || hybrid_version(parameters_.version)
        || sent_counter_ || received_counter_ || fec_sent_counter_
        || fec_received_counter_)
        return Error::invalid_state;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_)
        return Error::invalid_state;
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    if (control_sent_counter_ || control_received_counter_)
        return Error::invalid_state;
    provider_.secure_erase(caller_control_key_);
    provider_.secure_erase(listener_control_key_);
#endif
    clear_mac_contexts();
    provider_.secure_erase(key_);
    provider_.secure_erase(parameters_.listener_nonce);
    provider_.secure_erase(parameters_.proof);
    ready_ = false;
    return Error::none;
}

Error SessionAuthentication::establish_and_verify(
    std::span<const std::byte> passphrase,
    const SessionAuthenticationParameters& peer,
    std::span<const std::byte> initial_material, std::uint32_t local_socket_id,
    std::uint32_t peer_socket_id, std::uint32_t local_cookie,
    std::uint32_t peer_cookie, std::span<const std::byte> group_context,
    std::span<const std::byte> transcript) noexcept
{
    if (!started_ || ready_ || !caller_ || passphrase.empty()
        || !local_socket_id || !peer_socket_id)
        return Error::invalid_state;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_)
        return Error::invalid_state;
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_version(parameters_.version) && hybrid_revoked_)
        return Error::invalid_state;
#endif
    if (!transcript.empty()
        && (!is_acp1_session_version(parameters_.version)
            || transcript.size() > acp1_maximum_transcript_size))
        return Error::invalid_state;
    const bool rendezvous =
        parameters_.version == acp1_rendezvous_session_version
        || parameters_.version == acp1_group_rendezvous_session_version;
    if (rendezvous
            ? (!local_cookie || !peer_cookie || local_cookie == peer_cookie)
            : (local_cookie != 0 || peer_cookie != 0))
        return Error::invalid_key_material;
    const auto context_size = parameters_.version == acp1_group_session_version
        ? acp1_group_context_size
        : parameters_.version == acp1_group_rendezvous_session_version
        ? acp1_group_rendezvous_context_size
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        : hybrid_version(parameters_.version) ? hybrid_control_context_size
#endif
                                              : 0U;
    auto maximum_material = last_sent_.size();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_version(parameters_.version))
        maximum_material = hybrid_control_maximum_proof_material;
#endif
    if (group_context.size() != context_size
        || initial_material.size() > maximum_material
        || peer.version != parameters_.version || !peer.is_proof()
        || !equal(peer.caller_nonce, parameters_.caller_nonce))
        return Error::invalid_key_material;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    compat::hybrid::Context hybrid_context;
    if (hybrid_version(parameters_.version)
        && !compat::hybrid::decode(group_context, hybrid_context))
        return Error::invalid_key_material;
    std::array<std::byte, 112 + hybrid_control_context_size> salt {};
#else
    std::array<std::byte, 112 + acp1_group_rendezvous_context_size> salt {};
#endif
    std::copy(domain_label.begin(), domain_label.end(), salt.begin());
    salt[14] =
        std::byte {static_cast<unsigned char>('0' + parameters_.version)};
    std::copy(parameters_.caller_nonce.begin(), parameters_.caller_nonce.end(),
        salt.begin() + 16);
    std::copy(peer.listener_nonce.begin(), peer.listener_nonce.end(),
        salt.begin() + 48);
    put64(std::span {salt}.subspan<80, 8>(), local_socket_id);
    put64(std::span {salt}.subspan<88, 8>(), peer_socket_id);
    if (rendezvous) {
        put64(std::span {salt}.subspan<96, 8>(), local_cookie);
        put64(std::span {salt}.subspan<104, 8>(), peer_cookie);
    }
    const auto context_offset = rendezvous ? 112U : 96U;
    std::copy(group_context.begin(), group_context.end(),
        salt.begin() + context_offset);
    const auto salt_size = context_offset + group_context.size();
    std::array<std::byte, 32> candidate_key {};
    const auto result = provider_.pbkdf2_hmac_sha1(
        passphrase, std::span {salt}.first(salt_size), 2048, candidate_key);
    if (result != Error::none) {
        provider_.secure_erase(candidate_key);
        return result;
    }
    std::array<std::byte, 32> expected_proof {};
    const Error mac_result = handshake_mac(
        candidate_key, false, initial_material, transcript, expected_proof);
    const bool valid =
        mac_result == Error::none && equal(expected_proof, peer.proof);
    provider_.secure_erase(expected_proof);
    if (!valid) {
        provider_.secure_erase(candidate_key);
        return mac_result == Error::none ? Error::invalid_key_material
                                         : mac_result;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    std::array<std::byte, 32> candidate_caller_control {};
    std::array<std::byte, 32> candidate_listener_control {};
    if (control_version(parameters_.version)) {
        std::array<std::byte, 18> info {};
        constexpr char label[] = "RWSRT-ACP1-1";
        for (std::size_t i = 0; i < sizeof(label) - 1; ++i)
            info[i] = std::byte {static_cast<unsigned char>(label[i])};
        info[17] = std::byte {1};
        for (const bool caller : {true, false}) {
            info[16] = std::byte {static_cast<unsigned char>(caller ? 1 : 2)};
            const auto derived = provider_.hmac_sha256(candidate_key, info,
                caller ? candidate_caller_control : candidate_listener_control);
            if (derived != Error::none) {
                provider_.secure_erase(candidate_key);
                provider_.secure_erase(candidate_caller_control);
                provider_.secure_erase(candidate_listener_control);
                return derived;
            }
        }
    }
#endif
    parameters_.listener_nonce = peer.listener_nonce;
    key_ = candidate_key;
    provider_.secure_erase(candidate_key);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    if (control_version(parameters_.version)) {
        caller_control_key_ = candidate_caller_control;
        listener_control_key_ = candidate_listener_control;
        provider_.secure_erase(candidate_caller_control);
        provider_.secure_erase(candidate_listener_control);
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_version(parameters_.version)) {
        std::copy(group_context.begin(), group_context.end(),
            hybrid_context_.begin());
        hybrid_local_socket_id_ = local_socket_id;
        hybrid_peer_socket_id_ = peer_socket_id;
        hybrid_peer_confirmed_ = true;
    }
#endif
    ready_ = true;
    prepare_mac_contexts();
    return Error::none;
}

Error SessionAuthentication::mac_with_key(std::span<const std::byte, 32> key,
    std::uint8_t domain, bool caller, std::uint64_t counter,
    std::span<const std::byte> input, std::span<std::byte, 32> output) noexcept
{
    auto maximum = last_sent_.size();
    if (domain == 5) {
        if (!is_acp1_session_version(parameters_.version))
            return Error::invalid_state;
        maximum = acp1_maximum_transcript_size;
    } else if (domain == 6) {
        if (!is_acp1_session_version(parameters_.version))
            return Error::invalid_state;
        maximum = 32U + 2U + last_sent_.size();
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    else if (hybrid_version(parameters_.version)) {
        maximum = hybrid_control_maximum_proof_material;
    }
#endif
    if (input.size() > maximum)
        return Error::invalid_state;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    constexpr std::size_t scratch_payload = std::max(
        acp1_maximum_transcript_size, hybrid_control_maximum_proof_material);
#else
    constexpr std::size_t scratch_payload = acp1_maximum_transcript_size;
#endif
    std::array<std::byte, 32 + scratch_payload> bytes {};
    std::size_t prefix = 16U;
    std::copy(domain_label.begin(), domain_label.end(), bytes.begin());
    bytes[14] =
        std::byte {static_cast<unsigned char>('0' + parameters_.version)};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_) {
        if (peer_authentication_ag1_) {
            constexpr char label[] = "RWSRT-AG1-PEERAUTH-1";
            prefix = sizeof(label) - 1;
            for (std::size_t i = 0; i < prefix; ++i)
                bytes[i] = std::byte {static_cast<unsigned char>(label[i])};
        } else {
            constexpr char label[] = "RWSRT-PEERAUTH-1";
            prefix = sizeof(label) - 1;
            for (std::size_t i = 0; i < prefix; ++i)
                bytes[i] = std::byte {static_cast<unsigned char>(label[i])};
        }
    }
#endif
    bytes[prefix] = std::byte {domain};
    bytes[prefix + 1U] = static_cast<std::byte>(caller ? 1U : 2U);
    put64(std::span {bytes}.subspan(prefix + 2U, 8U).first<8>(), counter);
    bytes[prefix + 10U] = std::byte(input.size() >> 8U);
    bytes[prefix + 11U] = std::byte(input.size());
    std::copy(input.begin(), input.end(), bytes.begin() + prefix + 12U);
    return provider_.hmac_sha256(
        key, std::span {bytes}.first(prefix + 12U + input.size()), output);
}

Error SessionAuthentication::handshake_mac(std::span<const std::byte, 32> key,
    bool caller, std::span<const std::byte> initial_material,
    std::span<const std::byte> transcript,
    std::span<std::byte, 32> output) noexcept
{
    if (transcript.empty())
        return mac_with_key(key, 1, caller, 0, initial_material, output);
    if (!is_acp1_session_version(parameters_.version)
        || initial_material.size() > last_sent_.size()
        || transcript.size() > acp1_maximum_transcript_size)
        return Error::invalid_state;
    std::array<std::byte, 32> transcript_digest {};
    const Error digested =
        mac_with_key(key, 5, caller, 0, transcript, transcript_digest);
    if (digested != Error::none) {
        provider_.secure_erase(transcript_digest);
        return digested;
    }
    std::array<std::byte, 32 + 2 + 128> combined {};
    std::copy(
        transcript_digest.begin(), transcript_digest.end(), combined.begin());
    provider_.secure_erase(transcript_digest);
    combined[32] = std::byte(initial_material.size() >> 8U);
    combined[33] = std::byte(initial_material.size());
    std::copy(initial_material.begin(), initial_material.end(),
        combined.begin() + 34);
    const Error result = mac_with_key(key, 6, caller, 0,
        std::span {combined}.first(34 + initial_material.size()), output);
    provider_.secure_erase(combined);
    return result;
}

Error SessionAuthentication::mac(std::uint8_t domain, bool caller,
    std::uint64_t counter, std::span<const std::byte> input,
    std::span<std::byte, 32> output) noexcept
{
    if (!ready_)
        return Error::invalid_state;
    return mac_with_key(key_, domain, caller, counter, input, output);
}

Error SessionAuthentication::handshake_proof(bool caller,
    std::span<const std::byte> initial_material,
    SessionAuthenticationParameters& output,
    std::span<const std::byte> transcript) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_)
        return Error::invalid_state;
#endif
    if (!ready_)
        return Error::invalid_state;
    output = parameters_;
    if (hybrid_version(parameters_.version) && caller != caller_)
        return Error::invalid_state;
    return handshake_mac(
        key_, caller, initial_material, transcript, output.proof);
}

bool SessionAuthentication::verify_handshake(bool caller,
    std::span<const std::byte> initial_material,
    const SessionAuthenticationParameters& peer,
    std::span<const std::byte> transcript) noexcept
{
    if (!ready_ || (hybrid_version(parameters_.version) && caller == caller_))
        return false;
    auto expected = parameters_;
    const bool valid = handshake_mac(key_, caller, initial_material, transcript,
                           expected.proof)
            == Error::none
        && expected.matches(peer);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (valid && hybrid_version(parameters_.version))
        hybrid_peer_confirmed_ = true;
#endif
    return valid;
}
Error SessionAuthentication::seal(bool response,
    std::span<const std::byte> material, std::span<std::byte> output,
    std::size_t& written) noexcept
{
    written = 0;
    if (hybrid_version(parameters_.version) || !ready_ || material.empty()
        || material.size() > last_sent_.size()
        || output.size() < material.size() + authenticated_key_overhead)
        return Error::invalid_state;
    auto counter = response ? received_counter_ : sent_counter_;
    const bool changed = !response
        && !equal(material, std::span {last_sent_}.first(last_sent_size_));
    if (changed) {
        if (counter == std::numeric_limits<std::uint64_t>::max())
            return Error::invalid_state;
        ++counter;
    }
    if (counter == 0)
        return Error::invalid_state;
    std::array<std::byte, 32> tag {};
    const auto result = mac(response ? 3 : 2, caller_, counter, material, tag);
    if (result != Error::none)
        return result;
    put64(output.first<8>(), counter);
    std::copy(material.begin(), material.end(), output.begin() + 8);
    std::copy(
        tag.begin(), tag.end(), output.subspan(8 + material.size()).begin());
    if (changed) {
        std::copy(material.begin(), material.end(), last_sent_.begin());
        last_sent_size_ = material.size();
        sent_counter_ = counter;
    }
    written = material.size() + authenticated_key_overhead;
    return Error::none;
}
bool SessionAuthentication::open(bool response,
    std::span<const std::byte> input,
    std::span<const std::byte>& material) noexcept
{
    material = {};
    if (hybrid_version(parameters_.version) || !ready_
        || input.size() <= authenticated_key_overhead
        || input.size() > last_received_.size() + authenticated_key_overhead)
        return false;
    const auto counter = get64(input.first<8>());
    const auto payload =
        input.subspan(8, input.size() - authenticated_key_overhead);
    if (counter == 0
        || (response ? counter != sent_counter_ : counter < received_counter_))
        return false;
    std::array<std::byte, 32> tag {};
    if (mac(response ? 3 : 2, !caller_, counter, payload, tag) != Error::none
        || !equal(tag, input.last<32>()))
        return false;
    if (!response) {
        if (counter == received_counter_
            && !equal(
                payload, std::span {last_received_}.first(last_received_size_)))
            return false;
        std::copy(payload.begin(), payload.end(), last_received_.begin());
        last_received_size_ = payload.size();
        received_counter_ = counter;
    }
    material = payload;
    return true;
}
Error SessionAuthentication::fec_mac(bool caller, std::uint64_t counter,
    const DataHeader& header, std::span<const std::byte> parity,
    std::span<std::byte, 32> output) noexcept
{
    if (!ready_ || parity.empty()
        || parity.size()
            > maximum_data_payload_size - authenticated_fec_overhead
        || header.message_number != 0U)
        return Error::invalid_state;
    std::array<std::byte, 32 + packet_header_size> header_bytes {};
    std::size_t prefix = 16U;
    std::copy(domain_label.begin(), domain_label.end(), header_bytes.begin());
    header_bytes[14] =
        std::byte {static_cast<unsigned char>('0' + parameters_.version)};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_) {
        if (peer_authentication_ag1_) {
            constexpr char label[] = "RWSRT-AG1-PEERAUTH-1";
            prefix = sizeof(label) - 1;
            for (std::size_t i = 0; i < prefix; ++i)
                header_bytes[i] =
                    std::byte {static_cast<unsigned char>(label[i])};
        } else {
            constexpr char label[] = "RWSRT-PEERAUTH-1";
            prefix = sizeof(label) - 1;
            for (std::size_t i = 0; i < prefix; ++i)
                header_bytes[i] =
                    std::byte {static_cast<unsigned char>(label[i])};
        }
    }
#endif
    header_bytes[prefix] = std::byte {4};
    header_bytes[prefix + 1U] = static_cast<std::byte>(caller ? 1U : 2U);
    put64(
        std::span {header_bytes}.subspan(prefix + 2U, 8U).first<8>(), counter);
    header_bytes[prefix + 10U] = std::byte(parity.size() >> 8U);
    header_bytes[prefix + 11U] = std::byte(parity.size());
    MutablePacketView packet;
    packet.kind = PacketKind::data;
    packet.data = header;
    const auto encoded = encode_packet(packet,
        std::span {header_bytes}.subspan(prefix + 12U, packet_header_size));
    if (!encoded)
        return encoded.error;
    const std::size_t header_size = prefix + 12U + packet_header_size;
    if (mac_context_ != nullptr) {
        const std::array<std::span<const std::byte>, 2> chunks {
            std::span {header_bytes}.first(header_size),
            parity,
        };
        return mac_context_->compute(chunks, output);
    }
    std::array<std::byte, 32 + packet_header_size + maximum_data_payload_size>
        bytes;
    std::copy_n(header_bytes.begin(), header_size, bytes.begin());
    std::copy(parity.begin(), parity.end(), bytes.begin() + header_size);
    return provider_.hmac_sha256(
        key_, std::span {bytes}.first(header_size + parity.size()), output);
}

Error SessionAuthentication::seal_fec(const DataHeader& header,
    std::span<const std::byte> parity, std::span<std::byte> output,
    std::size_t& written) noexcept
{
    written = 0;
    if (hybrid_version(parameters_.version)
        || fec_sent_counter_ == std::numeric_limits<std::uint64_t>::max()
        || output.size() < parity.size() + authenticated_fec_overhead)
        return Error::invalid_state;
    const auto counter = fec_sent_counter_ + 1;
    std::array<std::byte, 32> tag {};
    const auto result = fec_mac(caller_, counter, header, parity, tag);
    if (result != Error::none)
        return result;
    put64(output.first<8>(), counter);
    std::copy(parity.begin(), parity.end(), output.begin() + 8);
    std::copy(
        tag.begin(), tag.end(), output.subspan(8 + parity.size()).begin());
    fec_sent_counter_ = counter;
    written = parity.size() + authenticated_fec_overhead;
    return Error::none;
}

bool SessionAuthentication::open_fec(const DataHeader& header,
    std::span<const std::byte> input,
    std::span<const std::byte>& parity) noexcept
{
    parity = {};
    if (hybrid_version(parameters_.version)
        || input.size() <= authenticated_fec_overhead
        || input.size() > maximum_data_payload_size)
        return false;
    const auto counter = get64(input.first<8>());
    if (counter == 0)
        return false;
    const auto age =
        counter <= fec_received_counter_ ? fec_received_counter_ - counter : 0;
    if (counter <= fec_received_counter_
        && (age >= 64 || (fec_received_bitmap_ & (std::uint64_t {1} << age))))
        return false;
    const auto body =
        input.subspan(8, input.size() - authenticated_fec_overhead);
    std::array<std::byte, 32> tag {};
    if (fec_mac(!caller_, counter, header, body, tag) != Error::none
        || !equal(tag, input.last<32>()))
        return false;
    // Only a valid MAC may move the receive window.
    if (counter > fec_received_counter_) {
        const auto advance = counter - fec_received_counter_;
        fec_received_bitmap_ =
            advance >= 64 ? 1U : (fec_received_bitmap_ << advance) | 1U;
        fec_received_counter_ = counter;
    } else {
        fec_received_bitmap_ |= std::uint64_t {1} << age;
    }
    parity = body;
    return true;
}
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
namespace {
bool acp1_control(const PacketView& packet, std::uint8_t version) noexcept
{
    if (packet.kind != PacketKind::control
        || !has_valid_control_payload_shape(packet.payload))
        return false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_version(version)) {
        compat::hybrid::Message message;
        return packet.control.type == ControlType::user_defined
            && packet.control.subtype == compat::hybrid::control_subtype
            && packet.control.type_specific == 0
            && compat::hybrid::decode(packet.payload, message);
    }
#endif
    if (packet.control.type == ControlType::handshake)
        return false;
    if (packet.control.type == ControlType::user_defined)
        return packet.control.subtype == authenticated_key_request_subtype
            || packet.control.subtype == authenticated_key_response_subtype
            || ((version == acp1_group_session_version
                    || version == acp1_group_rendezvous_session_version)
                && packet.control.subtype == standby_rtt_subtype);
    return packet.control.subtype == 0;
}
}
bool SessionAuthentication::acp1_controls_active() const noexcept
{
    if (!ready_)
        return false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_acp1_)
        return true;
#endif
    return is_acp1_session_version(parameters_.version);
}
bool SessionAuthentication::control_ready() const noexcept
{
    if (!ready_)
        return false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (peer_authentication_acp1_)
        return true;
#endif
    if (!control_version(parameters_.version))
        return false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_version(parameters_.version))
        return hybrid_peer_confirmed_;
#endif
    return true;
}
Error SessionAuthentication::control_mac(bool caller,
    std::span<const std::byte> wire, std::span<std::byte, 32> tag) noexcept
{
    if (!control_ready() || wire.size() > 1500U - 32U)
        return Error::invalid_state;
    // Keys already separate session, profile and direction. This domain
    // additionally separates envelope tags from key expansion.
    static constexpr std::array<std::byte, 16> label_bytes {
        std::byte {'R'},
        std::byte {'W'},
        std::byte {'S'},
        std::byte {'R'},
        std::byte {'T'},
        std::byte {'-'},
        std::byte {'A'},
        std::byte {'C'},
        std::byte {'P'},
        std::byte {'1'},
        std::byte {'-'},
        std::byte {'M'},
        std::byte {'A'},
        std::byte {'C'},
        std::byte {0},
        std::byte {0},
    };
    const auto& context =
        caller ? caller_control_mac_context_ : listener_control_mac_context_;
    if (context != nullptr) {
        const std::array<std::span<const std::byte>, 2> chunks {
            label_bytes,
            wire,
        };
        return context->compute(chunks, tag);
    }
    std::array<std::byte, 16 + 1500> input;
    std::copy(label_bytes.begin(), label_bytes.end(), input.begin());
    std::copy(wire.begin(), wire.end(), input.begin() + 16);
    return provider_.hmac_sha256(
        caller ? caller_control_key_ : listener_control_key_,
        std::span {input}.first(16 + wire.size()), tag);
}
Error SessionAuthentication::seal_control(std::span<const std::byte> packet,
    std::span<std::byte> output, std::size_t& written) noexcept
{
    written = 0;
    if (!control_ready()
        || packet.size() > 1500U - authenticated_control_overhead
        || output.size() < packet.size() + authenticated_control_overhead
        || control_sent_counter_ == std::numeric_limits<std::uint64_t>::max())
        return Error::invalid_state;
    const auto decoded = decode_packet(packet);
    if (!decoded || !acp1_control(decoded.packet, parameters_.version))
        return Error::invalid_control_type;
    const auto counter = control_sent_counter_ + 1;
    std::array<std::byte, 1500> wire {};
    MutablePacketView outer;
    outer.kind = PacketKind::control;
    outer.control = decoded.packet.control;
    outer.control.type = ControlType::user_defined;
    outer.control.subtype = authenticated_control_subtype;
    outer.control.type_specific = 0;
    // Encode only the outer header; build the authenticated payload below.
    if (!encode_packet(outer, wire))
        return Error::invalid_state;
    wire[19] = std::byte {1}; // u32 envelope version, network order
    put64(std::span {wire}.subspan<20, 8>(), counter);
    std::copy(packet.begin(), packet.end(),
        wire.begin() + authenticated_control_inner_offset);
    const auto tag_offset = authenticated_control_inner_offset + packet.size();
    const auto result = control_mac(caller_, std::span {wire}.first(tag_offset),
        std::span {wire}.subspan(tag_offset, 32).first<32>());
    if (result != Error::none)
        return result;
    written = packet.size() + authenticated_control_overhead;
    std::copy_n(wire.begin(), written, output.begin());
    control_sent_counter_ = counter;
    return Error::none;
}
bool SessionAuthentication::open_control(
    const PacketView& envelope, PacketView& packet) noexcept
{
    packet = {};
    if (!control_ready() || envelope.kind != PacketKind::control
        || envelope.control.type != ControlType::user_defined
        || envelope.control.subtype != authenticated_control_subtype
        || envelope.control.type_specific != 0
        || envelope.payload.size() < 12U + packet_header_size + 4U + 32U
        || envelope.payload.size() > 1500U - packet_header_size
        || envelope.payload[0] != std::byte {0}
        || envelope.payload[1] != std::byte {0}
        || envelope.payload[2] != std::byte {0}
        || envelope.payload[3] != std::byte {1})
        return false;
    const auto counter = get64(envelope.payload.subspan<4, 8>());
    if (counter == 0)
        return false;
    if (counter <= control_received_counter_) {
        const auto age = control_received_counter_ - counter;
        if (age >= 64U
            || (control_received_bitmap_ & (std::uint64_t {1} << age)) != 0)
            return false;
    }
    const auto inner_bytes =
        envelope.payload.subspan(12, envelope.payload.size() - 44);
    const auto decoded = decode_packet(inner_bytes);
    if (!decoded || !acp1_control(decoded.packet, parameters_.version)
        || decoded.packet.control.timestamp != envelope.control.timestamp
        || decoded.packet.control.destination_socket_id
            != envelope.control.destination_socket_id)
        return false;
    std::array<std::byte, 1500> wire {};
    const auto encoded = encode_packet(
        {.kind = PacketKind::control,
            .control = envelope.control,
            .payload = envelope.payload.first(envelope.payload.size() - 32)},
        wire);
    std::array<std::byte, 32> expected {};
    if (!encoded
        || control_mac(!caller_, std::span {wire}.first(encoded.bytes_written),
               expected)
            != Error::none
        || !equal(expected, envelope.payload.last<32>()))
        return false;
    // Commit replay state only after authentication. A forged large counter
    // cannot move the window and suppress subsequent legitimate controls.
    if (counter > control_received_counter_) {
        const auto distance = counter - control_received_counter_;
        control_received_bitmap_ =
            distance >= 64U ? 1U : (control_received_bitmap_ << distance) | 1U;
        control_received_counter_ = counter;
    } else {
        control_received_bitmap_ |= std::uint64_t {1}
            << (control_received_counter_ - counter);
    }
    packet = decoded.packet;
    return true;
}
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
bool SessionAuthentication::hybrid_control_ready(
    bool caller, std::span<const std::byte> context) const noexcept
{
    return hybrid_version(parameters_.version) && ready_
        && hybrid_peer_confirmed_ && caller == caller_
        && equal(context, hybrid_context_);
}
bool SessionAuthentication::claim_hybrid_control(
    bool caller, std::span<const std::byte> context) noexcept
{
    if (!hybrid_control_ready(caller, context) || hybrid_claimed_
        || control_sent_counter_ || control_received_counter_)
        return false;
    hybrid_claimed_ = true;
    return true;
}
void SessionAuthentication::revoke_hybrid_control() noexcept
{
    if (!hybrid_version(parameters_.version))
        return;
    ready_ = false;
    hybrid_revoked_ = true;
    hybrid_peer_confirmed_ = false;
    hybrid_claimed_ = true;
    clear_mac_contexts();
    provider_.secure_erase(key_);
    provider_.secure_erase(caller_control_key_);
    provider_.secure_erase(listener_control_key_);
}
#endif

} // namespace robotweax::srt
