// SPDX-License-Identifier: MIT
#include "peer_authentication.hpp"
#include "peer_authentication_test_hooks.hpp"
#include "robotweax/srt/socket_options.hpp"
#include <cstring>

#include "robotweax/srt/handshake.hpp"
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
#include "robotweax/srt/implementation_identity.hpp"
#endif

#include <algorithm>
#include <string_view>

namespace robotweax::srt::peer_authentication {
namespace {
constexpr std::string_view label = "RWSRT-PEERAUTH-1";
static_assert(label.size() == 16);
constexpr std::string_view ag1_label = "RWSRT-AG1-PEERAUTH-1";
static_assert(ag1_label.size() == 20);

bool zero(std::span<const std::byte> bytes) noexcept
{
    std::byte result {};
    for (const auto value : bytes)
        result |= value;
    return result == std::byte {};
}
bool key_size(std::uint8_t size) noexcept
{
    return size == 16 || size == 24 || size == 32;
}
std::string_view schedule_label(bool ag1) noexcept
{
    return ag1 ? ag1_label : label;
}
void copy_domain(std::string_view domain, std::span<std::byte> output) noexcept
{
    for (std::size_t i = 0; i < domain.size(); ++i)
        output[i] = std::byte {static_cast<unsigned char>(domain[i])};
}
std::uint16_t get16(std::span<const std::byte> input) noexcept
{
    return static_cast<std::uint16_t>(
        (std::to_integer<unsigned>(input[0]) << 8U)
        | std::to_integer<unsigned>(input[1]));
}
void put32(std::span<std::byte> output, std::uint32_t value) noexcept
{
    for (unsigned i = 0; i < 4; ++i)
        output[i] = std::byte(value >> (24U - 8U * i));
}
// NIST P-256 group order n and floor(n / 2), big-endian.
constexpr std::array<unsigned char, 32> group_order {0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
    0xfc, 0x63, 0x25, 0x51};
constexpr std::array<unsigned char, 32> half_group_order {0x7f, 0xff, 0xff,
    0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5,
    0x61, 0x7e, 0x31, 0x92, 0xa8};
struct Secret {
    CryptoProvider& provider;
    Digest bytes {};
    explicit Secret(CryptoProvider& p) noexcept
        : provider(p)
    {
    }
    ~Secret()
    {
        provider.secure_erase(bytes);
    }
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;
};
Error expand(CryptoProvider& provider, std::span<const std::byte, 32> root,
    unsigned number, std::span<const std::byte, 32> hash, bool ag1,
    std::span<std::byte, 32> output) noexcept
{
    // RFC 5869 Expand: all outputs fit in the first SHA-256 block.
    const auto domain = schedule_label(ag1);
    std::array<std::byte, 54> info {};
    copy_domain(domain, info);
    info[domain.size()] = std::byte(number);
    std::copy(hash.begin(), hash.end(), info.begin() + domain.size() + 1);
    info[domain.size() + 33] = std::byte {1};
    return provider.hmac_sha256(
        root, std::span {info}.first(domain.size() + 34), output);
}
Error confirm(CryptoProvider& provider, std::span<const std::byte, 32> key,
    std::span<const std::byte, 32> hash,
    std::span<const std::byte, 64> signature,
    std::span<std::byte, 32> output) noexcept
{
    std::array<std::byte, 96> bytes {};
    std::copy(hash.begin(), hash.end(), bytes.begin());
    std::copy(signature.begin(), signature.end(), bytes.begin() + 32);
    const auto error = provider.hmac_sha256(key, bytes, output);
    if (error != Error::none)
        provider.secure_erase(output);
    return error;
}

// Validate framing before copying. Preserve unknown records verbatim; reject
// legacy session-auth and KM records rather than mixing two key schedules.
Error inspect_message(std::span<const std::byte> input, Message expected,
    Record& record, std::size_t& record_offset) noexcept
{
    record_offset = 0;
    if (input.size() > maximum_payload_size)
        return Error::invalid_handshake_size;
    const auto decoded = decode_handshake_payload(input);
    if (!decoded)
        return decoded.error;
    if (decoded.handshake.version != handshake_version_5
        || !(
            decoded.handshake.extension_field & handshake_extension_flag_config)
        || (decoded.handshake.extension_field
            & handshake_extension_flag_key_material)
        || decoded.handshake.request
            != (expected == Message::confirmation
                    ? HandshakeRequest::agreement
                    : HandshakeRequest::conclusion))
        return Error::invalid_handshake_value;
    bool found = false;
    for (std::size_t offset = handshake_size; offset < input.size();) {
        if (input.size() - offset < 4)
            return Error::invalid_extension;
        const auto type = get16(input.subspan(offset, 2));
        const auto length =
            std::size_t(get16(input.subspan(offset + 2, 2))) * 4;
        offset += 4;
        if (length > input.size() - offset)
            return Error::invalid_extension;
        if (type == 3 || type == 4 || type == 0x7f10)
            return Error::invalid_extension;
        if (type == record_type) {
            if (found
                || decode_record(input.subspan(offset, length), record)
                    != Error::none
                || record.message != expected)
                return Error::invalid_extension;
            found = true;
            record_offset = offset;
        }
        offset += length;
    }
    if (!found)
        return Error::invalid_extension;
    return Error::none;
}
Error append_message(std::span<const std::byte> input, Message expected,
    bool zero_proofs, std::span<std::byte> output,
    std::size_t& written) noexcept
{
    written = 0;
    Record record;
    std::size_t record_offset = 0;
    const auto error = inspect_message(input, expected, record, record_offset);
    if (error != Error::none)
        return error;
    const auto proof_offset = expected == Message::offer
        ? 0
        : record_offset + (expected == Message::response ? 136 : 8);
    if (output.size() < 4 + input.size())
        return Error::buffer_too_small;
    put32(output.first(4), static_cast<std::uint32_t>(input.size()));
    std::copy(input.begin(), input.end(), output.begin() + 4);
    if (zero_proofs && proof_offset != 0)
        std::fill_n(output.subspan(4 + proof_offset).begin(), 96, std::byte {});
    written = 4 + input.size();
    return Error::none;
}
template <std::size_t prefix_size>
Error transcript(CryptoProvider& provider, std::string_view prefix,
    std::span<const std::byte> offer, std::span<const std::byte> response,
    std::span<const std::byte> confirmation, bool caller,
    std::span<std::byte, 32> output) noexcept
{
    // Fixed stack bound: three largest supported handshake payloads + framing.
    std::array<std::byte, prefix_size + 3 * (4 + maximum_payload_size)>
        buffer {};
    for (std::size_t i = 0; i < prefix_size; ++i)
        buffer[i] = std::byte {static_cast<unsigned char>(prefix[i])};
    std::size_t used = prefix_size;
    const std::array messages {offer, response, confirmation};
    for (unsigned i = 0; i < (caller ? 3U : 2U); ++i) {
        std::size_t written = 0;
        const auto error =
            append_message(messages[i], static_cast<Message>(i + 1),
                !(caller && i == 1), std::span {buffer}.subspan(used), written);
        if (error != Error::none) {
            provider.secure_erase(output);
            return error;
        }
        used += written;
    }
    const auto error = provider.sha256(std::span {buffer}.first(used), output);
    if (error != Error::none)
        provider.secure_erase(output);
    return error;
}
} // namespace

bool canonical_signature(std::span<const std::byte, 64> signature) noexcept
{
    // Signatures are public, so this comparison need not be constant time.
    const auto s = signature.last<32>();
    for (std::size_t i = 0; i < s.size(); ++i) {
        const auto value = std::to_integer<unsigned char>(s[i]);
        if (value != half_group_order[i])
            return value < half_group_order[i];
    }
    return true;
}
void canonicalize_signature(std::span<std::byte, 64> signature) noexcept
{
    if (canonical_signature(signature))
        return;
    const auto s = signature.last<32>();
    unsigned borrow = 0;
    for (std::size_t i = s.size(); i-- > 0;) {
        const unsigned subtrahend = std::to_integer<unsigned>(s[i]) + borrow;
        borrow = group_order[i] < subtrahend ? 1U : 0U;
        s[i] = std::byte(
            static_cast<unsigned char>(group_order[i] + 256U - subtrahend));
    }
}
std::size_t content_size(Message message) noexcept
{
    switch (message) {
    case Message::offer:
        return 136;
    case Message::response:
        return 232;
    case Message::confirmation:
        return 104;
    }
    return 0;
}
Error decode_record(std::span<const std::byte> content, Record& record) noexcept
{
    record = {};
    if (content.size() < 8)
        return Error::invalid_extension;
    const auto message =
        static_cast<Message>(std::to_integer<unsigned>(content[1]));
    const auto flags = std::to_integer<std::uint8_t>(content[3]);
    const auto length = std::to_integer<std::uint8_t>(content[5]);
    if (content_size(message) != content.size() || content[0] != std::byte {1}
        || content[2] != std::byte {1} || !valid_flags(flags)
        || content[4] != std::byte {2} || content[6] != std::byte {}
        || content[7] != std::byte {}
        || !(key_size(length) || (message == Message::offer && length == 0)))
        return Error::invalid_extension;
    if (message != Message::confirmation && zero(content.subspan(8, 32)))
        return Error::invalid_extension;
    record.message = message;
    record.flags = flags;
    record.key_length = length;
    if (message != Message::confirmation) {
        std::copy_n(content.begin() + 8, 32, record.nonce.begin());
        std::copy_n(content.begin() + 40, 64, record.public_key.begin());
        std::copy_n(content.begin() + 104, 32, record.key_identifier.begin());
    }
    if (message != Message::offer) {
        const auto offset = message == Message::response ? 136 : 8;
        std::copy_n(content.begin() + offset, 64, record.signature.begin());
        std::copy_n(
            content.begin() + offset + 64, 32, record.confirmation.begin());
    }
    return Error::none;
}
Error encode_record(const Record& record, std::span<std::byte> output,
    std::size_t& written) noexcept
{
    written = 0;
    const auto size = content_size(record.message);
    if (size == 0 || !valid_flags(record.flags)
        || !(key_size(record.key_length)
            || (record.message == Message::offer && record.key_length == 0))
        || (record.message != Message::confirmation && zero(record.nonce)))
        return Error::invalid_extension;
    if (output.size() < size)
        return Error::buffer_too_small;
    std::fill_n(output.begin(), size, std::byte {});
    output[0] = std::byte {1};
    output[1] = std::byte(static_cast<unsigned>(record.message));
    output[2] = std::byte {1};
    output[3] = std::byte {record.flags};
    output[4] = std::byte {2};
    output[5] = std::byte {record.key_length};
    if (record.message != Message::confirmation) {
        std::copy(record.nonce.begin(), record.nonce.end(), output.begin() + 8);
        std::copy(record.public_key.begin(), record.public_key.end(),
            output.begin() + 40);
        std::copy(record.key_identifier.begin(), record.key_identifier.end(),
            output.begin() + 104);
    }
    if (record.message != Message::offer) {
        const auto offset = record.message == Message::response ? 136 : 8;
        std::copy(record.signature.begin(), record.signature.end(),
            output.begin() + offset);
        std::copy(record.confirmation.begin(), record.confirmation.end(),
            output.begin() + offset + 64);
    }
    written = size;
    return Error::none;
}
Error listener_transcript(CryptoProvider& provider,
    std::span<const std::byte> offer, std::span<const std::byte> response,
    std::span<std::byte, 32> output) noexcept
{
    return transcript<label.size()>(
        provider, label, offer, response, {}, false, output);
}
Error caller_transcript(CryptoProvider& provider,
    std::span<const std::byte> offer, std::span<const std::byte> response,
    std::span<const std::byte> confirmation,
    std::span<std::byte, 32> output) noexcept
{
    return transcript<label.size()>(
        provider, label, offer, response, confirmation, true, output);
}
KeySchedule::~KeySchedule()
{
    reset();
}
void KeySchedule::reset() noexcept
{
    provider_.secure_erase(listener_key_);
    provider_.secure_erase(chaining_salt_);
    for (auto& key : keys_)
        provider_.secure_erase(key);
    listener_hash_ = {};
    caller_hash_ = {};
    key_length_ = 0;
    flags_ = 0;
    state_ = State::empty;
}
Error KeySchedule::start(std::span<const std::byte, 32> shared_secret,
    std::span<const std::byte, 32> listener_hash) noexcept
{
    if (state_ != State::empty) {
        reset();
        return Error::invalid_state;
    }
    Secret hs(provider_);
    const Digest salt {};
    auto error = provider_.hmac_sha256(salt, shared_secret, hs.bytes);
    if (error == Error::none)
        error =
            expand(provider_, hs.bytes, 1, listener_hash, ag1_, listener_key_);
    if (error == Error::none)
        error =
            expand(provider_, hs.bytes, 2, listener_hash, ag1_, chaining_salt_);
    if (error != Error::none) {
        reset();
        return error;
    }
    std::copy(
        listener_hash.begin(), listener_hash.end(), listener_hash_.begin());
    state_ = State::handshake;
    return Error::none;
}
Error KeySchedule::listener_confirmation(
    std::span<const std::byte, 64> signature,
    std::span<std::byte, 32> output) noexcept
{
    if (state_ != State::handshake) {
        provider_.secure_erase(output);
        return Error::invalid_state;
    }
    const auto error =
        confirm(provider_, listener_key_, listener_hash_, signature, output);
    if (error != Error::none)
        reset();
    return error;
}
Error KeySchedule::derive_authenticated_keys(
    std::span<const std::byte> passphrase,
    std::span<const std::byte, 32> caller_nonce,
    std::span<const std::byte, 32> listener_nonce,
    std::span<const std::byte, 32> caller_hash, std::uint8_t key_length,
    std::uint8_t flags) noexcept
{
    const bool passwordless = (flags & flag_passwordless) != 0;
    if (state_ != State::handshake || !valid_flags(flags)
        || (ag1_ && flags != 0)
        || (passwordless ? !passphrase.empty() : passphrase.empty())
        || !key_size(key_length) || zero(caller_nonce)
        || zero(listener_nonce)) {
        reset();
        return Error::invalid_state;
    }
    Secret psk(provider_), master(provider_);
    Error error = Error::none;
    if (!passwordless) {
        const auto domain = schedule_label(ag1_);
        std::array<std::byte, 84> salt {};
        copy_domain(domain, salt);
        std::copy(caller_nonce.begin(), caller_nonce.end(),
            salt.begin() + domain.size());
        std::copy(listener_nonce.begin(), listener_nonce.end(),
            salt.begin() + domain.size() + 32);
        error = provider_.pbkdf2_hmac_sha1(passphrase,
            std::span {salt}.first(domain.size() + 64), 2048, psk.bytes);
    }
    if (error == Error::none)
        error = provider_.hmac_sha256(chaining_salt_, psk.bytes, master.bytes);
    // Erase the chaining secret immediately, including provider-error paths.
    provider_.secure_erase(chaining_salt_);
    provider_.secure_erase(psk.bytes);
    provider_.secure_erase(listener_key_);
    const unsigned key_count = (flags & flag_acp1_controls) != 0 ? 6U : 4U;
    for (unsigned i = 0; error == Error::none && i < key_count; ++i)
        error =
            expand(provider_, master.bytes, i + 3, caller_hash, ag1_, keys_[i]);
    if (error != Error::none) {
        reset();
        return error;
    }
    // Expand's first block is truncated for AES-128/192 wrapping keys (key(5)/key(6)).
    for (unsigned i = 2; i < 4U; ++i)
        provider_.secure_erase(std::span {keys_[i]}.subspan(key_length));
    std::copy(caller_hash.begin(), caller_hash.end(), caller_hash_.begin());
    key_length_ = key_length;
    flags_ = flags;
    state_ = State::ready;
    return Error::none;
}
Error KeySchedule::caller_confirmation(std::span<const std::byte, 64> signature,
    std::span<std::byte, 32> output) noexcept
{
    if (state_ != State::ready) {
        provider_.secure_erase(output);
        return Error::invalid_state;
    }
    const auto error =
        confirm(provider_, keys_[0], caller_hash_, signature, output);
    if (error != Error::none)
        reset();
    return error;
}
std::span<const std::byte> KeySchedule::session_key() const noexcept
{
    return state_ == State::ready ? std::span<const std::byte>(keys_[1])
                                  : std::span<const std::byte> {};
}
std::span<const std::byte> KeySchedule::wrapping_key(bool caller) const noexcept
{
    return state_ == State::ready
        ? std::span<const std::byte>(keys_[caller ? 2 : 3]).first(key_length_)
        : std::span<const std::byte> {};
}
std::span<const std::byte> KeySchedule::control_key(bool caller) const noexcept
{
    return state_ == State::ready && (flags_ & flag_acp1_controls) != 0
        ? std::span<const std::byte>(keys_[caller ? 4 : 5])
        : std::span<const std::byte> {};
}
std::uint8_t KeySchedule::flags() const noexcept
{
    return state_ == State::ready ? flags_ : 0;
}
namespace {
bool same(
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
bool same_record(const Record& left, const Record& right) noexcept
{
    std::array<std::byte, 232> a {}, b {};
    std::size_t an = 0, bn = 0;
    return encode_record(left, a, an) == Error::none
        && encode_record(right, b, bn) == Error::none
        && same(std::span {a}.first(an), std::span {b}.first(bn));
}
Error exchange_message(std::span<const std::byte> input, Message message,
    Record& record, std::size_t& offset) noexcept
{
    auto error = inspect_message(input, message, record, offset);
    if (error != Error::none)
        return error;
    const auto handshake = decode_handshake_payload(input).handshake;
    if (handshake.encryption_field != record.key_length / 8
        || handshake.maximum_transmission_unit < 512
        || input.size() > handshake.maximum_transmission_unit - 64)
        return Error::invalid_handshake_value;
    return Error::none;
}
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
struct Ag1Flight {
    std::span<const std::byte> stream, group, creation, incarnation;
};

bool take_extension(std::span<const std::byte>& tail,
    HandshakeExtensionType type, HandshakeExtensionView& extension) noexcept
{
    const auto decoded = decode_extension(tail);
    if (!decoded || decoded.extension.type != type)
        return false;
    extension = decoded.extension;
    tail = tail.subspan(decoded.bytes_consumed);
    return true;
}

bool ag1_live_extensions(std::span<const std::byte>& tail, Message message,
    Ag1Flight& flight) noexcept
{
    HandshakeExtensionView extension;
    const auto hs_type = message == Message::offer
        ? HandshakeExtensionType::handshake_request
        : HandshakeExtensionType::handshake_response;
    if (!take_extension(tail, hs_type, extension)
        || extension.content.size() != handshake_extension_content_size)
        return false;
    const auto parameters = decode_handshake_parameters(extension);
    if (!parameters || (parameters.parameters.flags & ~ag1_live_flags) != 0
        || (parameters.parameters.flags
               & static_cast<std::uint32_t>(HandshakeExtensionFlag::crypt))
            == 0
        || !take_extension(tail, HandshakeExtensionType::stream_id, extension))
        return false;
    const auto stream = decode_extension_text(extension);
    if (!stream || stream.size == 0
        || extension.content.size() != ((stream.size + 3U) & ~std::size_t {3})
        || !std::ranges::all_of(std::span {stream.text}.subspan(stream.size,
                                    extension.content.size() - stream.size),
            [](char byte) {
                return byte == '\0';
            }))
        return false;
    flight.stream = extension.content;
    if (!take_extension(tail, HandshakeExtensionType::congestion, extension)
        || extension.content.size() != 4)
        return false;
    const auto congestion = decode_extension_text(extension);
    return congestion && congestion.view() == "live";
}

bool ag1_binding_matches(const HandshakeExtensionView& extension,
    Message message, const Ag1Binding& binding, bool create,
    Ag1Flight& flight) noexcept
{
    const auto bytes = extension.content;
    if (bytes.size() != 80 || get16(bytes.first(2)) != 1
        || bytes[2] != std::byte(static_cast<unsigned>(message))
        || bytes[3] != (create ? std::byte {1} : std::byte {2})
        || bytes[4] != std::byte {2} || bytes[5] != std::byte(binding.slot)
        || !zero(bytes.subspan(6, 2)) || get16(bytes.subspan(40, 2)) != 32
        || !zero(bytes.subspan(42, 6))
        || !same(bytes.subspan(48), binding.context))
        return false;
    flight.creation = bytes.subspan(8, 16);
    flight.incarnation = bytes.subspan(24, 16);
    if (create)
        return !zero(flight.creation)
            && zero(flight.incarnation) == (message == Message::offer);
    return zero(flight.creation)
        && same(flight.incarnation, binding.incarnation);
}

bool inspect_ag1(std::span<const std::byte> input, Message message,
    const Ag1Binding& binding, bool create, Ag1Flight& flight) noexcept
{
    const auto header = decode_handshake_payload(input);
    const bool confirmation = message == Message::confirmation;
    const auto flags = handshake_extension_flag_config
        | (confirmation ? 0U : handshake_extension_flag_handshake);
    if (!header || header.handshake.extension_field != flags
        || header.handshake.encryption_field != 4)
        return false;
    auto tail = input.subspan(handshake_size);
    if (!confirmation && !ag1_live_extensions(tail, message, flight))
        return false;
    HandshakeExtensionView extension;
    if (!take_extension(tail, HandshakeExtensionType::group, extension)
        || extension.content.size() != group_membership_content_size)
        return false;
    const auto group = decode_group_membership(extension);
    if (!group
        || group.membership.group_id
            != (message == Message::response ? binding.listener_group
                                             : binding.caller_group)
        || group.membership.type != GroupType::backup
        || group.membership.flags != 0 || group.membership.weight > 32767)
        return false;
    flight.group = extension.content;
    if (!take_extension(tail, ag1_record_type, extension)
        || !ag1_binding_matches(extension, message, binding, create, flight)
        || !take_extension(
            tail, HandshakeExtensionType::peer_authentication, extension))
        return false;
    return tail.empty()
        || (!confirmation
            && take_extension(tail,
                HandshakeExtensionType::implementation_identity, extension)
            && tail.empty()
            && decode_implementation_identity(extension.content).available());
}
#endif
std::span<const std::byte> signed_message(bool caller, bool ag1,
    const Digest& hash, std::array<std::byte, 160>& output) noexcept
{
    const std::string_view context = ag1
        ? (caller ? "Robotweax SRT AG1 peer authentication 1, caller"
                  : "Robotweax SRT AG1 peer authentication 1, listener")
        : (caller ? "Robotweax SRT peer authentication 1, caller"
                  : "Robotweax SRT peer authentication 1, listener");
    std::fill_n(output.begin(), 64, std::byte {0x20});
    for (std::size_t i = 0; i < context.size(); ++i)
        output[64 + i] = std::byte(static_cast<unsigned char>(context[i]));
    output[64 + context.size()] = std::byte {};
    std::copy(hash.begin(), hash.end(), output.data() + 65 + context.size());
    return std::span {output}.first(65 + context.size() + hash.size());
}
Error replace_record(std::span<std::byte> output, std::size_t offset,
    const Record& record) noexcept
{
    std::size_t written = 0;
    return encode_record(
        record, output.subspan(offset, content_size(record.message)), written);
}
}
Error validate_payload(
    std::span<const std::byte> input, Message expected) noexcept
{
    Record record;
    std::size_t offset = 0;
    return exchange_message(input, expected, record, offset);
}

void Exchange::Flight::assign(std::span<const std::byte> input) noexcept
{
    std::copy(input.begin(), input.end(), bytes.begin());
    size = input.size();
}
std::span<const std::byte> Exchange::Flight::view() const noexcept
{
    return std::span {bytes}.first(size);
}
Exchange::~Exchange()
{
    abort();
}
void Exchange::abort() noexcept
{
    identity_.reset();
    ephemeral_.reset();
    schedule_.reset();
    for (auto& flight : flights_)
        flight.size = 0;
    peer_ = {};
    expected_flags_ = 0;
    state_ = State::failed;
}
Error Exchange::fail(Error error) noexcept
{
    abort();
    return error;
}
Error Exchange::reject_unverified_confirmation(Error error) noexcept
{
    // Nothing here has been authenticated, so a sender that can reach the
    // pending child must not be able to end it with one datagram. Local
    // failures, and an exhausted allowance, still end the attempt.
    const bool local = error == Error::cryptographic_failure
        || error == Error::unsupported || error == Error::invalid_state
        || error == Error::buffer_too_small;
    if (local || ++invalid_confirmations_ >= 4)
        return fail(error);
    return error;
}
Error Exchange::configure(std::span<const std::byte, 32> identity,
    std::span<const std::byte> pins,
    std::span<const Digest> validated_identifiers,
    std::uint8_t expected_flags) noexcept
{
    if (state_ != State::fresh)
        return Error::invalid_state;
    if (!valid_flags(expected_flags) || (ag1_ && expected_flags != 0)
        || pins.empty() || pins.size() % 64 != 0 || pins.size() > 16 * 64
        || (!validated_identifiers.empty()
            && validated_identifiers.size() != pins.size() / 64))
        return fail(Error::invalid_key_material);
    expected_flags_ = expected_flags;
    auto error = provider_.import_p256_key(identity, identity_);
    if (error != Error::none || !identity_)
        return fail(
            error == Error::none ? Error::cryptographic_failure : error);
    std::array<std::byte, 64> own_public {};
    error = identity_->public_key(own_public);
    if (error == Error::none)
        error = provider_.sha256(own_public, identity_identifier_);
    if (error != Error::none)
        return fail(error);
    pin_count_ = pins.size() / 64;
    for (std::size_t i = 0; i < pin_count_; ++i) {
        std::copy_n(pins.data() + i * 64, 64, pins_[i].begin());
        if (!validated_identifiers.empty()) {
            pin_identifiers_[i] = validated_identifiers[i];
            continue;
        }
        error = provider_.validate_p256_public_key(pins_[i]);
        if (error == Error::none)
            error = provider_.sha256(pins_[i], pin_identifiers_[i]);
        if (error != Error::none)
            return fail(error);
    }
    state_ = State::configured;
    return Error::none;
}
Error Exchange::configure_ag1(std::span<const std::byte, 32> identity,
    std::span<const std::byte> pins, const Ag1Binding& binding) noexcept
{
    return configure_ag1_profile(identity, pins, binding, false);
}

Error Exchange::configure_ag1_create(std::span<const std::byte, 32> identity,
    std::span<const std::byte> pins, const Ag1Binding& binding) noexcept
{
    return configure_ag1_profile(identity, pins, binding, true);
}

Error Exchange::configure_ag1_profile(std::span<const std::byte, 32> identity,
    std::span<const std::byte> pins, const Ag1Binding& binding,
    bool create) noexcept
{
    const auto error = select_ag1(binding, create);
    return error == Error::none ? configure(identity, pins) : error;
}

Error Exchange::select_ag1(const Ag1Binding& binding, bool create) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
    if (state_ != State::fresh || ag1_)
        return Error::invalid_state;
    if (binding.slot > 1 || zero(binding.incarnation) != create
        || (binding.caller_group & group_handle_mask) == 0
        || (binding.listener_group & group_handle_mask) == 0)
        return fail(Error::invalid_key_material);
    ag1_ = binding;
    ag1_create_ = create;
    schedule_.set_ag1(true);
    return Error::none;
#else
    (void)binding;
    (void)create;
    return Error::unsupported;
#endif
}

Error Exchange::make_ag1_create_id() noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
    if (ag1_create_) {
        const auto error = provider_.random_bytes(ag1_local_id_);
        if (error != Error::none || zero(ag1_local_id_))
            return Error::cryptographic_failure;
    }
#endif
    return Error::none;
}

std::optional<Ag1CreateIds> Exchange::ag1_create_ids(
    Message flight) const noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
    if (!ag1_create_ || state_ == State::failed || zero(ag1_local_id_))
        return std::nullopt;
    if (flight == Message::offer)
        return caller_
            ? std::optional {Ag1CreateIds {.creation = ag1_local_id_}}
            : std::nullopt;
    if ((caller_ && flight != Message::confirmation)
        || (!caller_ && flight != Message::response))
        return std::nullopt;
    Ag1Flight previous;
    if (!inspect_ag1(flights_[caller_ ? 1 : 0].view(),
            caller_ ? Message::response : Message::offer, *ag1_, true,
            previous))
        return std::nullopt;
    Ag1CreateIds ids;
    std::ranges::copy(previous.creation, ids.creation.begin());
    if (caller_)
        std::ranges::copy(previous.incarnation, ids.incarnation.begin());
    else
        ids.incarnation = ag1_local_id_;
    return ids;
#else
    (void)flight;
    return std::nullopt;
#endif
}

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
Error Exchange::encode_create_response_binding(
    std::span<std::byte, extension_header_size + 80> output) const noexcept
{
    if (state_ != State::response_prepared || !ag1_create_)
        return Error::invalid_state;
    return encode_live_binding(Message::response, output);
}

Error Exchange::encode_live_binding(Message flight,
    std::span<std::byte, extension_header_size + 80> output) const noexcept
{
    if (!ag1_)
        return Error::invalid_state;
    Ag1CreateIds ids {.incarnation = ag1_->incarnation};
    if (ag1_create_) {
        const auto selected = ag1_create_ids(flight);
        if (!selected)
            return Error::invalid_state;
        ids = *selected;
    }

    // The generic encoder deliberately does not recognize this private type.
    constexpr auto type = static_cast<std::uint16_t>(ag1_record_type);
    std::ranges::fill(output, std::byte {});
    output[0] = std::byte(type >> 8U);
    output[1] = std::byte(type & 0xffU);
    output[3] = std::byte {20};
    auto content = output.subspan<extension_header_size>();
    content[1] = std::byte {1}; // Binding revision.
    content[2] = std::byte(static_cast<unsigned>(flight));
    content[3] = std::byte(ag1_create_ ? 1 : 2);
    content[4] = std::byte {2}; // Backup.
    content[5] = std::byte(ag1_->slot);
    std::ranges::copy(ids.creation, content.begin() + 8);
    std::ranges::copy(ids.incarnation, content.begin() + 24);
    content[41] = std::byte {32}; // Context length, big endian.
    std::ranges::copy(ag1_->context, content.begin() + 48);
    return Error::none;
}
#endif

Error Exchange::inspect_flight(std::span<const std::byte> input,
    Message message, Record& record, std::size_t& offset) const noexcept
{
    const auto error = exchange_message(input, message, record, offset);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
    if (error == Error::none && ag1_) {
        Ag1Flight flight, offer;
        if (record.flags != 0 || record.key_length != 32
            || !inspect_ag1(input, message, *ag1_, ag1_create_, flight))
            return Error::invalid_extension;
        if (ag1_create_ && message == Message::offer && caller_
            && !same(flight.creation, ag1_local_id_))
            return Error::invalid_extension;
        if (message != Message::offer) {
            const auto first = flights_[0].view();
            if (!inspect_ag1(first, Message::offer, *ag1_, ag1_create_, offer))
                return Error::invalid_state;
            if (ag1_create_ && !same(flight.creation, offer.creation))
                return Error::invalid_extension;
            if (ag1_create_ && message == Message::response && !caller_
                && !same(flight.incarnation, ag1_local_id_))
                return Error::invalid_extension;
            if (ag1_create_ && message == Message::confirmation) {
                Ag1Flight response;
                if (!inspect_ag1(flights_[1].view(), Message::response, *ag1_,
                        true, response))
                    return Error::invalid_state;
                if (!same(flight.incarnation, response.incarnation))
                    return Error::invalid_extension;
            }
            if (message == Message::response
                && !same(offer.stream, flight.stream))
                return Error::invalid_extension;
            // M3 echoes M1's Group and H, apart from request and extension flags.
            if (message == Message::confirmation
                && (!same(offer.group, flight.group)
                    || !same(first.first(6), input.first(6))
                    || !same(first.subspan(8, 12), input.subspan(8, 12))
                    || !same(first.subspan(24, 24), input.subspan(24, 24))))
                return Error::invalid_extension;
        }
    }
#endif
    return error;
}

Error Exchange::hash_flights(
    std::span<const std::byte> input, bool caller_proof, Digest& hash) noexcept
{
    const auto offer = flights_[0].view();
    const auto response = caller_proof ? flights_[1].view() : input;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
    if (ag1_)
        return transcript<ag1_label.size()>(provider_, ag1_label, offer,
            response, caller_proof ? input : std::span<const std::byte> {},
            caller_proof, hash);
#endif
    return caller_proof
        ? caller_transcript(provider_, offer, response, input, hash)
        : listener_transcript(provider_, offer, response, hash);
}
Error Exchange::select_peer(const Digest& identifier) noexcept
{
    for (std::size_t i = 0; i < pin_count_; ++i) {
        if (same(identifier, pin_identifiers_[i])) {
            peer_ = pins_[i];
            return Error::none;
        }
    }
    return Error::authentication_failure;
}
Error Exchange::make_share(Record& record) noexcept
{
    auto error = provider_.random_bytes(record.nonce);
    if (error != Error::none || zero(record.nonce))
        return Error::cryptographic_failure;
    error = provider_.generate_p256_key(ephemeral_);
    if (error != Error::none)
        return error;
    if (!ephemeral_)
        return Error::cryptographic_failure;
    record.key_identifier = identity_identifier_;
    return ephemeral_->public_key(record.public_key);
}
Error Exchange::establish(const Record& peer, const Digest& hash) noexcept
{
    if (!ephemeral_)
        return Error::invalid_state;
    Secret shared(provider_);
    auto error = ephemeral_->agree(peer.public_key, shared.bytes);
    ephemeral_.reset();
    if (error == Error::none)
        error = schedule_.start(shared.bytes, hash);
    return error;
}
Error Exchange::prepare_offer(std::uint8_t length, Record& output) noexcept
{
    output = {};
    if (!caller_ || state_ != State::configured)
        return Error::invalid_state;
    if ((ag1_ && length != 32) || (length != 0 && !key_size(length)))
        return fail(Error::invalid_key_material);
    offer_.message = Message::offer;
    offer_.flags = expected_flags_;
    offer_.key_length = length;
    auto error = make_ag1_create_id();
    if (error == Error::none)
        error = make_share(offer_);
    if (error != Error::none)
        return fail(error);
    output = offer_;
    state_ = State::offer_prepared;
    return Error::none;
}
Error Exchange::bind_offer(std::span<const std::byte> input) noexcept
{
    if (!caller_ || state_ != State::offer_prepared)
        return Error::invalid_state;
    Record record;
    std::size_t offset = 0;
    const auto error = inspect_flight(input, Message::offer, record, offset);
    if (error != Error::none)
        return fail(error);
    if (!same_record(record, offer_))
        return fail(Error::invalid_key_material);
    flights_[0].assign(input);
    state_ = State::offered;
    return Error::none;
}
Error Exchange::prepare_response(std::span<const std::byte> input,
    std::uint8_t local_length, Record& output) noexcept
{
    output = {};
    if (caller_)
        return Error::invalid_state;
    if (state_ == State::response_prepared || state_ == State::responded
        || state_ == State::ready) {
        if (!same(input, flights_[0].view()))
            return Error::invalid_state;
        output = response_;
        return Error::none;
    }
    if (state_ != State::configured)
        return Error::invalid_state;
    if (local_length != 0 && !key_size(local_length))
        return fail(Error::invalid_key_material);
    std::size_t offset = 0;
    auto error = inspect_flight(input, Message::offer, offer_, offset);
    if (error == Error::none && offer_.flags != expected_flags_)
        error = Error::authentication_failure;
    if (error == Error::none)
        error = select_peer(offer_.key_identifier);
    if (error == Error::none)
        error = provider_.validate_p256_public_key(offer_.public_key);
    if (error == Error::none)
        error = make_ag1_create_id();
    if (error != Error::none)
        return fail(error);
    flights_[0].assign(input);
    response_.message = Message::response;
    response_.flags = expected_flags_;
    response_.key_length = offer_.key_length ? offer_.key_length
        : local_length                       ? local_length
                                             : 16;
    error = make_share(response_);
    if (error != Error::none)
        return fail(error);
    output = response_;
    state_ = State::response_prepared;
    return Error::none;
}
Error Exchange::seal_response(std::span<std::byte> input) noexcept
{
    if (caller_)
        return Error::invalid_state;
    if (state_ == State::responded || state_ == State::ready)
        return same(input, flights_[1].view()) ? Error::none
                                               : Error::invalid_state;
    if (state_ != State::response_prepared)
        return Error::invalid_state;
    Record record;
    std::size_t offset = 0;
    auto error = inspect_flight(input, Message::response, record, offset);
    if (error != Error::none)
        return fail(error);
    if (!same_record(record, response_))
        return fail(Error::invalid_key_material);
    Digest hash {};
    error = hash_flights(input, false, hash);
    if (error == Error::none)
        error = establish(offer_, hash);
    std::array<std::byte, 160> message {};
    if (error == Error::none)
        error = identity_->sign_sha256(
            signed_message(false, ag1_.has_value(), hash, message),
            response_.signature);
    identity_.reset();
    if (error == Error::none)
        canonicalize_signature(response_.signature);
    if (error == Error::none)
        error = schedule_.listener_confirmation(
            response_.signature, response_.confirmation);
    if (error == Error::none)
        error = replace_record(input, offset, response_);
    if (error != Error::none)
        return fail(error);
    flights_[1].assign(input);
    state_ = State::responded;
    return Error::none;
}
Error Exchange::prepare_confirmation(
    std::span<const std::byte> input, Record& output) noexcept
{
    output = {};
    if (!caller_)
        return Error::invalid_state;
    if (state_ == State::confirmation_prepared || state_ == State::ready) {
        if (!same(input, flights_[1].view()))
            return Error::invalid_state;
        output = confirmation_;
        return Error::none;
    }
    if (state_ != State::offered)
        return Error::invalid_state;
    std::size_t offset = 0;
    auto error = inspect_flight(input, Message::response, response_, offset);
    if (error != Error::none)
        return fail(error);
    if (response_.flags != expected_flags_)
        return fail(Error::authentication_failure);
    if (offer_.key_length != 0 && response_.key_length != offer_.key_length)
        return fail(Error::invalid_key_material);
    error = select_peer(response_.key_identifier);
    if (error == Error::none)
        error = provider_.validate_p256_public_key(response_.public_key);
    Digest hash {}, tag {};
    if (error == Error::none)
        error = hash_flights(input, false, hash);
    if (error == Error::none)
        error = establish(response_, hash);
    if (error == Error::none)
        error = schedule_.listener_confirmation(response_.signature, tag);
    if (error != Error::none)
        return fail(error);
    const bool response_confirmed = same(tag, response_.confirmation);
    provider_.secure_erase(tag);
    if (!response_confirmed)
        return fail(Error::authentication_failure);
    if (!canonical_signature(response_.signature))
        return fail(Error::authentication_failure);
    std::array<std::byte, 160> message {};
    error = provider_.verify_p256_sha256(peer_,
        signed_message(false, ag1_.has_value(), hash, message),
        response_.signature);
    if (error != Error::none)
        return fail(error);
    flights_[1].assign(input);
    confirmation_.message = Message::confirmation;
    confirmation_.flags = expected_flags_;
    confirmation_.key_length = response_.key_length;
    output = confirmation_;
    state_ = State::confirmation_prepared;
    return Error::none;
}
Error Exchange::seal_confirmation(
    std::span<std::byte> input, std::span<const std::byte> passphrase) noexcept
{
    if (!caller_)
        return Error::invalid_state;
    if (state_ == State::ready)
        return same(input, flights_[2].view()) ? Error::none
                                               : Error::invalid_state;
    if (state_ != State::confirmation_prepared)
        return Error::invalid_state;
    Record record;
    std::size_t offset = 0;
    auto error = inspect_flight(input, Message::confirmation, record, offset);
    if (error != Error::none)
        return fail(error);
    if (!same_record(record, confirmation_))
        return fail(Error::invalid_key_material);
    Digest hash {};
    error = hash_flights(input, true, hash);
    if (error == Error::none)
        error = schedule_.derive_authenticated_keys(passphrase, offer_.nonce,
            response_.nonce, hash, response_.key_length, expected_flags_);
    std::array<std::byte, 160> message {};
    if (error == Error::none)
        error = identity_->sign_sha256(
            signed_message(true, ag1_.has_value(), hash, message),
            confirmation_.signature);
    identity_.reset();
    if (error == Error::none)
        canonicalize_signature(confirmation_.signature);
    if (error == Error::none)
        error = schedule_.caller_confirmation(
            confirmation_.signature, confirmation_.confirmation);
    if (error == Error::none)
        error = replace_record(input, offset, confirmation_);
    if (error != Error::none)
        return fail(error);
    flights_[2].assign(input);
    state_ = State::ready;
    return Error::none;
}
Error Exchange::accept_confirmation(std::span<const std::byte> input,
    std::span<const std::byte> passphrase) noexcept
{
    if (caller_)
        return Error::invalid_state;
    if (state_ == State::ready)
        return same(input, flights_[2].view()) ? Error::none
                                               : Error::invalid_state;
    if (state_ != State::responded)
        return Error::invalid_state;
    Record record;
    std::size_t offset = 0;
    auto error = inspect_flight(input, Message::confirmation, record, offset);
    if (error == Error::none && record.flags != expected_flags_)
        error = Error::authentication_failure;
    if (error == Error::none && record.key_length != response_.key_length)
        error = Error::invalid_key_material;
    Digest hash {}, tag {};
    if (error == Error::none)
        error = hash_flights(input, true, hash);
    // A non-canonical s is an invalid signature: it is rejected before the
    // verification and never reaches the passphrase-dependent tag check.
    if (error == Error::none && !canonical_signature(record.signature))
        error = Error::authentication_failure;
    std::array<std::byte, 160> message {};
    if (error == Error::none)
        error = provider_.verify_p256_sha256(peer_,
            signed_message(true, ag1_.has_value(), hash, message),
            record.signature);
    if (error != Error::none)
        return reject_unverified_confirmation(error);
    // Never evaluate a passphrase-dependent proof before the pinned signature.
    error = schedule_.derive_authenticated_keys(passphrase, offer_.nonce,
        response_.nonce, hash, response_.key_length, expected_flags_);
    if (error == Error::none)
        error = schedule_.caller_confirmation(record.signature, tag);
    // The expected tag depends on the passphrase; never leave it on the stack.
    const bool confirmed =
        error == Error::none && same(tag, record.confirmation);
    provider_.secure_erase(tag);
    if (error != Error::none)
        return fail(error);
    if (!confirmed)
        return fail(Error::authentication_failure);
    confirmation_ = record;
    flights_[2].assign(input);
    state_ = State::ready;
    return Error::none;
}
bool Exchange::failed() const noexcept
{
    return state_ == State::failed;
}
bool Exchange::ready_for_key_exchange() const noexcept
{
    return state_ == State::ready;
}
std::span<const std::byte> Exchange::cached(Message message) const noexcept
{
    const auto index = static_cast<unsigned>(message);
    return index >= 1 && index <= 3 ? flights_[index - 1].view()
                                    : std::span<const std::byte> {};
}
std::span<const std::byte> Exchange::peer_public_key() const noexcept
{
    return ready_for_key_exchange() ? std::span<const std::byte>(peer_)
                                    : std::span<const std::byte> {};
}
std::span<const std::byte> Exchange::session_key() const noexcept
{
    return ready_for_key_exchange() ? schedule_.session_key()
                                    : std::span<const std::byte> {};
}
std::span<const std::byte> Exchange::wrapping_key(bool caller) const noexcept
{
    return ready_for_key_exchange() ? schedule_.wrapping_key(caller)
                                    : std::span<const std::byte> {};
}
std::span<const std::byte> Exchange::control_key(bool caller) const noexcept
{
    return ready_for_key_exchange() ? schedule_.control_key(caller)
                                    : std::span<const std::byte> {};
}
std::uint8_t Exchange::agreed_flags() const noexcept
{
    return ready_for_key_exchange() ? schedule_.flags() : 0;
}
bool Exchange::acp1_controls_enabled() const noexcept
{
    return ready_for_key_exchange()
        && (schedule_.flags() & flag_acp1_controls) != 0;
}
bool Exchange::passwordless() const noexcept
{
    return ready_for_key_exchange()
        && (schedule_.flags() & flag_passwordless) != 0;
}
bool Exchange::group_bound() const noexcept
{
    return ready_for_key_exchange()
        && (schedule_.flags() & flag_group_bound) != 0;
}

} // namespace robotweax::srt::peer_authentication

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
namespace robotweax::srt {
PeerAuthenticationCredentials::~PeerAuthenticationCredentials()
{
    clear();
}
PeerAuthenticationCredentials& PeerAuthenticationCredentials::operator=(
    const PeerAuthenticationCredentials& other) noexcept
{
    if (this != &other) {
        clear();
        identity_ = other.identity_;
        trusted_ = other.trusted_;
        trusted_identifiers_ = other.trusted_identifiers_;
        trusted_size_ = other.trusted_size_;
        has_identity_ = other.has_identity_;
    }
    return *this;
}
void PeerAuthenticationCredentials::clear() noexcept
{
    forget_identity();
    trusted_.fill(std::byte {});
    trusted_identifiers_ = {};
    trusted_size_ = 0;
}
void PeerAuthenticationCredentials::forget_identity() noexcept
{
    default_crypto_provider().secure_erase(identity_);
    has_identity_ = false;
}
bool PeerAuthenticationCredentials::trusts(
    std::span<const std::byte, 32> identifier) const noexcept
{
    unsigned matched = 0;
    for (std::size_t i = 0; i < trusted_size_ / 64; ++i) {
        unsigned difference = 0;
        for (std::size_t j = 0; j < identifier.size(); ++j)
            difference |= std::to_integer<unsigned>(
                identifier[j] ^ trusted_identifiers_[i][j]);
#if defined(__GNUC__) || defined(__clang__)
        asm volatile("" : "+r"(difference));
#endif
        matched |= static_cast<unsigned>(difference == 0);
    }
    return matched != 0;
}
Error PeerAuthenticationCredentials::set_identity(
    std::span<const std::byte> key) noexcept
{
    if (key.size() != identity_.size())
        return Error::invalid_state;
    std::unique_ptr<P256Key> validated;
    const auto error = default_crypto_provider().import_p256_key(
        std::span<const std::byte, 32>(key.data(), 32), validated);
    if (error != Error::none)
        return error;
    if (!validated)
        return Error::cryptographic_failure;
    default_crypto_provider().secure_erase(identity_);
    std::copy(key.begin(), key.end(), identity_.begin());
    has_identity_ = true;
    return Error::none;
}
Error PeerAuthenticationCredentials::set_trusted(
    std::span<const std::byte> keys) noexcept
{
    if (keys.empty() || keys.size() > trusted_.size() || keys.size() % 64 != 0)
        return Error::invalid_state;
    // Validate and hash once here; handshakes reuse the identifiers instead
    // of repeating public-key checks for every connection attempt.
    std::array<std::array<std::byte, 32>, 16> identifiers {};
    for (std::size_t i = 0; i < keys.size(); i += 64) {
        const std::span<const std::byte, 64> key(keys.data() + i, 64);
        auto error = default_crypto_provider().validate_p256_public_key(key);
        if (error == Error::none)
            error = default_crypto_provider().sha256(key, identifiers[i / 64]);
        if (error != Error::none)
            return error;
    }
    trusted_identifiers_ = identifiers;
    // memmove also permits replacing the set with a subspan returned by trusted().
    std::memmove(trusted_.data(), keys.data(), keys.size());
    trusted_size_ = keys.size();
    std::fill(trusted_.begin() + trusted_size_, trusted_.end(), std::byte {});
    return Error::none;
}
Error PeerAuthenticationCredentials::configure(
    peer_authentication::Exchange& exchange,
    std::uint8_t expected_flags) const noexcept
{
    if (!complete())
        return Error::invalid_state;
    return exchange.configure(identity_, trusted(),
        std::span {trusted_identifiers_}.first(trusted_size_ / 64),
        expected_flags);
}
Error SocketOptions::validate_peer_authentication_setup(
    bool listener_provisional_child, bool ag1, bool group_bound) const noexcept
{
    if (!peer_authentication_required_)
        return Error::none;
    if (!peer_authentication_configured() || !enforced_encryption_
        || crypto_mode_ != CryptoMode::aes_gcm || rendezvous_
        || experimental_acp1_ || maximum_segment_size_ < 512)
        return Error::invalid_state;
    if (ag1 && group_bound)
        return Error::invalid_state;
    const auto crypto_cfg = crypto_configuration();
    const std::uint32_t minimum_refresh = group_bound
        ? effective_group_bound_peer_auth_minimum_refresh_rate()
        : effective_peer_auth_minimum_refresh_rate();
    const std::uint32_t maximum_refresh = group_bound
        ? maximum_group_bound_peer_auth_key_refresh_rate
        : maximum_key_refresh_rate;
    if (crypto_cfg.refresh_rate_packets < minimum_refresh
        || crypto_cfg.refresh_rate_packets > maximum_refresh
        || crypto_cfg.preannouncement_packets == 0U
        || crypto_cfg.preannouncement_packets
            > (crypto_cfg.refresh_rate_packets - 1U) / 2U)
        return Error::invalid_state;
    if (ag1) {
        if (peer_authentication_mode_ != PeerAuthenticationMode::hybrid_psk
            || peer_authentication_compat_no_acp1_ || !session_authentication_
            || (passphrase_size_ == 0U && !passphrase_forgotten_))
            return Error::invalid_state;
        return Error::none;
    }
    if (group_bound && peer_authentication_compat_no_acp1_)
        return Error::invalid_state;
    if (!peer_authentication_wire_flags(group_bound).has_value())
        return Error::invalid_state;
    if (peer_authentication_mode_ == PeerAuthenticationMode::passwordless) {
        if (passphrase_size_ != 0U || passphrase_forgotten_
            || peer_authentication_compat_no_acp1_)
            return Error::invalid_state;
        if (listener_provisional_child && peer_authentication_pin_count() != 1U)
            return Error::invalid_state;
        return Error::none;
    }
    // HYBRID_PSK (default)
    if (!session_authentication_
        || (passphrase_size_ == 0U && !passphrase_forgotten_))
        return Error::invalid_state;
    if (peer_authentication_compat_no_acp1_ && listener_provisional_child
        && peer_authentication_pin_count() != 1U)
        return Error::invalid_state;
    return Error::none;
}
Error SocketOptions::configure_peer_authentication(
    peer_authentication::Exchange& exchange, bool group_bound) const noexcept
{
    if (!peer_authentication_required_)
        return Error::invalid_state;
    const bool ag1 = exchange.is_ag1();
    if (ag1 && group_bound)
        return Error::invalid_state;
    const bool listener_child = !exchange.is_caller() && !ag1;
    const auto valid =
        validate_peer_authentication_setup(listener_child, ag1, group_bound);
    if (valid != Error::none)
        return valid;
    const auto wire_flags = peer_authentication_wire_flags(group_bound);
    if (!ag1 && !wire_flags)
        return Error::invalid_state;
    const auto flags = ag1 ? std::uint8_t {0} : *wire_flags;
    return peer_authentication_credentials_.configure(exchange, flags);
}
} // namespace robotweax::srt
#endif
