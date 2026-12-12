// SPDX-License-Identifier: MIT
#include "peer_authentication.hpp"
#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/handshake_extensions.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <span>

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
namespace {
struct Ag1FuzzKeys {
    std::array<std::byte, 32> listener_scalar {};
    std::array<std::byte, 64> caller_public {};
    robotweax::srt::peer_authentication::Digest caller_id {};
    std::array<std::byte, 144> offer_tail {};
    std::size_t offer_tail_size = 0;
    bool ready = false;

    explicit Ag1FuzzKeys(robotweax::srt::CryptoProvider& provider) noexcept
    {
        namespace pa = robotweax::srt::peer_authentication;
        listener_scalar[31] = std::byte {1};
        std::array<std::byte, 32> caller_scalar {};
        caller_scalar[31] = std::byte {2};
        std::unique_ptr<robotweax::srt::P256Key> caller_key;
        if (provider.import_p256_key(caller_scalar, caller_key)
                != robotweax::srt::Error::none
            || !caller_key
            || caller_key->public_key(caller_public)
                != robotweax::srt::Error::none
            || provider.sha256(caller_public, caller_id)
                != robotweax::srt::Error::none)
            return;

        pa::Record offer {};
        offer.message = pa::Message::offer;
        offer.key_length = 32;
        offer.nonce[0] = std::byte {1};
        offer.key_identifier = caller_id;
        offer.public_key = caller_public;
        std::array<std::byte, 232> record_bytes {};
        std::size_t record_written = 0;
        if (pa::encode_record(offer, record_bytes, record_written)
                != robotweax::srt::Error::none
            || record_written + 4 > offer_tail.size())
            return;
        // Extension header: type = pa::record_type (0x7f16), length in
        // 32-bit words.
        constexpr std::uint16_t ext_type = pa::record_type;
        const std::uint16_t ext_words =
            static_cast<std::uint16_t>(record_written / 4U);
        offer_tail[0] = std::byte(ext_type >> 8U);
        offer_tail[1] = std::byte(ext_type & 0xffU);
        offer_tail[2] = std::byte(ext_words >> 8U);
        offer_tail[3] = std::byte(ext_words & 0xffU);
        std::copy_n(
            record_bytes.begin(), record_written, offer_tail.begin() + 4);
        offer_tail_size = 4U + record_written;
        ready = true;
    }
};

void fuzz_ag1_exchange(robotweax::srt::CryptoProvider& provider,
    std::span<const std::byte> input) noexcept
{
    namespace pa = robotweax::srt::peer_authentication;
    static const Ag1FuzzKeys keys(provider);
    if (!keys.ready)
        std::abort();
    if (input.empty())
        return;

    const auto selector = std::to_integer<std::uint8_t>(input[0]);
    const bool create = (selector & 1U) != 0U;
    pa::Ag1Binding binding {};
    binding.caller_group = 0x4000'0001U;
    binding.listener_group = 0x4000'0002U;
    binding.slot = static_cast<std::uint8_t>((selector >> 1U) & 1U);
    if (!create)
        binding.incarnation[0] = std::byte {1};

    // Direct raw input through Exchange::select_ag1 -> prepare_response.
    {
        pa::Exchange exchange(provider, false);
        if (exchange.select_ag1(binding, create) == robotweax::srt::Error::none
            && exchange.configure(keys.listener_scalar, keys.caller_public,
                   std::span {&keys.caller_id, 1})
                == robotweax::srt::Error::none) {
            pa::Record response {};
            (void)exchange.prepare_response(input.subspan(1), 32, response);
        }
    }

    // Framed HSv5 payload with fuzzed extensions + trailing valid PEERAUTH M1
    // so Exchange::prepare_response reliably reaches inspect_ag1 (0x7f17).
    const auto ext_bytes = input.subspan(1);
    const std::size_t max_ext = pa::maximum_payload_size
        - robotweax::srt::handshake_size - keys.offer_tail_size;
    const std::size_t ext_len = std::min(ext_bytes.size(), max_ext);
    std::array<std::byte, pa::maximum_payload_size> payload {};
    robotweax::srt::Handshake header {};
    header.version = 5;
    header.encryption_field = 4;
    header.extension_field = robotweax::srt::handshake_extension_flag_config
        | robotweax::srt::handshake_extension_flag_handshake;
    header.maximum_transmission_unit = 1500;
    header.flow_window = 8192;
    header.request = robotweax::srt::HandshakeRequest::conclusion;
    header.socket_id = 1;
    if (robotweax::srt::encode_handshake(
            header, std::span {payload}.first(robotweax::srt::handshake_size))
        != robotweax::srt::Error::none)
        return;
    std::copy_n(ext_bytes.begin(), ext_len,
        payload.begin() + robotweax::srt::handshake_size);
    std::copy_n(keys.offer_tail.begin(), keys.offer_tail_size,
        payload.begin() + robotweax::srt::handshake_size + ext_len);
    const std::size_t total =
        robotweax::srt::handshake_size + ext_len + keys.offer_tail_size;

    pa::Exchange exchange(provider, false);
    if (exchange.select_ag1(binding, create) == robotweax::srt::Error::none
        && exchange.configure(keys.listener_scalar, keys.caller_public,
               std::span {&keys.caller_id, 1})
            == robotweax::srt::Error::none) {
        pa::Record response {};
        (void)exchange.prepare_response(
            std::span {payload}.first(total), 32, response);
    }
}
} // namespace
#endif

// Two-sided exchange: one step per input, chosen by the first byte, so a run
// pays for one P-256 exchange at most. Steps that start from a genuine flight
// also state the property: an unchanged flight is accepted and a flight with
// any changed byte is refused.
namespace {
namespace xsrt = robotweax::srt;
namespace xpa = robotweax::srt::peer_authentication;

enum class Profile : std::uint8_t {
    ordinary,
    ag1,
    create,
    hybrid_acp1,
    passwordless,
    group_hybrid,
    group_passwordless
};

constexpr bool is_ag1_profile(Profile profile) noexcept
{
    return profile == Profile::ag1 || profile == Profile::create;
}

constexpr bool is_group_bound_profile(Profile profile) noexcept
{
    return profile == Profile::group_hybrid
        || profile == Profile::group_passwordless;
}

[[noreturn]] void broken(const char* what) noexcept
{
    std::fputs("fuzz_peer_authentication: ", stderr);
    std::fputs(what, stderr);
    std::fputc('\n', stderr);
    std::abort();
}

struct ExchangeKeys {
    bool available = false;
    std::array<std::byte, 32> caller_scalar {};
    std::array<std::byte, 32> listener_scalar {};
    std::array<std::byte, 64> caller_public {};
    std::array<std::byte, 64> listener_public {};

    explicit ExchangeKeys(xsrt::CryptoProvider& provider) noexcept
    {
        caller_scalar[31] = std::byte {2};
        listener_scalar[31] = std::byte {1};
        std::unique_ptr<xsrt::P256Key> key;
        const auto imported = provider.import_p256_key(caller_scalar, key);
        if (imported == xsrt::Error::unsupported)
            return;
        if (imported != xsrt::Error::none || !key
            || key->public_key(caller_public) != xsrt::Error::none)
            broken("caller key");
        key.reset();
        if (provider.import_p256_key(listener_scalar, key) != xsrt::Error::none
            || !key || key->public_key(listener_public) != xsrt::Error::none)
            broken("listener key");
        available = true;
    }
};

struct ExchangeFlight {
    std::array<std::byte, xpa::maximum_payload_size> bytes {};
    std::size_t size = 0;

    [[nodiscard]] std::span<std::byte> view() noexcept
    {
        return std::span {bytes}.first(size);
    }
    void assign(std::span<const std::byte> input) noexcept
    {
        size = std::min(input.size(), bytes.size());
        std::copy_n(input.begin(), size, bytes.begin());
    }
};

constexpr std::uint32_t exchange_caller_group = 0x4000'0011U;
constexpr std::uint32_t exchange_listener_group = 0x4000'0022U;
constexpr std::size_t ag1_extension_size = xsrt::extension_header_size + 80;

xpa::Ag1Binding exchange_binding(Profile profile) noexcept
{
    xpa::Ag1Binding binding {};
    for (std::size_t i = 0; i < binding.context.size(); ++i)
        binding.context[i] = std::byte(0x90U + i);
    if (profile == Profile::ag1)
        for (std::size_t i = 0; i < binding.incarnation.size(); ++i)
            binding.incarnation[i] = std::byte(i + 1U);
    binding.caller_group = exchange_caller_group;
    binding.listener_group = exchange_listener_group;
    return binding;
}

// The handshake payload one side sends for `record`: HSv5 header, the
// ordinary extensions, for the AG1 profiles the group record and the private
// 0x7f17 binding, and the PEERAUTH record last.
void build_flight(const xpa::Exchange& sender, const xpa::Record& record,
    Profile profile, ExchangeFlight& flight) noexcept
{
    const bool response = record.message == xpa::Message::response;
    const bool confirmation = record.message == xpa::Message::confirmation;
    std::span<std::byte> tail = flight.bytes;
    xsrt::Handshake header {};
    header.encryption_field = 4;
    header.extension_field = xsrt::handshake_extension_flag_config;
    if (!confirmation)
        header.extension_field |= xsrt::handshake_extension_flag_handshake;
    header.initial_sequence = xsrt::SequenceNumber {response ? 200U : 100U};
    header.socket_id = response ? 1002U : 1001U;
    header.syn_cookie = 0x12345678;
    header.request = confirmation ? xsrt::HandshakeRequest::agreement
                                  : xsrt::HandshakeRequest::conclusion;
    if (xsrt::encode_handshake(header, tail.first(xsrt::handshake_size))
        != xsrt::Error::none)
        broken("handshake header");
    tail = tail.subspan(xsrt::handshake_size);
    const auto advance = [&tail](const xsrt::ExtensionEncodeResult& result) {
        if (!result)
            broken("extension");
        tail = tail.subspan(result.bytes_written);
    };
    if (!confirmation) {
        xsrt::HandshakeExtensionParameters parameters;
        parameters.flags = 0x3f;
        advance(xsrt::encode_handshake_parameters(response
                ? xsrt::HandshakeExtensionType::handshake_response
                : xsrt::HandshakeExtensionType::handshake_request,
            parameters, tail));
        advance(xsrt::encode_stream_id("fuzz-exchange", tail));
        advance(xsrt::encode_extension_text(
            xsrt::HandshakeExtensionType::congestion, "live", tail));
    }
    if (is_ag1_profile(profile)) {
        const auto binding = exchange_binding(profile);
        advance(xsrt::encode_group_membership(
            {.group_id =
                    response ? binding.listener_group : binding.caller_group,
                .type = xsrt::GroupType::backup,
                .flags = 0,
                .weight = 0},
            tail));
        auto ag1 = tail.first(ag1_extension_size);
        std::ranges::fill(ag1, std::byte {});
        ag1[0] = std::byte {0x7f};
        ag1[1] = std::byte {0x17};
        ag1[3] = std::byte {20};
        ag1[5] = std::byte {1}; // Revision.
        ag1[6] = std::byte(static_cast<unsigned>(record.message));
        ag1[7] = std::byte {2};
        ag1[8] = std::byte {2}; // Backup.
        ag1[9] = std::byte(binding.slot);
        std::ranges::copy(binding.incarnation, ag1.begin() + 28);
        ag1[45] = std::byte {32};
        std::ranges::copy(binding.context, ag1.begin() + 52);
        if (profile == Profile::create) {
            const auto ids = sender.ag1_create_ids(record.message);
            if (!ids)
                broken("create ids");
            ag1[7] = std::byte {1};
            std::ranges::copy(ids->creation, ag1.begin() + 12);
            std::ranges::copy(ids->incarnation, ag1.begin() + 28);
        }
        tail = tail.subspan(ag1_extension_size);
    } else if (is_group_bound_profile(profile) && !confirmation) {
        advance(xsrt::encode_group_membership(
            {.group_id =
                    response ? exchange_listener_group : exchange_caller_group,
                .type = xsrt::GroupType::backup,
                .flags = 0,
                .weight = 0},
            tail));
    }
    std::array<std::byte, 232> content {};
    std::size_t content_size = 0;
    if (xpa::encode_record(record, content, content_size) != xsrt::Error::none)
        broken("record");
    advance(xsrt::encode_extension(
        xsrt::HandshakeExtensionType::peer_authentication,
        std::span {content}.first(content_size), tail));
    flight.size = flight.bytes.size() - tail.size();
}

// Applies (offset high, offset low, value) triples as XOR and reports whether
// any byte of the flight differs afterwards.
bool overlay(
    ExchangeFlight& flight, std::span<const std::byte> changes) noexcept
{
    const auto original = flight;
    constexpr std::size_t maximum_changes = 8;
    for (std::size_t i = 0; i + 3 <= changes.size() && i < 3 * maximum_changes;
        i += 3) {
        const auto offset = (std::to_integer<std::size_t>(changes[i]) << 8U)
            | std::to_integer<std::size_t>(changes[i + 1]);
        flight.bytes[offset % flight.size] ^= changes[i + 2];
    }
    return !std::equal(original.bytes.begin(),
        original.bytes.begin() + static_cast<std::ptrdiff_t>(flight.size),
        flight.bytes.begin());
}

struct ExchangePair {
    xpa::Exchange caller;
    xpa::Exchange listener;
    Profile profile;
    ExchangeFlight m1, m2, m3;

    ExchangePair(xsrt::CryptoProvider& provider, const ExchangeKeys& keys,
        Profile selected) noexcept
        : caller(provider, true)
        , listener(provider, false)
        , profile(selected)
    {
        const auto configure = [this](xpa::Exchange& side,
                                   std::span<const std::byte, 32> identity,
                                   std::span<const std::byte> pin) {
            const auto binding = exchange_binding(profile);
            switch (profile) {
            case Profile::ag1:
                return side.configure_ag1(identity, pin, binding);
            case Profile::create:
                return side.configure_ag1_create(identity, pin, binding);
            case Profile::hybrid_acp1:
                return side.configure(
                    identity, pin, {}, xpa::flag_acp1_controls);
            case Profile::passwordless:
                return side.configure(identity, pin, {},
                    static_cast<std::uint8_t>(
                        xpa::flag_acp1_controls | xpa::flag_passwordless));
            case Profile::group_hybrid:
                return side.configure(identity, pin, {},
                    static_cast<std::uint8_t>(
                        xpa::flag_acp1_controls | xpa::flag_group_bound));
            case Profile::group_passwordless:
                return side.configure(identity, pin, {},
                    static_cast<std::uint8_t>(xpa::flag_acp1_controls
                        | xpa::flag_passwordless | xpa::flag_group_bound));
            case Profile::ordinary:
                break;
            }
            return side.configure(identity, pin);
        };
        if (configure(caller, keys.caller_scalar, keys.listener_public)
                != xsrt::Error::none
            || configure(listener, keys.listener_scalar, keys.caller_public)
                != xsrt::Error::none)
            broken("configure");
        xpa::Record record;
        if (caller.prepare_offer(32, record) != xsrt::Error::none)
            broken("prepare offer");
        build_flight(caller, record, profile, m1);
        if (caller.bind_offer(m1.view()) != xsrt::Error::none)
            broken("bind offer");
    }

    // `genuine` says the offer is M1 as the caller sent it. An AG1 response
    // repeats the offer's stream ID, so after a changed offer the listener may
    // also refuse the response this harness framed for the unchanged one.
    [[nodiscard]] bool respond(
        std::span<const std::byte> offer, bool genuine = true) noexcept
    {
        xpa::Record record;
        if (listener.prepare_response(offer, 32, record) != xsrt::Error::none)
            return false;
        build_flight(listener, record, profile, m2);
        if (listener.seal_response(m2.view()) != xsrt::Error::none) {
            if (genuine)
                broken("seal response");
            return false;
        }
        return true;
    }

    [[nodiscard]] bool confirm(std::span<const std::byte> response) noexcept
    {
        xpa::Record record;
        if (caller.prepare_confirmation(response, record) != xsrt::Error::none)
            return false;
        build_flight(caller, record, profile, m3);
        if (caller.seal_confirmation(m3.view(), active_passphrase())
            != xsrt::Error::none)
            broken("seal confirmation");
        return true;
    }

    [[nodiscard]] bool accept(std::span<const std::byte> confirmation) noexcept
    {
        return listener.accept_confirmation(confirmation, active_passphrase())
            == xsrt::Error::none;
    }

    [[nodiscard]] std::span<const std::byte> active_passphrase() const noexcept
    {
        if (profile == Profile::passwordless
            || profile == Profile::group_passwordless)
            return {};
        return exchange_passphrase();
    }

    static std::span<const std::byte> exchange_passphrase() noexcept
    {
        static constexpr char text[] = "fuzz exchange passphrase";
        return std::as_bytes(std::span {text, sizeof(text) - 1});
    }
};

void fuzz_exchange(
    xsrt::CryptoProvider& provider, std::span<const std::byte> input) noexcept
{
    static const ExchangeKeys keys(provider);
    if (!keys.available || input.empty())
        return;
    const auto selector = std::to_integer<std::uint8_t>(input[0]);
    const auto body = input.subspan(1);
    auto profile = Profile::ordinary;
    switch ((selector & 7U) % 7U) {
    case 1U:
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
        profile = Profile::ag1;
#else
        profile = Profile::hybrid_acp1;
#endif
        break;
    case 2U:
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
        profile = Profile::create;
#else
        profile = Profile::passwordless;
#endif
        break;
    case 3U:
        profile = Profile::hybrid_acp1;
        break;
    case 4U:
        profile = Profile::passwordless;
        break;
    case 5U:
        profile = Profile::group_hybrid;
        break;
    case 6U:
        profile = Profile::group_passwordless;
        break;
    default:
        profile = Profile::ordinary;
        break;
    }
    ExchangePair pair(provider, keys, profile);
    switch ((selector >> 3U) % 5U) {
    case 0: // Caller that sent M1 receives the input as M2.
        (void)pair.confirm(body);
        break;
    case 1: { // Genuine M2 with the input laid over it.
        if (!pair.respond(pair.m1.view()))
            broken("genuine offer refused");
        const bool changed = overlay(pair.m2, body);
        if (pair.confirm(pair.m2.view()) == changed)
            broken(changed ? "changed response accepted"
                           : "genuine response refused");
        break;
    }
    case 2: // Listener that sent M2 receives the input as M3.
        if (!pair.respond(pair.m1.view()))
            broken("genuine offer refused");
        (void)pair.accept(body);
        break;
    case 3: { // Genuine M3 with the input laid over it.
        if (!pair.respond(pair.m1.view()) || !pair.confirm(pair.m2.view()))
            broken("genuine exchange refused");
        const bool changed = overlay(pair.m3, body);
        if (pair.accept(pair.m3.view()) == changed)
            broken(changed ? "changed confirmation accepted"
                           : "genuine confirmation refused");
        if (!changed
            && (!pair.caller.ready_for_key_exchange()
                || !pair.listener.ready_for_key_exchange()))
            broken("completed exchange is not ready");
        if (!changed
            && (profile == Profile::hybrid_acp1
                || profile == Profile::passwordless
                || is_group_bound_profile(profile))) {
            if (!pair.caller.acp1_controls_enabled()
                || !pair.listener.acp1_controls_enabled()
                || pair.caller.control_key(true).size() != 32U
                || pair.caller.control_key(false).size() != 32U
                || !std::ranges::equal(pair.caller.control_key(true),
                    pair.listener.control_key(true))
                || !std::ranges::equal(pair.caller.control_key(false),
                    pair.listener.control_key(false)))
                broken("completed ACP1 control keys mismatch");
            if (is_group_bound_profile(profile)
                && (!pair.caller.group_bound() || !pair.listener.group_bound()))
                broken("completed GROUP_BOUND state mismatch");
        }
        break;
    }
    default: { // M1 changed in transit: the caller must notice at M2.
        auto offer = pair.m1;
        const bool changed = overlay(offer, body);
        if (!pair.respond(offer.view(), !changed)) {
            if (!changed)
                broken("genuine offer refused");
            break;
        }
        if (pair.confirm(pair.m2.view()) == changed)
            broken(changed ? "changed offer went unnoticed"
                           : "genuine response refused");
        break;
    }
    }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    namespace pa = robotweax::srt::peer_authentication;
    const auto input = std::as_bytes(std::span {data, size});
    const auto datagram = robotweax::srt::decode_handshake_datagram(input);
    if (datagram && datagram.message.has_peer_authentication) {
        const auto payload =
            datagram.message.peer_authentication_payload.view();
        if (!std::equal(payload.begin(), payload.end(),
                input.begin() + robotweax::srt::packet_header_size,
                input.end()))
            std::abort();
        std::array<std::byte, 1500> output {};
        const auto retry = robotweax::srt::encode_peer_authentication_datagram(
            payload, datagram.control.timestamp,
            datagram.control.destination_socket_id, output);
        if (!retry
            || !std::equal(payload.begin(), payload.end(),
                output.begin() + robotweax::srt::packet_header_size,
                output.begin() + retry.bytes_written))
            std::abort();
    }
    auto& provider = robotweax::srt::default_crypto_provider();
    if (input.size() >= 64) {
        (void)provider.validate_p256_public_key(input.first<64>());
        if (input.size() >= 128)
            (void)provider.verify_p256_sha256(
                input.first<64>(), input.subspan(128), input.subspan<64, 64>());
    }
    pa::Record record;
    if (pa::decode_record(input, record) == robotweax::srt::Error::none) {
        if (!pa::valid_flags(record.flags))
            std::abort();
        std::array<std::byte, 232> encoded {};
        std::size_t written = 0;
        if (pa::encode_record(record, encoded, written)
                != robotweax::srt::Error::none
            || written != input.size()
            || !std::equal(input.begin(), input.end(), encoded.begin()))
            std::abort();
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
    fuzz_ag1_exchange(provider, input);
#endif
    fuzz_exchange(provider, input);
    if (size < 4)
        return 0;
    const auto first = (std::size_t(data[0]) << 8U) | data[1];
    const auto second = (std::size_t(data[2]) << 8U) | data[3];
    if (first > size - 4 || second > size - 4 - first)
        return 0;
    const auto m1 = input.subspan(4, first);
    const auto m2 = input.subspan(4 + first, second);
    const auto m3 = input.subspan(4 + first + second);
    pa::Digest output {};
    (void)pa::listener_transcript(provider, m1, m2, output);
    (void)pa::caller_transcript(provider, m1, m2, m3, output);
    return 0;
}
