// SPDX-License-Identifier: MIT
#include "peer_authentication.hpp"
#include "robotweax/srt/handshake_datagram.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>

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
