#include "test.hpp"

#include "robotweax/srt/handshake_extensions.hpp"

#include "hsv5_version_policy.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <string_view>

using namespace robotweax::srt;

TEST(hsv5_peer_version_contract_checks_protocol_coherence_before_policy)
{
    REQUIRE_EQ(minimum_hsv5_srt_version, 0x0001'0300U);
    REQUIRE_EQ(detail::classify_hsv5_peer_version(0x0001'02ffU, 0x0001'0000U),
        detail::Hsv5PeerVersionStatus::pre_hsv5);
    REQUIRE_EQ(detail::classify_hsv5_peer_version(0x0001'02ffU, 0x0001'0500U),
        detail::Hsv5PeerVersionStatus::pre_hsv5);
    REQUIRE_EQ(detail::classify_hsv5_peer_version(0x0001'0300U, 0x0001'0000U),
        detail::Hsv5PeerVersionStatus::compatible);
    REQUIRE_EQ(detail::classify_hsv5_peer_version(0x0001'04ffU, 0x0001'0500U),
        detail::Hsv5PeerVersionStatus::below_configured_minimum);
    REQUIRE_EQ(detail::classify_hsv5_peer_version(0x0001'0500U, 0x0001'0500U),
        detail::Hsv5PeerVersionStatus::compatible);
}

TEST(live_options_are_negotiated_per_direction_and_latency_uses_maximum)
{
    HandshakeExtensionParameters local;
    local.receiver_tsbpd_delay_milliseconds = 300;
    local.sender_tsbpd_delay_milliseconds = 80;
    HandshakeExtensionParameters peer;
    peer.receiver_tsbpd_delay_milliseconds = 200;
    peer.sender_tsbpd_delay_milliseconds = 150;

    const auto negotiated = negotiate_live_options(local, peer);
    REQUIRE(negotiated.send_tsbpd);
    REQUIRE(negotiated.receive_tsbpd);
    REQUIRE(negotiated.too_late_packet_drop);
    REQUIRE(negotiated.sender_too_late_packet_drop);
    REQUIRE(negotiated.periodic_nak);
    REQUIRE_EQ(negotiated.receive_delay_milliseconds, 300U);
    REQUIRE_EQ(negotiated.peer_receive_delay_milliseconds, 200U);

    peer.flags &= ~static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive);
    const auto one_way = negotiate_live_options(local, peer);
    REQUIRE(!one_way.send_tsbpd);
    REQUIRE(one_way.receive_tsbpd);
    REQUIRE(one_way.too_late_packet_drop);
    REQUIRE(!one_way.sender_too_late_packet_drop);
}

TEST(peer_periodic_nak_capability_is_independent_of_local_reporting)
{
    HandshakeExtensionParameters local;
    HandshakeExtensionParameters peer;
    local.flags &=
        ~static_cast<std::uint32_t>(HandshakeExtensionFlag::periodic_nak);
    const auto enabled = negotiate_live_options(local, peer);
    REQUIRE(!enabled.periodic_nak);
    REQUIRE(enabled.peer_periodic_nak);
    const auto reversed = negotiate_live_options(peer, local);
    REQUIRE(reversed.periodic_nak);
    REQUIRE(!reversed.peer_periodic_nak);
    peer.flags &=
        ~static_cast<std::uint32_t>(HandshakeExtensionFlag::periodic_nak);
    REQUIRE(!negotiate_live_options(local, peer).peer_periodic_nak);
}

TEST(handshake_extension_parameters_have_exact_wire_layout)
{
    HandshakeExtensionParameters parameters;
    parameters.srt_version = 0x0001'0505U;
    parameters.flags = 0x0000'003fU;
    parameters.receiver_tsbpd_delay_milliseconds = 120;
    parameters.sender_tsbpd_delay_milliseconds = 240;

    std::array<std::byte, 16> bytes{};
    const auto encoded = encode_handshake_parameters(
        HandshakeExtensionType::handshake_request, parameters, bytes);
    REQUIRE(encoded);
    REQUIRE_EQ(encoded.bytes_written, bytes.size());
    REQUIRE_EQ(bytes[0], std::byte{0});
    REQUIRE_EQ(bytes[1], std::byte{1});
    REQUIRE_EQ(bytes[2], std::byte{0});
    REQUIRE_EQ(bytes[3], std::byte{3});
    REQUIRE_EQ(bytes[12], std::byte{0});
    REQUIRE_EQ(bytes[13], std::byte{120});
    REQUIRE_EQ(bytes[14], std::byte{0});
    REQUIRE_EQ(bytes[15], std::byte{240});

    const auto extension = decode_extension(bytes);
    REQUIRE(extension);
    REQUIRE_EQ(extension.bytes_consumed, bytes.size());
    const auto decoded = decode_handshake_parameters(extension.extension);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.parameters.srt_version, parameters.srt_version);
    REQUIRE_EQ(decoded.parameters.flags, parameters.flags);
    REQUIRE_EQ(decoded.parameters.receiver_tsbpd_delay_milliseconds, 120U);
    REQUIRE_EQ(decoded.parameters.sender_tsbpd_delay_milliseconds, 240U);
}

TEST(handshake_parameters_tolerate_a_longer_block_and_reject_a_shorter_one)
{
    // Header: type HSREQ (1), length in words. A four-word block from a
    // newer peer decodes its three defined words; a two-word block is
    // rejected.
    std::array<std::byte, 20> longer {std::byte {0}, std::byte {1},
        std::byte {0}, std::byte {4}, std::byte {0}, std::byte {1},
        std::byte {0}, std::byte {5}, std::byte {0}, std::byte {0},
        std::byte {0}, std::byte {0x3f}, std::byte {0}, std::byte {120},
        std::byte {0}, std::byte {240}, std::byte {0xde}, std::byte {0xad},
        std::byte {0xbe}, std::byte {0xef}};
    const auto extension = decode_extension(longer);
    REQUIRE(extension);
    const auto decoded = decode_handshake_parameters(extension.extension);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.parameters.srt_version, 0x0001'0005U);
    REQUIRE_EQ(decoded.parameters.flags, 0x3fU);
    REQUIRE_EQ(decoded.parameters.receiver_tsbpd_delay_milliseconds, 120U);
    REQUIRE_EQ(decoded.parameters.sender_tsbpd_delay_milliseconds, 240U);

    std::array<std::byte, 12> shorter {std::byte {0}, std::byte {1},
        std::byte {0}, std::byte {2}, std::byte {0}, std::byte {1},
        std::byte {0}, std::byte {5}, std::byte {0}, std::byte {0},
        std::byte {0}, std::byte {0x3f}};
    const auto short_extension = decode_extension(shorter);
    REQUIRE(short_extension);
    REQUIRE_EQ(decode_handshake_parameters(short_extension.extension).error,
        Error::invalid_extension);
}

TEST(extension_decoder_walks_chained_records_without_allocation)
{
    std::array<std::byte, 32> bytes{};
    const HandshakeExtensionParameters parameters{};
    const auto first = encode_handshake_parameters(
        HandshakeExtensionType::handshake_request, parameters, bytes);
    REQUIRE(first);
    const auto second = encode_stream_id("live/test", std::span{bytes}.subspan(first.bytes_written));
    REQUIRE(second);

    const auto decoded_first = decode_extension(bytes);
    REQUIRE(decoded_first);
    const auto decoded_second = decode_extension(
        std::span{bytes}.subspan(decoded_first.bytes_consumed));
    REQUIRE(decoded_second);
    REQUIRE_EQ(decoded_second.extension.type, HandshakeExtensionType::stream_id);
    REQUIRE_EQ(decoded_second.extension.content[0], std::byte{'e'});
    REQUIRE_EQ(decoded_second.extension.content[11], std::byte{'t'});
}

TEST(stream_id_is_padded_to_complete_words)
{
    std::array<std::byte, 16> bytes{std::byte{0xff}};
    const auto encoded = encode_stream_id("abcde", bytes);
    REQUIRE(encoded);
    REQUIRE_EQ(encoded.bytes_written, 12U);
    REQUIRE_EQ(bytes[2], std::byte{0});
    REQUIRE_EQ(bytes[3], std::byte{2});
    REQUIRE_EQ(bytes[4], std::byte{'d'});
    REQUIRE_EQ(bytes[7], std::byte{'a'});
    REQUIRE_EQ(bytes[8], std::byte{0});
    REQUIRE_EQ(bytes[11], std::byte{'e'});

    // Decoding stops at the first NUL like a C-string reader: trailing
    // padding is dropped and an embedded NUL truncates the text.
    const auto padded = decode_extension(std::span {bytes}.first(12U));
    REQUIRE(padded);
    const auto text = decode_extension_text(padded.extension);
    REQUIRE(text);
    REQUIRE_EQ(std::string_view(text.text.data(), text.size), "abcde");
    std::array<std::byte, 12> embedded {};
    std::copy_n(bytes.begin(), 12U, embedded.begin());
    embedded[6] = std::byte {0}; // wire position of the second character
    const auto cut = decode_extension(embedded);
    REQUIRE(cut);
    const auto truncated = decode_extension_text(cut.extension);
    REQUIRE(truncated);
    REQUIRE_EQ(std::string_view(truncated.text.data(), truncated.size), "a");
}

TEST(packet_filter_text_uses_the_hsv5_word_swapped_layout)
{
    constexpr std::string_view configuration =
        "fec,cols:10,arq:onreq";
    std::array<std::byte, 32> bytes{std::byte{0xff}};
    const auto encoded = encode_extension_text(
        HandshakeExtensionType::packet_filter,
        configuration, bytes);
    REQUIRE(encoded);
    REQUIRE_EQ(encoded.bytes_written, 28U);
    REQUIRE_EQ(bytes[0], std::byte{0});
    REQUIRE_EQ(bytes[1], std::byte{7});
    REQUIRE_EQ(bytes[2], std::byte{0});
    REQUIRE_EQ(bytes[3], std::byte{6});
    REQUIRE_EQ(bytes[4], std::byte{','});
    REQUIRE_EQ(bytes[7], std::byte{'f'});

    const auto extension = decode_extension(
        std::span{bytes}.first(encoded.bytes_written));
    REQUIRE(extension);
    const auto decoded =
        decode_extension_text(extension.extension);
    REQUIRE(decoded);
    REQUIRE_EQ(decoded.view(), configuration);
}

TEST(extension_decoder_rejects_truncated_content)
{
    const std::array<std::byte, 7> bytes{
        std::byte{0}, std::byte{1}, std::byte{0}, std::byte{1},
        std::byte{0}, std::byte{0}, std::byte{0},
    };
    REQUIRE_EQ(decode_extension(bytes).error, Error::invalid_extension);
}
