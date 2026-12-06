#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/packet_filter.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace {
using robotweax::srt::HandshakeExtensionType;
using robotweax::srt::HandshakeExtensionView;

// Every decoder that takes one extension. Each checks the type itself, so
// all of them see every extension.
void decode_typed(const HandshakeExtensionView& extension)
{
    (void)robotweax::srt::decode_handshake_parameters(extension);
    (void)robotweax::srt::decode_path_identifier(extension);
    (void)robotweax::srt::decode_standby_rtt_identity(extension);
    (void)robotweax::srt::decode_group_membership(extension);
    (void)robotweax::srt::decode_multicast_dispatch(extension);
    (void)robotweax::srt::decode_multicast_source(extension);
    const auto text = robotweax::srt::decode_extension_text(extension);
    if (text) {
        (void)robotweax::srt::parse_packet_filter_configuration(text.view());
    }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    const auto input = std::as_bytes(std::span {data, size});
    (void)robotweax::srt::decode_handshake_datagram(input);
    (void)robotweax::srt::decode_implementation_identity(input);
    // The input as the content of each extension type, so the decoders are
    // reached without a valid handshake around them.
    for (const auto type : {HandshakeExtensionType::handshake_request,
             HandshakeExtensionType::handshake_response,
             HandshakeExtensionType::stream_id,
             HandshakeExtensionType::congestion,
             HandshakeExtensionType::packet_filter,
             HandshakeExtensionType::group,
             HandshakeExtensionType::path_identifier,
             HandshakeExtensionType::standby_rtt,
             HandshakeExtensionType::multicast_dispatch,
             HandshakeExtensionType::multicast_source}) {
        decode_typed({.type = type, .content = input});
    }
    const auto decoded = robotweax::srt::decode_handshake_payload(input);
    if (decoded) {
        std::byte output[robotweax::srt::handshake_size];
        (void)robotweax::srt::encode_handshake(decoded.handshake, output);
        auto extensions = decoded.extensions;
        while (!extensions.empty()) {
            const auto extension = robotweax::srt::decode_extension(extensions);
            if (!extension) {
                break;
            }
            decode_typed(extension.extension);
            extensions = extensions.subspan(extension.bytes_consumed);
        }
    }
    return 0;
}
