#include "robotweax/srt/crypto.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace {
// A receiver that already holds keys: a real sender rotates through several
// generations, and before each genuine request the receiver is offered the
// raw input or a damaged copy of the request. The first input byte picks the
// cipher mode, each further byte one generation's variant and damage offset.
void rotate_with_hostile_requests(std::span<const std::byte> input)
{
    constexpr std::uint32_t refresh = 8;
    constexpr unsigned generations = 6;
    if (input.empty()) {
        return;
    }
    const robotweax::srt::CryptoConfiguration configuration {
        .passphrase = "rotating key-material fuzz fixture",
        .mode = (std::to_integer<unsigned>(input[0]) & 1U) != 0U
            ? robotweax::srt::CryptoMode::aes_gcm
            : robotweax::srt::CryptoMode::aes_ctr,
        .enable_aes_gcm = true,
        .refresh_rate_packets = refresh,
        .preannouncement_packets = 2,
    };
    robotweax::srt::CryptoSession sender {configuration};
    robotweax::srt::CryptoSession receiver {configuration};
    if (sender.start_initiator() != robotweax::srt::Error::none) {
        __builtin_trap();
    }
    std::array<std::byte, 256> offered {};
    std::size_t offered_size = 0;
    std::size_t choice = 1;
    for (std::uint32_t position = 0; position < refresh * generations;
        ++position) {
        if (position != 0U) {
            (void)sender.prepare_data_packet(position);
        }
        const auto request = sender.pending_key_material();
        const bool fresh = !request.empty()
            && !std::equal(request.begin(), request.end(), offered.begin(),
                offered.begin() + static_cast<std::ptrdiff_t>(offered_size));
        if (fresh && request.size() <= offered.size()) {
            std::copy(request.begin(), request.end(), offered.begin());
            offered_size = request.size();
            const auto selector = choice < input.size()
                ? std::to_integer<unsigned>(input[choice])
                : 0U;
            ++choice;
            if ((selector & 3U) == 1U) {
                (void)receiver.accept_key_material(input, false);
            } else if ((selector & 3U) >= 2U) {
                auto damaged = offered;
                damaged[(selector >> 2U) % offered_size] ^= std::byte {
                    static_cast<unsigned char>(1U << (selector & 7U))};
                (void)receiver.accept_key_material(
                    std::span {damaged}.first(offered_size), false);
            }
            if (receiver.accept_key_material(
                    std::span {offered}.first(offered_size), false)
                == robotweax::srt::Error::none) {
                (void)sender.acknowledge_key_material(
                    receiver.key_material_response(), false);
            }
        }
        if (position != 0U) {
            (void)sender.note_data_packet_sent();
        }
    }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    const auto bytes = std::span{
        reinterpret_cast<const std::byte*>(data), size};
    const auto decoded = robotweax::srt::decode_key_material(bytes);
    if (decoded) {
        (void)decoded.key_material.key_count();
        (void)decoded.key_material.salt.size();
        (void)decoded.key_material.wrapped_keys.size();
    }

    const auto selected_mode = size % 3U == 0U
        ? robotweax::srt::CryptoMode::automatic
        : (size % 3U == 1U ? robotweax::srt::CryptoMode::aes_ctr
                           : robotweax::srt::CryptoMode::aes_gcm);
    robotweax::srt::CryptoSession receiver {{
        .passphrase = "malformed key-material fuzz fixture",
        .mode = selected_mode,
        .enable_aes_gcm = true,
    }};
    const auto result = receiver.accept_key_material(bytes, false);
    if (result == robotweax::srt::Error::none && !decoded) {
        __builtin_trap();
    }
    rotate_with_hostile_requests(bytes);
    return 0;
}
