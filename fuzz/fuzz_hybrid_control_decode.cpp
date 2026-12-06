// SPDX-License-Identifier: MIT
#include "compat/hybrid/hybrid_control.hpp"
#include "compat/hybrid/hybrid_exchange.hpp"
#include "compat/hybrid/hybrid_native.hpp"
#include "robotweax/srt/codec.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

namespace {
// A record the decoder accepted must encode again, and the encoding must
// decode to the same record.
template <typename Record, std::size_t Size>
void round_trip(std::span<const std::byte> input)
{
    Record record {};
    if (!hybrid::decode(input, record)) {
        return;
    }
    std::array<std::byte, Size> wire {};
    Record again {};
    if (!hybrid::encode(record, wire) || !hybrid::decode(wire, again)
        || !(again == record)) {
        __builtin_trap();
    }
}

// The decoders accept only exact sizes and consistent fields, which random
// bytes rarely hit. Each valid record is also offered with the input laid
// over its encoding, so the fuzzer starts from accepted records.
struct Seeds {
    std::array<std::byte, hybrid::capability_size> capability {};
    std::array<std::byte, hybrid::context_size> context {};
    std::array<std::byte, hybrid::message_size> message {};
    std::array<std::byte, hybrid::exchange_size> exchange {};
};

const Seeds& seeds()
{
    static const Seeds built = [] {
        Seeds result;
        hybrid::Context context;
        context.dispatch = {.group_id = group_handle_mask | 1U,
            .multicast_group = {.address = {239, 255, 1, 1}, .port = 6000},
            .initial_sequence = 1,
            .time_to_live = 1};
        context.source = {.kind = MulticastSourceKind::announcement,
            .group_id = context.dispatch.group_id,
            .endpoint = {.address = {192, 0, 2, 1}, .port = 9000}};
        context.offer.supported = hybrid::legacy_features;
        const hybrid::Message message {.kind = hybrid::Kind::stream_progress,
            .stream = 71,
            .member = 97,
            .serial = 1,
            .revision = 1,
            .next_position = 1237,
            .next_sequence = 1,
            .retained_floor = 1234,
            .multicast_next = 1236,
            .produced_next = 1240,
            .activity = hybrid::Activity::producing,
            .interval_us = 1000};
        hybrid::ExchangeRecord exchange {.kind = hybrid::ExchangeKind::offer,
            .caller_socket = 107,
            .listener_socket = 108};
        exchange.credential_id.fill(std::byte {0x11});
        exchange.authentication.version = hybrid::authentication_version;
        exchange.authentication.caller_nonce.fill(std::byte {1});
        exchange.capability = context.offer;
        // A seed that does not encode would silently remove its decoder
        // from the run.
        if (!hybrid::negotiate(
                context.offer, context.offer, 71, 97, 1234, context.selection)
            || !hybrid::encode(context.offer, result.capability)
            || !hybrid::encode(context, result.context)
            || !hybrid::encode(message, result.message)
            || !hybrid::encode(exchange, result.exchange)) {
            __builtin_trap();
        }
        return result;
    }();
    return built;
}

template <std::size_t Size>
std::array<std::byte, Size> overlay(
    std::array<std::byte, Size> seed, std::span<const std::byte> input)
{
    for (std::size_t index = 0; index < Size && index < input.size(); ++index) {
        seed[index] ^= input[index];
    }
    return seed;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data, std::size_t size)
{
    const auto input = std::as_bytes(std::span {data, size});
    round_trip<hybrid::Capability, hybrid::capability_size>(input);
    round_trip<hybrid::Context, hybrid::context_size>(input);
    round_trip<hybrid::Message, hybrid::message_size>(input);

    hybrid::ExchangeRecord exchange {};
    if (hybrid::decode(input, exchange)) {
        std::array<std::byte, hybrid::exchange_size> wire {};
        (void)hybrid::encode(exchange, wire);
    }
    const auto& seed = seeds();
    round_trip<hybrid::Capability, hybrid::capability_size>(
        overlay(seed.capability, input));
    round_trip<hybrid::Context, hybrid::context_size>(
        overlay(seed.context, input));
    round_trip<hybrid::Message, hybrid::message_size>(
        overlay(seed.message, input));
    const auto mutated = overlay(seed.exchange, input);
    if (hybrid::decode(mutated, exchange)) {
        std::array<std::byte, hybrid::exchange_size> wire {};
        // An accepted exchange record encodes to the bytes it came from.
        if (!hybrid::encode(exchange, wire) || wire != mutated) {
            __builtin_trap();
        }
    }
    const auto packet = decode_packet(input);
    if (packet) {
        (void)hybrid::native_candidate(packet.packet);
        (void)hybrid::decode_exchange_packet(packet.packet, exchange);
    }
    return 0;
}
