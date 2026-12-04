// SPDX-License-Identifier: MIT
#pragma once
#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/packet_filter.hpp"
#include "robotweax/srt/session_authentication.hpp"
#include "robotweax/srt/standby_rtt.hpp"
#include <algorithm>
#include <string_view>
namespace robotweax::srt::compat {
// Canonical v5 root binding. Local admission domains are deliberately absent.
inline std::array<std::byte, acp1_group_context_size> acp1_group_context(
    GroupMembership caller, GroupMembership listener,
    const PathIdentifier& path, bool has_standby,
    const StandbyRttIdentity& standby) noexcept
{
    std::array<std::byte, acp1_group_context_size> bytes {};
    const auto put32 = [&](std::size_t offset, std::uint32_t value) {
        for (unsigned i = 0; i < 4; ++i)
            bytes[offset + i] = std::byte(value >> (24U - 8U * i));
    };
    const auto membership = [&](std::size_t offset, GroupMembership value) {
        put32(offset, value.group_id);
        bytes[offset + 4] = std::byte(value.type);
        bytes[offset + 5] = std::byte(value.flags);
        bytes[offset + 6] = std::byte(value.weight >> 8U);
        bytes[offset + 7] = std::byte(value.weight);
    };
    membership(0, caller);
    membership(8, listener);
    put32(16, path.size);
    std::copy_n(path.bytes.begin(), std::min<std::size_t>(path.size, 32),
        bytes.begin() + 20);
    put32(52, has_standby ? 1U : 0U);
    if (has_standby) {
        std::copy(
            standby.caller.begin(), standby.caller.end(), bytes.begin() + 56);
        std::copy(standby.listener.begin(), standby.listener.end(),
            bytes.begin() + 72);
    }
    return bytes;
}
// The last two fields bind the independent group sequence origins to v6.
inline std::array<std::byte, acp1_group_rendezvous_context_size>
acp1_group_rendezvous_context(GroupMembership initiator,
    GroupMembership responder, const PathIdentifier& path, bool has_standby,
    const StandbyRttIdentity& standby, SequenceNumber initiator_sequence,
    SequenceNumber responder_sequence) noexcept
{
    std::array<std::byte, acp1_group_rendezvous_context_size> bytes {};
    const auto group =
        acp1_group_context(initiator, responder, path, has_standby, standby);
    std::copy(group.begin(), group.end(), bytes.begin());
    for (unsigned i = 0; i < 4; ++i) {
        bytes[88 + i] = std::byte(initiator_sequence.value() >> (24U - 8U * i));
        bytes[92 + i] = std::byte(responder_sequence.value() >> (24U - 8U * i));
    }
    return bytes;
}

inline constexpr std::size_t acp1_caller_transcript_capacity = 1088;
inline constexpr std::size_t acp1_responder_transcript_capacity = 576;
inline constexpr std::size_t acp1_transcript_capacity =
    acp1_caller_transcript_capacity + acp1_responder_transcript_capacity;
static_assert(acp1_transcript_capacity <= acp1_maximum_transcript_size);

struct Acp1CallerTranscript {
    std::array<std::byte, acp1_caller_transcript_capacity> bytes {};
    std::size_t size = 0;

    [[nodiscard]] std::span<const std::byte> view() const noexcept
    {
        return std::span {bytes}.first(size);
    }
};

struct Acp1Transcript {
    std::array<std::byte, acp1_transcript_capacity> bytes {};
    std::size_t size = 0;

    [[nodiscard]] std::span<const std::byte> view() const noexcept
    {
        return std::span {bytes}.first(size);
    }
    [[nodiscard]] bool operator==(const Acp1Transcript& other) const noexcept
    {
        return size == other.size
            && std::equal(bytes.begin(),
                bytes.begin() + static_cast<std::ptrdiff_t>(size),
                other.bytes.begin());
    }
    [[nodiscard]] bool operator!=(const Acp1Transcript& other) const noexcept
    {
        return !(*this == other);
    }
};

namespace detail {
inline void acp1_append_u8(
    std::span<std::byte> out, std::size_t& offset, std::uint8_t value) noexcept
{
    out[offset++] = std::byte {value};
}
inline void acp1_append_u16(
    std::span<std::byte> out, std::size_t& offset, std::uint16_t value) noexcept
{
    out[offset++] = std::byte(value >> 8U);
    out[offset++] = std::byte(value);
}
inline void acp1_append_u32(
    std::span<std::byte> out, std::size_t& offset, std::uint32_t value) noexcept
{
    for (unsigned i = 0; i < 4; ++i)
        out[offset++] = std::byte(value >> (24U - 8U * i));
}
inline void acp1_append_extension_parameters(std::span<std::byte> out,
    std::size_t& offset, const HandshakeExtensionParameters& hs) noexcept
{
    acp1_append_u32(out, offset, hs.srt_version);
    acp1_append_u32(out, offset, hs.flags);
    acp1_append_u16(out, offset, hs.receiver_tsbpd_delay_milliseconds);
    acp1_append_u16(out, offset, hs.sender_tsbpd_delay_milliseconds);
}
inline void acp1_append_text(std::span<std::byte> out, std::size_t& offset,
    bool present, std::string_view text) noexcept
{
    if (!present) {
        acp1_append_u8(out, offset, 0U);
        acp1_append_u16(out, offset, 0U);
        return;
    }
    const std::size_t clamped = std::min<std::size_t>(text.size(), 512U);
    acp1_append_u8(out, offset, 1U);
    acp1_append_u16(out, offset, static_cast<std::uint16_t>(clamped));
    for (std::size_t i = 0; i < clamped; ++i)
        out[offset++] = std::byte {static_cast<unsigned char>(text[i])};
}
} // namespace detail

[[nodiscard]] inline Acp1CallerTranscript encode_acp1_caller_transcript(
    SequenceNumber initial_sequence, std::uint32_t maximum_transmission_unit,
    std::uint32_t flow_window, std::uint16_t encryption_field,
    std::uint32_t syn_cookie, const HandshakeExtensionParameters& hsreq,
    bool has_congestion, CongestionController congestion_controller,
    bool has_npd, bool has_stream_id, std::string_view stream_id,
    bool has_filter, std::string_view packet_filter) noexcept
{
    Acp1CallerTranscript out {};
    std::size_t offset = 0;
    detail::acp1_append_u32(out.bytes, offset, initial_sequence.value());
    detail::acp1_append_u32(out.bytes, offset, maximum_transmission_unit);
    detail::acp1_append_u32(out.bytes, offset, flow_window);
    detail::acp1_append_u16(out.bytes, offset, encryption_field);
    detail::acp1_append_u32(out.bytes, offset, syn_cookie);
    detail::acp1_append_extension_parameters(out.bytes, offset, hsreq);
    detail::acp1_append_u8(out.bytes, offset, has_congestion ? 1U : 0U);
    detail::acp1_append_u8(
        out.bytes, offset, static_cast<std::uint8_t>(congestion_controller));
    detail::acp1_append_u8(out.bytes, offset, has_npd ? 1U : 0U);
    detail::acp1_append_text(out.bytes, offset, has_stream_id, stream_id);
    detail::acp1_append_text(out.bytes, offset, has_filter, packet_filter);
    out.size = offset;
    return out;
}

[[nodiscard]] inline Acp1CallerTranscript acp1_caller_transcript_from_local(
    SequenceNumber initial_sequence, std::uint32_t maximum_transmission_unit,
    std::uint32_t flow_window, std::uint16_t encryption_field,
    std::uint32_t syn_cookie, const HandshakeExtensionParameters& hsreq,
    CongestionController congestion_controller, bool has_npd,
    const StreamId& stream_id,
    const PacketFilterConfiguration& packet_filter) noexcept
{
    const bool has_stream_id = !stream_id.empty();
    const std::string_view raw_stream_id = stream_id.view();
    const std::string_view wire_stream_id = has_stream_id
        ? raw_stream_id.substr(0, raw_stream_id.find('\0'))
        : std::string_view {};
    const bool has_filter = packet_filter.enabled;
    const std::string_view wire_filter =
        has_filter ? packet_filter.view() : std::string_view {};
    return encode_acp1_caller_transcript(initial_sequence,
        maximum_transmission_unit, flow_window, encryption_field, syn_cookie,
        hsreq, congestion_controller != CongestionController::live,
        congestion_controller, has_npd, has_stream_id, wire_stream_id,
        has_filter, wire_filter);
}

[[nodiscard]] inline Acp1CallerTranscript acp1_caller_transcript_from_wire(
    const HandshakeMessage& conclusion) noexcept
{
    const CongestionController controller = conclusion.has_congestion_extension
        ? conclusion.congestion_controller
        : CongestionController::live;
    const std::string_view wire_stream_id = conclusion.has_stream_id_extension
        ? conclusion.stream_id.view()
        : std::string_view {};
    const std::string_view wire_filter = conclusion.has_packet_filter_extension
        ? conclusion.packet_filter_configuration.view()
        : std::string_view {};
    return encode_acp1_caller_transcript(conclusion.packet.initial_sequence,
        conclusion.packet.maximum_transmission_unit,
        conclusion.packet.flow_window, conclusion.packet.encryption_field,
        conclusion.packet.syn_cookie, conclusion.extension_parameters,
        conclusion.has_congestion_extension, controller, conclusion.has_npd,
        conclusion.has_stream_id_extension, wire_stream_id,
        conclusion.has_packet_filter_extension, wire_filter);
}

[[nodiscard]] inline Acp1Transcript encode_acp1_responder_transcript(
    const Acp1CallerTranscript& caller, SequenceNumber initial_sequence,
    std::uint32_t maximum_transmission_unit, std::uint32_t flow_window,
    std::uint16_t encryption_field, std::uint32_t syn_cookie,
    const HandshakeExtensionParameters& hsrsp, bool has_congestion,
    CongestionController congestion_controller, bool has_npd, bool has_filter,
    std::string_view packet_filter) noexcept
{
    Acp1Transcript out {};
    std::copy_n(caller.bytes.begin(), caller.size, out.bytes.begin());
    std::size_t offset = caller.size;
    detail::acp1_append_u32(out.bytes, offset, initial_sequence.value());
    detail::acp1_append_u32(out.bytes, offset, maximum_transmission_unit);
    detail::acp1_append_u32(out.bytes, offset, flow_window);
    detail::acp1_append_u16(out.bytes, offset, encryption_field);
    detail::acp1_append_u32(out.bytes, offset, syn_cookie);
    detail::acp1_append_extension_parameters(out.bytes, offset, hsrsp);
    detail::acp1_append_u8(out.bytes, offset, has_congestion ? 1U : 0U);
    detail::acp1_append_u8(
        out.bytes, offset, static_cast<std::uint8_t>(congestion_controller));
    detail::acp1_append_u8(out.bytes, offset, has_npd ? 1U : 0U);
    detail::acp1_append_text(out.bytes, offset, has_filter, packet_filter);
    out.size = offset;
    return out;
}

[[nodiscard]] inline Acp1Transcript acp1_transcript_with_local_responder(
    const Acp1CallerTranscript& caller, SequenceNumber initial_sequence,
    std::uint32_t maximum_transmission_unit, std::uint32_t flow_window,
    std::uint16_t encryption_field, std::uint32_t syn_cookie,
    HandshakeExtensionParameters local_hs,
    const HandshakeExtensionParameters& peer_hsreq,
    CongestionController congestion_controller, bool has_npd,
    const PacketFilterConfiguration& negotiated_filter) noexcept
{
    local_hs.receiver_tsbpd_delay_milliseconds =
        std::max(local_hs.receiver_tsbpd_delay_milliseconds,
            peer_hsreq.sender_tsbpd_delay_milliseconds);
    local_hs.sender_tsbpd_delay_milliseconds =
        std::max(local_hs.sender_tsbpd_delay_milliseconds,
            peer_hsreq.receiver_tsbpd_delay_milliseconds);
    const bool has_filter = negotiated_filter.enabled;
    const std::string_view wire_filter =
        has_filter ? negotiated_filter.view() : std::string_view {};
    return encode_acp1_responder_transcript(caller, initial_sequence,
        maximum_transmission_unit, flow_window, encryption_field, syn_cookie,
        local_hs, congestion_controller != CongestionController::live,
        congestion_controller, has_npd, has_filter, wire_filter);
}

[[nodiscard]] inline Acp1Transcript acp1_transcript_with_wire_responder(
    const Acp1CallerTranscript& caller,
    const HandshakeMessage& response) noexcept
{
    const CongestionController controller = response.has_congestion_extension
        ? response.congestion_controller
        : CongestionController::live;
    const std::string_view wire_filter = response.has_packet_filter_extension
        ? response.packet_filter_configuration.view()
        : std::string_view {};
    return encode_acp1_responder_transcript(caller,
        response.packet.initial_sequence,
        response.packet.maximum_transmission_unit, response.packet.flow_window,
        response.packet.encryption_field, response.packet.syn_cookie,
        response.extension_parameters, response.has_congestion_extension,
        controller, response.has_npd, response.has_packet_filter_extension,
        wire_filter);
}
} // namespace robotweax::srt::compat
