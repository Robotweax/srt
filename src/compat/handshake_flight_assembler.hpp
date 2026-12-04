// SPDX-License-Identifier: MIT
#pragma once

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH

#include "robotweax/srt/error.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <vector>

namespace robotweax::srt::compat {

// Neutral mode-flag bits reserved on peer-authentication flights.
inline constexpr std::uint16_t peer_auth_mode_flag_group_profile = 1U << 3U;

// Generic admission gate hook invoked before emitting an initial KMRSP.
// Implementations remain opaque to the listener transport layer.
enum class InitialKeyResponseGateDecision : std::uint8_t {
    allow = 0,
    defer = 1,
    reject = 2,
};

class InitialKeyResponseGate {
public:
    virtual ~InitialKeyResponseGate() = default;

    [[nodiscard]] virtual InitialKeyResponseGateDecision evaluate(
        std::span<const std::byte> key_request_payload) noexcept = 0;
};

struct HandshakeSliceHeader {
    std::uint8_t version = 0U;
    std::uint8_t suite_id = 0U;
    std::uint8_t slice_idx = 0U;
    std::uint8_t slice_count = 0U;
    std::uint16_t mode_flags = 0U;
    std::uint16_t total_body_len = 0U;
    std::uint16_t slice_offset = 0U;
    std::uint8_t ack_bitmap = 0U;
    std::array<std::byte, 5> reserved {};
};

struct HandshakeSliceDescriptor {
    std::uint16_t offset = 0U;
    std::uint16_t length = 0U;
};

static_assert(sizeof(std::array<HandshakeSliceDescriptor, 8>) == 32U);

// Bounded, post-cookie flight reassembler for multi-slice peer-authentication
// handshake flights (up to 8 slices, <= 8 * 1452 bytes). Enforces contiguous
// zero-overlap partitions and byte-identical slice-0 outer envelope on retries.
class HandshakeFlightAssembler {
public:
    static constexpr std::size_t maximum_slices = 8U;
    static constexpr std::size_t maximum_slice_body_bytes = 1'452U;
    static constexpr std::size_t maximum_flight_bytes =
        maximum_slices * maximum_slice_body_bytes;

    enum class IngestStatus : std::uint8_t {
        accepted = 0,
        duplicate = 1,
        complete = 2,
        invalid = 3,
        allocation_failed = 4,
    };

    void reset() noexcept
    {
        initialized_ = false;
        complete_ = false;
        version_ = 0U;
        suite_id_ = 0U;
        slice_count_ = 0U;
        mode_flags_ = 0U;
        total_body_len_ = 0U;
        received_bitmap_ = 0U;
        descriptors_ = {};
        body_.clear();
        hsv5_envelope_.clear();
    }

    [[nodiscard]] IngestStatus ingest(const HandshakeSliceHeader& header,
        std::span<const std::byte> slice_body,
        std::span<const std::byte> hsv5_envelope = {}) noexcept
    {
        if (header.slice_count == 0U || header.slice_count > maximum_slices
            || header.slice_idx >= header.slice_count
            || header.total_body_len == 0U
            || header.total_body_len > maximum_flight_bytes
            || slice_body.empty()
            || slice_body.size() > maximum_slice_body_bytes) {
            return IngestStatus::invalid;
        }
        const std::size_t end_offset =
            static_cast<std::size_t>(header.slice_offset) + slice_body.size();
        if (end_offset > static_cast<std::size_t>(header.total_body_len)) {
            return IngestStatus::invalid;
        }
        if (header.slice_idx != 0U && !hsv5_envelope.empty()) {
            return IngestStatus::invalid;
        }

        if (!initialized_) {
            try {
                body_.assign(header.total_body_len, std::byte {0});
            } catch (...) {
                return IngestStatus::allocation_failed;
            }
            initialized_ = true;
            version_ = header.version;
            suite_id_ = header.suite_id;
            slice_count_ = header.slice_count;
            mode_flags_ = header.mode_flags;
            total_body_len_ = header.total_body_len;
        } else {
            if (header.version != version_ || header.suite_id != suite_id_
                || header.slice_count != slice_count_
                || header.mode_flags != mode_flags_
                || header.total_body_len != total_body_len_) {
                return IngestStatus::invalid;
            }
        }

        const std::uint8_t bit =
            static_cast<std::uint8_t>(1U << header.slice_idx);
        if ((received_bitmap_ & bit) != 0U) {
            const HandshakeSliceDescriptor& prior =
                descriptors_[header.slice_idx];
            if (prior.offset != header.slice_offset
                || prior.length != slice_body.size()) {
                return IngestStatus::invalid;
            }
            if (std::memcmp(body_.data() + prior.offset, slice_body.data(),
                    slice_body.size())
                != 0) {
                return IngestStatus::invalid;
            }
            if (header.slice_idx == 0U) {
                if (hsv5_envelope.size() != hsv5_envelope_.size()
                    || (!hsv5_envelope.empty()
                        && std::memcmp(hsv5_envelope_.data(),
                               hsv5_envelope.data(), hsv5_envelope.size())
                            != 0)) {
                    return IngestStatus::invalid;
                }
            }
            return complete_ ? IngestStatus::complete : IngestStatus::duplicate;
        }

        // Reject any overlap with previously accepted slices.
        for (std::size_t i = 0U; i < slice_count_; ++i) {
            if ((received_bitmap_ & static_cast<std::uint8_t>(1U << i)) == 0U) {
                continue;
            }
            const std::size_t other_start = descriptors_[i].offset;
            const std::size_t other_end = other_start + descriptors_[i].length;
            if (header.slice_offset < other_end && other_start < end_offset) {
                return IngestStatus::invalid;
            }
        }

        if (header.slice_idx == 0U && !hsv5_envelope.empty()) {
            try {
                hsv5_envelope_.assign(
                    hsv5_envelope.begin(), hsv5_envelope.end());
            } catch (...) {
                return IngestStatus::allocation_failed;
            }
        }

        std::memcpy(body_.data() + header.slice_offset, slice_body.data(),
            slice_body.size());
        descriptors_[header.slice_idx] = {
            .offset = header.slice_offset,
            .length = static_cast<std::uint16_t>(slice_body.size()),
        };
        received_bitmap_ = static_cast<std::uint8_t>(received_bitmap_ | bit);

        const std::uint8_t full_mask = static_cast<std::uint8_t>(
            slice_count_ == maximum_slices ? 0xFFU
                                           : ((1U << slice_count_) - 1U));
        if (received_bitmap_ != full_mask) {
            return IngestStatus::accepted;
        }

        // Verify exact contiguous partition of [0, total_body_len_).
        std::array<HandshakeSliceDescriptor, maximum_slices> sorted {};
        for (std::size_t i = 0U; i < slice_count_; ++i) {
            sorted[i] = descriptors_[i];
        }
        std::sort(sorted.begin(), sorted.begin() + slice_count_,
            [](const HandshakeSliceDescriptor& a,
                const HandshakeSliceDescriptor& b) {
                return a.offset < b.offset;
            });
        std::size_t cursor = 0U;
        for (std::size_t i = 0U; i < slice_count_; ++i) {
            if (sorted[i].offset != cursor) {
                return IngestStatus::invalid;
            }
            cursor += sorted[i].length;
        }
        if (cursor != total_body_len_) {
            return IngestStatus::invalid;
        }

        complete_ = true;
        return IngestStatus::complete;
    }

    [[nodiscard]] bool complete() const noexcept
    {
        return complete_;
    }
    [[nodiscard]] std::uint8_t received_bitmap() const noexcept
    {
        return received_bitmap_;
    }
    [[nodiscard]] std::span<const std::byte> assembled_body() const noexcept
    {
        return complete_ ? std::span<const std::byte> {body_}
                         : std::span<const std::byte> {};
    }
    [[nodiscard]] std::span<const std::byte> hsv5_envelope() const noexcept
    {
        return hsv5_envelope_;
    }

private:
    bool initialized_ = false;
    bool complete_ = false;
    std::uint8_t version_ = 0U;
    std::uint8_t suite_id_ = 0U;
    std::uint8_t slice_count_ = 0U;
    std::uint16_t mode_flags_ = 0U;
    std::uint16_t total_body_len_ = 0U;
    std::uint8_t received_bitmap_ = 0U;
    std::array<HandshakeSliceDescriptor, maximum_slices> descriptors_ {};
    std::vector<std::byte> body_;
    std::vector<std::byte> hsv5_envelope_;
};

} // namespace robotweax::srt::compat

#endif
