#include "null_packet_deletion.hpp"

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstring>

namespace robotweax::srt::npd {
namespace {
constexpr auto canonical_null = [] {
    std::array<std::byte, unit_size> unit {};
    unit.fill(std::byte {0xff});
    unit[0] = std::byte {0x47};
    unit[1] = std::byte {0x1f};
    unit[3] = std::byte {0x10};
    return unit;
}();

[[nodiscard]] bool is_canonical_null_unit(const std::byte* unit) noexcept
{
    // Caller already verified unit[0] == 0x47. Reject non-null PIDs/headers
    // before touching the remaining 184 payload bytes (23 x 8 B = 0xff...).
    if (unit[1] != std::byte {0x1f} || unit[2] != std::byte {0xff}
        || unit[3] != std::byte {0x10}) {
        return false;
    }
    static_assert((unit_size - 4U) % sizeof(std::uint64_t) == 0U);
    std::uint64_t all_ones = ~std::uint64_t {0};
    const std::byte* cursor = unit + 4U;
    for (std::size_t word = 0; word < (unit_size - 4U) / sizeof(std::uint64_t);
         ++word) {
        std::uint64_t value = 0;
        std::memcpy(&value, cursor + word * sizeof(std::uint64_t),
            sizeof(std::uint64_t));
        all_ones &= value;
    }
    return all_ones == ~std::uint64_t {0};
}

constexpr std::array<std::byte, 4> record_header {
    static_cast<std::byte>(extension_command >> 8U),
    static_cast<std::byte>(extension_command & 0xffU), std::byte {0},
    std::byte {2}};
} // namespace

Result encode_record(std::span<std::byte> destination) noexcept
{
    const auto size = record_header.size() + record_content.size();
    if (destination.size() < size) {
        return {.error = Error::buffer_too_small};
    }
    std::copy(record_header.begin(), record_header.end(), destination.begin());
    std::copy(record_content.begin(), record_content.end(),
        destination.begin() + record_header.size());
    return {.bytes_written = size};
}

Error decode_record(std::span<const std::byte> record) noexcept
{
    if (record.size() != record_header.size() + record_content.size()
        || !std::equal(
            record_header.begin(), record_header.end(), record.begin())
        || !std::equal(record_content.begin(), record_content.end(),
            record.begin() + record_header.size())) {
        return Error::invalid_extension;
    }
    return Error::none;
}

Result encode_payload(std::span<const std::byte> application,
    std::span<std::byte> destination) noexcept
{
    if (application.empty()) {
        return {.error = Error::invalid_payload_size};
    }
    unsigned bitmap = 0;
    const auto units = application.size() / unit_size;
    if (application.size() % unit_size == 0 && units <= maximum_units) {
        bool aligned = true;
        for (std::size_t i = 0; i < units; ++i) {
            const auto unit = application.subspan(i * unit_size, unit_size);
            if (unit[0] != std::byte {0x47}) {
                aligned = false;
                break;
            }
            if (is_canonical_null_unit(unit.data())) {
                bitmap |= 1U << i;
            }
        }
        if (!aligned) {
            bitmap = 0;
        }
    }
    const auto deleted = static_cast<std::size_t>(std::popcount(bitmap));
    const auto remaining = application.size() - deleted * unit_size;
    // Compare before adding the prefix to avoid size overflow.
    if (destination.size() <= remaining) {
        return {.error = Error::buffer_too_small};
    }
    destination[0] = static_cast<std::byte>(bitmap);
    if (bitmap == 0) {
        std::memcpy(
            destination.data() + 1, application.data(), application.size());
    } else {
        std::size_t offset = 1;
        std::size_t i = 0;
        while (i < units) {
            if ((bitmap & (1U << i)) != 0U) {
                ++i;
                continue;
            }
            const std::size_t run_begin = i;
            while (i < units && (bitmap & (1U << i)) == 0U) {
                ++i;
            }
            const std::size_t run_bytes = (i - run_begin) * unit_size;
            std::memcpy(destination.data() + offset,
                application.data() + run_begin * unit_size, run_bytes);
            offset += run_bytes;
        }
    }
    return {.bytes_written = remaining + 1, .null_units = deleted};
}

Result decode_payload(
    std::span<const std::byte> wire, std::span<std::byte> destination) noexcept
{
    if (wire.empty()) {
        return {.error = Error::invalid_payload_size};
    }
    const auto bitmap = std::to_integer<unsigned>(wire[0]);
    const auto rest = wire.subspan(1);
    if ((bitmap & 0x80U) != 0 || (bitmap == 0 && rest.empty())) {
        return {.error = Error::invalid_payload_size};
    }
    const auto restored = static_cast<std::size_t>(std::popcount(bitmap));
    if (bitmap != 0) {
        // Bound the received count before adding the deleted-unit count.
        if (rest.size() % unit_size != 0
            || rest.size() / unit_size > maximum_units - restored) {
            return {.error = Error::invalid_payload_size};
        }
        const auto units = rest.size() / unit_size + restored;
        if ((bitmap >> units) != 0) {
            return {.error = Error::invalid_payload_size};
        }
    }
    const auto size = rest.size() + restored * unit_size;
    if (destination.size() < size) {
        return {.error = Error::buffer_too_small};
    }
    if (bitmap == 0) {
        std::memcpy(destination.data(), rest.data(), rest.size());
    } else {
        const std::size_t total_units = size / unit_size;
        std::size_t offset = 0;
        std::size_t i = 0;
        while (i < total_units) {
            if ((bitmap & (1U << i)) != 0U) {
                std::memcpy(destination.data() + i * unit_size,
                    canonical_null.data(), unit_size);
                ++i;
                continue;
            }
            const std::size_t run_begin = i;
            while (i < total_units && (bitmap & (1U << i)) == 0U) {
                ++i;
            }
            const std::size_t run_bytes = (i - run_begin) * unit_size;
            std::memcpy(destination.data() + run_begin * unit_size,
                rest.data() + offset, run_bytes);
            offset += run_bytes;
        }
    }
    return {.bytes_written = size, .null_units = restored};
}
} // namespace robotweax::srt::npd
