#include "robotweax/srt/rtt.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <stdexcept>

namespace robotweax::srt {

AcknowledgementTracker::AcknowledgementTracker(std::size_t capacity)
    : entries_(capacity)
    , mask_(capacity == 0U ? 0U : capacity - 1U)
    , power_of_two_(std::has_single_bit(capacity))
{
    if (capacity == 0U) {
        throw std::invalid_argument("ACK tracker capacity must be non-zero");
    }
}

void AcknowledgementTracker::record(std::uint32_t acknowledgement_number,
    std::uint64_t sent_at_microseconds,
    std::uint32_t advertised_receive_window_packets,
    std::uint64_t zero_window_generation,
    std::uint32_t acknowledged_sequence) noexcept
{
    if (acknowledgement_number == 0U) {
        return;
    }
    auto& entry = entries_[slot_index(acknowledgement_number)];
    entry = {
        .acknowledgement_number = acknowledgement_number,
        .sent_at_microseconds = sent_at_microseconds,
        .advertised_receive_window_packets = advertised_receive_window_packets,
        .zero_window_generation = zero_window_generation,
        .acknowledged_sequence = acknowledged_sequence,
        .active = true,
    };
}

std::optional<AcknowledgementTracker::ConfirmedAcknowledgement>
AcknowledgementTracker::peek_confirmed(std::uint32_t acknowledgement_number,
    std::uint64_t received_at_microseconds) const noexcept
{
    if (acknowledgement_number == 0U) {
        return std::nullopt;
    }
    const auto& entry = entries_[slot_index(acknowledgement_number)];
    if (!entry.active || entry.acknowledgement_number != acknowledgement_number
        || received_at_microseconds < entry.sent_at_microseconds) {
        return std::nullopt;
    }
    return ConfirmedAcknowledgement {
        .advertised_receive_window_packets =
            entry.advertised_receive_window_packets,
        .zero_window_generation = entry.zero_window_generation,
        .acknowledged_sequence = entry.acknowledged_sequence,
    };
}

std::optional<std::uint32_t> AcknowledgementTracker::acknowledge(
    std::uint32_t acknowledgement_number,
    std::uint64_t received_at_microseconds) noexcept
{
    if (acknowledgement_number == 0U) {
        return std::nullopt;
    }
    auto& entry = entries_[slot_index(acknowledgement_number)];
    if (!entry.active || entry.acknowledgement_number != acknowledgement_number
        || received_at_microseconds <= entry.sent_at_microseconds) {
        return std::nullopt;
    }
    const std::uint64_t elapsed = received_at_microseconds - entry.sent_at_microseconds;
    entry.active = false;
    return static_cast<std::uint32_t>(std::min<std::uint64_t>(
        elapsed, std::numeric_limits<std::uint32_t>::max()));
}

void RttEstimator::observe(std::uint32_t sample_microseconds,
    std::optional<std::uint64_t> now_microseconds) noexcept
{
    if (sample_microseconds == 0U) {
        return;
    }
    local_observation_time_ = now_microseconds;
    last_observation_source_ = 1;
    if (!has_sample_) {
        smoothed_microseconds_ = sample_microseconds;
        variation_microseconds_ = sample_microseconds / 2U;
        has_sample_ = true;
        return;
    }
    const std::uint32_t difference = smoothed_microseconds_ > sample_microseconds
        ? smoothed_microseconds_ - sample_microseconds
        : sample_microseconds - smoothed_microseconds_;
    variation_microseconds_ = static_cast<std::uint32_t>(
        (3ULL * variation_microseconds_ + difference) / 4ULL);
    smoothed_microseconds_ = static_cast<std::uint32_t>(
        (7ULL * smoothed_microseconds_ + sample_microseconds) / 8ULL);
}

void RttEstimator::observe_peer_estimate(std::uint32_t smoothed_microseconds,
    std::uint32_t variation_microseconds, bool bidirectional_traffic,
    std::optional<std::uint64_t> now_microseconds) noexcept
{
    if (smoothed_microseconds == 0U) {
        return;
    }
    constexpr std::uint32_t initial_smoothed_microseconds = 100'000;
    constexpr std::uint32_t initial_variation_microseconds = 50'000;
    const bool is_initial_default =
        smoothed_microseconds == initial_smoothed_microseconds
        && variation_microseconds == initial_variation_microseconds;
    if (!has_sample_) {
        if (is_initial_default) {
            return;
        }
        peer_observation_time_ = now_microseconds;
        last_observation_source_ = 2;
        smoothed_microseconds_ = smoothed_microseconds;
        variation_microseconds_ = variation_microseconds;
        has_sample_ = true;
        return;
    }
    if (!bidirectional_traffic) {
        peer_observation_time_ = now_microseconds;
        last_observation_source_ = 2;
        smoothed_microseconds_ = smoothed_microseconds;
        variation_microseconds_ = variation_microseconds;
        return;
    }
    if (is_initial_default) {
        return;
    }
    peer_observation_time_ = now_microseconds;
    last_observation_source_ = 2;

    const std::uint32_t difference =
        smoothed_microseconds_ > smoothed_microseconds
        ? smoothed_microseconds_ - smoothed_microseconds
        : smoothed_microseconds - smoothed_microseconds_;
    variation_microseconds_ = static_cast<std::uint32_t>(
        (3ULL * variation_microseconds_ + difference) / 4ULL);
    smoothed_microseconds_ = static_cast<std::uint32_t>(
        (7ULL * smoothed_microseconds_ + smoothed_microseconds) / 8ULL);
}

std::uint32_t RttEstimator::nak_interval_microseconds() const noexcept
{
    const std::uint64_t calculated =
        (static_cast<std::uint64_t>(smoothed_microseconds_)
            + 4ULL * variation_microseconds_) / 2ULL;
    return static_cast<std::uint32_t>(
        std::min<std::uint64_t>(
            std::max<std::uint64_t>(
                calculated, minimum_nak_interval_microseconds),
            std::numeric_limits<std::uint32_t>::max()));
}

} // namespace robotweax::srt
