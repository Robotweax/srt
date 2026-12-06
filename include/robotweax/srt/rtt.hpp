#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <vector>

namespace robotweax::srt {

// libsrt clamps the periodic NAK interval to 20 ms (m_tdMinNakInterval).
inline constexpr std::uint32_t minimum_nak_interval_microseconds = 20'000;

class AcknowledgementNumberGenerator {
public:
    explicit constexpr AcknowledgementNumberGenerator(
        std::uint32_t first = 1U) noexcept
        : next_(first == 0U ? 1U : first)
    {
    }

    [[nodiscard]] constexpr std::uint32_t take() noexcept
    {
        const std::uint32_t current = next_;
        next_ = current == std::numeric_limits<std::uint32_t>::max()
            ? 1U
            : current + 1U;
        return current;
    }

private:
    std::uint32_t next_ = 1U;
};

class AcknowledgementTracker {
public:
    struct ConfirmedAcknowledgement {
        std::uint32_t advertised_receive_window_packets = 0;
        std::uint64_t zero_window_generation = 0;
        std::uint32_t acknowledged_sequence = 0;
    };

    explicit AcknowledgementTracker(std::size_t capacity);

    void record(std::uint32_t acknowledgement_number,
        std::uint64_t sent_at_microseconds,
        std::uint32_t advertised_receive_window_packets = 0,
        std::uint64_t zero_window_generation = 0,
        std::uint32_t acknowledged_sequence = 0) noexcept;
    [[nodiscard]] std::optional<ConfirmedAcknowledgement> peek_confirmed(
        std::uint32_t acknowledgement_number,
        std::uint64_t received_at_microseconds) const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> acknowledge(
        std::uint32_t acknowledgement_number,
        std::uint64_t received_at_microseconds) noexcept;

private:
    struct Entry {
        std::uint32_t acknowledgement_number = 0;
        std::uint64_t sent_at_microseconds = 0;
        std::uint32_t advertised_receive_window_packets = 0;
        std::uint64_t zero_window_generation = 0;
        std::uint32_t acknowledged_sequence = 0;
        bool active = false;
    };

    [[nodiscard]] std::size_t slot_index(
        std::uint32_t acknowledgement_number) const noexcept
    {
        return power_of_two_
            ? (static_cast<std::size_t>(acknowledgement_number) & mask_)
            : (static_cast<std::size_t>(acknowledgement_number)
                  % entries_.size());
    }

    std::vector<Entry> entries_;
    std::size_t mask_ = 0;
    bool power_of_two_ = false;
};

class RttEstimator {
public:
    void observe(std::uint32_t sample_microseconds,
        std::optional<std::uint64_t> now_microseconds = std::nullopt) noexcept;
    void observe_peer_estimate(std::uint32_t smoothed_microseconds,
        std::uint32_t variation_microseconds, bool bidirectional_traffic,
        std::optional<std::uint64_t> now_microseconds = std::nullopt) noexcept;

    [[nodiscard]] std::optional<std::uint64_t>
    local_observation_time() const noexcept
    {
        return local_observation_time_;
    }
    [[nodiscard]] std::optional<std::uint64_t>
    peer_observation_time() const noexcept
    {
        return peer_observation_time_;
    }
    // 0: none, 1: local tracked ACKACK, 2: accepted peer ACK estimate.
    [[nodiscard]] std::uint32_t last_observation_source() const noexcept
    {
        return last_observation_source_;
    }

    [[nodiscard]] bool has_sample() const noexcept
    {
        return has_sample_;
    }

    [[nodiscard]] std::uint32_t smoothed_microseconds() const noexcept
    {
        return smoothed_microseconds_;
    }
    [[nodiscard]] std::uint32_t variation_microseconds() const noexcept
    {
        return variation_microseconds_;
    }
    [[nodiscard]] std::uint32_t nak_interval_microseconds() const noexcept;

private:
    std::uint32_t smoothed_microseconds_ = 100'000;
    std::uint32_t variation_microseconds_ = 50'000;
    bool has_sample_ = false;
    std::optional<std::uint64_t> local_observation_time_;
    std::optional<std::uint64_t> peer_observation_time_;
    std::uint32_t last_observation_source_ = 0;
};

} // namespace robotweax::srt
