#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace robotweax::srt {

struct ArrivalRates {
    std::uint32_t packets_per_second = 0;
    std::uint32_t bytes_per_second = 0;
    std::uint32_t link_capacity_packets_per_second = 0;
    bool valid = false;
};

// A fixed-memory estimator for the rate fields carried by a full SRT ACK.
class ArrivalRateEstimator {
public:
    explicit ArrivalRateEstimator(std::size_t header_bytes = 44) noexcept
        : packet_header_size_(header_bytes)
    {
    }
    void observe(std::size_t payload_bytes,
        std::uint64_t arrival_microseconds) noexcept;
    void observe_probe_pair(std::uint64_t first_arrival_microseconds,
        std::uint64_t second_arrival_microseconds) noexcept;
    [[nodiscard]] ArrivalRates rates() const noexcept;

private:
    static constexpr std::size_t sample_count = 16;
    std::array<std::uint32_t, sample_count> intervals_{};
    std::array<std::uint32_t, sample_count> payload_sizes_{};
    std::array<std::uint32_t, sample_count> probe_intervals_{};
    std::size_t sample_index_ = 0;
    std::size_t samples_ = 0;
    std::size_t probe_index_ = 0;
    std::size_t probes_ = 0;
    std::uint64_t previous_arrival_microseconds_ = 0;
    bool has_previous_arrival_ = false;
    std::size_t packet_header_size_ = 44;
};

class LiveRateController {
public:
    struct Configuration {
        std::uint64_t input_bandwidth_bytes_per_second = 0;
        std::uint64_t minimum_input_bandwidth_bytes_per_second = 0;
        // Zero selects the relative/input-rate mode for direct core users.
        // SocketOptions supplies the public SRTO_MAXBW default of -1.
        std::int64_t maximum_bandwidth_bytes_per_second = 0;
        std::uint32_t overhead_percent = 25;
        std::size_t maximum_payload_size = 1316;
        std::size_t packet_header_size = 44;
    };

    explicit LiveRateController(Configuration configuration) noexcept;
    void observe_input(std::size_t payload_bytes,
        std::uint64_t enqueue_microseconds,
        std::uint64_t framing_bytes = 0) noexcept;
    void observe_payload(std::size_t payload_bytes) noexcept;
    void set_input_bandwidth(std::uint64_t bytes_per_second) noexcept;
    void set_minimum_input_bandwidth(
        std::uint64_t bytes_per_second) noexcept;
    void set_maximum_bandwidth(std::int64_t bytes_per_second) noexcept;
    void set_overhead_percent(std::uint32_t percent) noexcept;
    [[nodiscard]] std::uint64_t pacing_rate_bytes_per_second() const noexcept
    {
        return cached_pacing_rate_bytes_per_second_;
    }
    [[nodiscard]] std::uint64_t packet_interval_microseconds() const noexcept;
    [[nodiscard]] std::size_t average_payload_size() const noexcept
    {
        return average_payload_size_;
    }

private:
    void refresh_pacing_rate() noexcept;

    Configuration configuration_;
    std::size_t average_payload_size_ = 1;
    std::uint64_t estimated_input_bandwidth_ = 0;
    std::uint64_t cached_pacing_rate_bytes_per_second_ = 125'000'000;
    std::uint64_t input_window_start_microseconds_ = 0;
    std::uint64_t input_window_bytes_ = 0;
    bool input_window_started_ = false;
};

struct DriftUpdate {
    bool window_complete = false;
    std::int64_t correction_microseconds = 0;
    std::int64_t residual_drift_microseconds = 0;
    // The window caught up on a backlog and was not used (see DriftSampler).
    bool window_discarded = false;
};

// Estimates receiver clock drift from (arrival - expected arrival) samples.
//
// A sample is the sum of the clock offset and of how late the receiver
// observed the packet: path queueing, the sender's own scheduling, and the
// time a datagram waits before the receive path dispatches it. Those delays
// are not drift, and they are large and one-sided compared with a real clock
// drift (tens of microseconds per second). The estimator filters them as follows:
//
// - Each window is summarised by a low order statistic (the
//   `reference_rank`-th smallest sample) instead of the mean. A stall or a
//   dispatch backlog only adds late samples, so it does not move the
//   window's lower envelope while the window still holds punctual packets.
// - The lower envelope of two startup windows establishes the reference,
//   so a startup delay in either window does not steer the clock. The
//   constant offset between the handshake mapping and the reference is
//   left in place.
// - The lower of two consecutive windows drives later corrections. A rise
//   needs two windows of evidence, so one fully delayed window cannot
//   change the phase target when the clock is stable.
//
// - A window whose arrivals span clearly less time than its source
//   timestamps (by more than an eighth) was caught up on a backlog: after
//   a receiver stall, or a sender burst of old packets. When a backlog is
//   longer than a window, every sample in it is late and the lower envelope
//   is late too. Such a window is discarded: it neither sets the reference
//   nor counts as evidence. Real drift changes the spans by parts per
//   million.
//
// No RTT term is applied. The RTT measured on a live connection includes
// both ends' ACK processing, which changes with load by milliseconds and
// after a stall by seconds; half of such a change is not a path change. A
// lasting change of the one-way path delay moves the lower envelope and is
// corrected like drift, within the same bounds.
//
// Corrections smaller than the deadband are withheld; the withheld error is
// not forgotten, so a real drift is corrected once it reaches the deadband.
class DriftSampler {
public:
    static constexpr std::int64_t default_deadband_microseconds = 250;

    explicit DriftSampler(std::size_t samples_per_window = 1000,
        std::int64_t maximum_correction_microseconds = 5'000,
        std::int64_t deadband_microseconds =
            default_deadband_microseconds) noexcept;
    // `drift_microseconds` is the local arrival minus the arrival the
    // handshake mapping expects. `source_microseconds`, the sample's
    // unwrapped source time, lets the sampler discard catch-up windows.
    [[nodiscard]] DriftUpdate observe(std::int64_t drift_microseconds,
        std::optional<std::uint64_t> source_microseconds =
            std::nullopt) noexcept;
    [[nodiscard]] std::int64_t residual_drift_microseconds() const noexcept
    {
        return residual_drift_microseconds_;
    }
    [[nodiscard]] bool has_reference() const noexcept
    {
        return has_reference_;
    }

private:
    static constexpr std::size_t maximum_reference_rank = 16;

    std::size_t samples_per_window_ = 1000;
    std::int64_t maximum_correction_microseconds_ = 5'000;
    std::int64_t deadband_microseconds_ = default_deadband_microseconds;
    std::size_t reference_rank_ = 1;
    std::size_t samples_ = 0;
    // The reference_rank_ smallest samples of the current window, ascending.
    std::array<std::int64_t, maximum_reference_rank> lowest_ {};
    std::size_t lowest_count_ = 0;
    // First and last sample of the current window that carried a source time.
    std::optional<std::uint64_t> first_source_microseconds_;
    std::int64_t first_drift_microseconds_ = 0;
    std::uint64_t last_source_microseconds_ = 0;
    std::int64_t last_drift_microseconds_ = 0;
    std::optional<std::int64_t> previous_window_microseconds_;
    std::int64_t reference_microseconds_ = 0;
    std::int64_t estimated_drift_microseconds_ = 0;
    std::int64_t residual_drift_microseconds_ = 0;
    bool has_reference_ = false;
};

} // namespace robotweax::srt
