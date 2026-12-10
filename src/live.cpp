#include "robotweax/srt/live.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace robotweax::srt {
namespace {

[[nodiscard]] std::uint32_t saturating_u32(std::uint64_t value) noexcept
{
    return static_cast<std::uint32_t>(std::min<std::uint64_t>(
        value, std::numeric_limits<std::uint32_t>::max()));
}

} // namespace

void ArrivalRateEstimator::observe(std::size_t payload_bytes,
    std::uint64_t arrival_microseconds) noexcept
{
    if (has_previous_arrival_ && arrival_microseconds > previous_arrival_microseconds_) {
        const auto interval = arrival_microseconds - previous_arrival_microseconds_;
        intervals_[sample_index_] = saturating_u32(interval);
        payload_sizes_[sample_index_] = saturating_u32(payload_bytes);
        sample_index_ = (sample_index_ + 1U) % sample_count;
        samples_ = std::min(samples_ + 1U, sample_count);
    }
    previous_arrival_microseconds_ = arrival_microseconds;
    has_previous_arrival_ = true;
}

void ArrivalRateEstimator::observe_probe_pair(
    std::uint64_t first_arrival_microseconds,
    std::uint64_t second_arrival_microseconds) noexcept
{
    if (second_arrival_microseconds <= first_arrival_microseconds) {
        return;
    }
    probe_intervals_[probe_index_] = saturating_u32(
        second_arrival_microseconds - first_arrival_microseconds);
    probe_index_ = (probe_index_ + 1U) % sample_count;
    probes_ = std::min(probes_ + 1U, sample_count);
}

ArrivalRates ArrivalRateEstimator::rates() const noexcept
{
    if (samples_ == 0U) {
        return {};
    }
    std::uint64_t interval_sum = 0;
    std::uint64_t byte_sum = 0;
    for (std::size_t index = 0; index < samples_; ++index) {
        interval_sum += intervals_[index];
        byte_sum += payload_sizes_[index] + packet_header_size_;
    }
    ArrivalRates result;
    result.valid = interval_sum != 0U;
    if (!result.valid) {
        return result;
    }
    result.packets_per_second = saturating_u32(
        static_cast<std::uint64_t>(samples_) * 1'000'000ULL / interval_sum);
    result.bytes_per_second = saturating_u32(byte_sum * 1'000'000ULL / interval_sum);

    std::uint64_t probe_sum = 0;
    for (std::size_t index = 0; index < probes_; ++index) {
        probe_sum += probe_intervals_[index];
    }
    if (probe_sum != 0U) {
        result.link_capacity_packets_per_second = saturating_u32(
            static_cast<std::uint64_t>(probes_) * 1'000'000ULL / probe_sum);
    }
    return result;
}

LiveRateController::LiveRateController(Configuration configuration) noexcept
    : configuration_(configuration)
    , average_payload_size_(std::max<std::size_t>(
          configuration.maximum_payload_size, 1U))
{
    refresh_pacing_rate();
}

void LiveRateController::observe_input(std::size_t payload_bytes,
    std::uint64_t enqueue_microseconds, std::uint64_t framing_bytes) noexcept
{
    // Observe the bytes charged by the pacer on the framed path. A 100 ms
    // minimum window keeps same-tick bursts from looking like line-rate input.
    constexpr std::uint64_t minimum_window_microseconds = 100'000U;
    if (!input_window_started_) {
        input_window_start_microseconds_ = enqueue_microseconds;
        input_window_started_ = true;
    }
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    input_window_bytes_ += std::min(static_cast<std::uint64_t>(payload_bytes),
        maximum - input_window_bytes_);
    input_window_bytes_ +=
        std::min(framing_bytes, maximum - input_window_bytes_);
    if (enqueue_microseconds <= input_window_start_microseconds_
        || enqueue_microseconds - input_window_start_microseconds_
            < minimum_window_microseconds) {
        return;
    }
    const std::uint64_t elapsed =
        enqueue_microseconds - input_window_start_microseconds_;
    const std::uint64_t measured = input_window_bytes_ > maximum / 1'000'000U
        ? maximum
        : input_window_bytes_ * 1'000'000U / elapsed;
    estimated_input_bandwidth_ = estimated_input_bandwidth_ == 0U
        ? measured
        : estimated_input_bandwidth_
            - estimated_input_bandwidth_ / 8U
            + measured / 8U;
    input_window_start_microseconds_ = enqueue_microseconds;
    input_window_bytes_ = 0U;
    refresh_pacing_rate();
}

void LiveRateController::observe_payload(std::size_t payload_bytes) noexcept
{
    // The reference implementation uses a 1/128 IIR for live payload size.
    average_payload_size_ = (average_payload_size_ * 127U + payload_bytes) / 128U;
    average_payload_size_ = std::max<std::size_t>(average_payload_size_, 1U);
}

void LiveRateController::set_input_bandwidth(std::uint64_t bytes_per_second) noexcept
{
    configuration_.input_bandwidth_bytes_per_second = bytes_per_second;
    refresh_pacing_rate();
}

void LiveRateController::set_minimum_input_bandwidth(
    std::uint64_t bytes_per_second) noexcept
{
    configuration_.minimum_input_bandwidth_bytes_per_second =
        bytes_per_second;
    refresh_pacing_rate();
}

void LiveRateController::set_maximum_bandwidth(std::int64_t bytes_per_second) noexcept
{
    configuration_.maximum_bandwidth_bytes_per_second = bytes_per_second;
    refresh_pacing_rate();
}

void LiveRateController::set_overhead_percent(std::uint32_t percent) noexcept
{
    configuration_.overhead_percent = std::min(percent, 100U);
    refresh_pacing_rate();
}

void LiveRateController::refresh_pacing_rate() noexcept
{
    constexpr std::uint64_t default_unlimited_rate = 125'000'000;
    if (configuration_.maximum_bandwidth_bytes_per_second < 0) {
        cached_pacing_rate_bytes_per_second_ = default_unlimited_rate;
        return;
    }
    // Positive MAXBW selects an absolute rate. Input estimation and overhead
    // apply only to the zero/relative mode, including retransmission pacing.
    if (configuration_.maximum_bandwidth_bytes_per_second > 0) {
        cached_pacing_rate_bytes_per_second_ = static_cast<std::uint64_t>(
            configuration_.maximum_bandwidth_bytes_per_second);
        return;
    }
    std::uint64_t rate = configuration_.input_bandwidth_bytes_per_second;
    if (rate == 0U) {
        rate = std::max(estimated_input_bandwidth_,
            configuration_.minimum_input_bandwidth_bytes_per_second);
    }
    if (rate != 0U) {
        const auto multiplier = 100U + configuration_.overhead_percent;
        if (rate > std::numeric_limits<std::uint64_t>::max() / multiplier) {
            rate = std::numeric_limits<std::uint64_t>::max();
        } else {
            rate = rate * multiplier / 100U;
        }
    }
    cached_pacing_rate_bytes_per_second_ =
        rate == 0U ? default_unlimited_rate : rate;
}

std::uint64_t LiveRateController::packet_interval_microseconds() const noexcept
{
    const std::uint64_t packet_size = average_payload_size_
        + configuration_.packet_header_size;
    const std::uint64_t rate = pacing_rate_bytes_per_second();
    return std::max<std::uint64_t>(1U,
        (packet_size * 1'000'000ULL + rate - 1U) / rate);
}

DriftSampler::DriftSampler(std::size_t samples_per_window,
    std::int64_t maximum_correction_microseconds,
    std::int64_t deadband_microseconds) noexcept
    : samples_per_window_(std::max<std::size_t>(samples_per_window, 1U))
    , maximum_correction_microseconds_(
          std::max<std::int64_t>(maximum_correction_microseconds, 1))
    , deadband_microseconds_(std::max<std::int64_t>(deadband_microseconds, 0))
    // About the first percentile: robust to a few early outliers, yet still
    // on the lower envelope that queueing and dispatch delay cannot lower.
    , reference_rank_(std::clamp<std::size_t>(
          samples_per_window_ / 100U, 1U, maximum_reference_rank))
{
}

bool DriftSampler::TimedSample::compressed_to(TimedSample last) const noexcept
{
    if (last.source_microseconds <= source_microseconds
        || last.drift_microseconds >= drift_microseconds) {
        return false;
    }
    // The drift decrease is exactly how much shorter the arrival span is.
    // Subtract as unsigned after ordering the signed endpoints.
    const auto compression = static_cast<std::uint64_t>(drift_microseconds)
        - static_cast<std::uint64_t>(last.drift_microseconds);
    return compression > (last.source_microseconds - source_microseconds) / 8U;
}

DriftUpdate DriftSampler::observe(std::int64_t drift_microseconds,
    std::optional<std::uint64_t> source_microseconds) noexcept
{
    if (source_microseconds.has_value()) {
        const TimedSample sample {*source_microseconds, drift_microseconds};
        if (!first_timed_sample_) {
            first_timed_sample_ = sample;
        }
        if (!midpoint_timed_sample_
            && samples_ >= (samples_per_window_ - 1U) / 2U) {
            midpoint_timed_sample_ = sample;
        }
        last_timed_sample_ = sample;
    }
    if (lowest_count_ < reference_rank_
        || drift_microseconds < lowest_[lowest_count_ - 1U]) {
        std::size_t position = lowest_count_ < reference_rank_
            ? lowest_count_++
            : lowest_count_ - 1U;
        while (position > 0U && lowest_[position - 1U] > drift_microseconds) {
            lowest_[position] = lowest_[position - 1U];
            --position;
        }
        lowest_[position] = drift_microseconds;
    }
    ++samples_;
    if (samples_ < samples_per_window_) {
        return {.residual_drift_microseconds = residual_drift_microseconds_};
    }

    const std::int64_t observed = lowest_[lowest_count_ - 1U];
    samples_ = 0;
    lowest_count_ = 0;

    const auto first = std::exchange(first_timed_sample_, std::nullopt);
    const auto midpoint = std::exchange(midpoint_timed_sample_, std::nullopt);
    if (first && midpoint && first->compressed_to(last_timed_sample_)
        && midpoint->compressed_to(last_timed_sample_)) {
        previous_window_microseconds_.reset();
        return {
            .window_complete = true,
            .residual_drift_microseconds = residual_drift_microseconds_,
            .window_discarded = true,
        };
    }

    const auto previous = previous_window_microseconds_;
    previous_window_microseconds_ = observed;
    if (!previous) {
        return {
            .window_complete = true,
            .residual_drift_microseconds = residual_drift_microseconds_,
        };
    }

    // A rise is credible only if it persists into the next window.
    const std::int64_t envelope = std::min(*previous, observed);
    if (!has_reference_) {
        reference_microseconds_ = envelope;
        has_reference_ = true;
        return {.window_complete = true};
    }

    const std::int64_t observed_drift = envelope - reference_microseconds_;
    const std::int64_t estimation_error =
        observed_drift - estimated_drift_microseconds_;
    const std::int64_t magnitude =
        estimation_error < 0 ? -estimation_error : estimation_error;
    const auto correction = magnitude <= deadband_microseconds_
        ? std::int64_t {0}
        : std::clamp(estimation_error, -maximum_correction_microseconds_,
              maximum_correction_microseconds_);
    estimated_drift_microseconds_ += correction;
    residual_drift_microseconds_ =
        observed_drift - estimated_drift_microseconds_;
    return {
        .window_complete = true,
        .correction_microseconds = correction,
        .residual_drift_microseconds = residual_drift_microseconds_,
    };
}

} // namespace robotweax::srt
