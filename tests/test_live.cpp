#include "test.hpp"

#include "robotweax/srt/live.hpp"

#include <algorithm>
#include <utility>

using namespace robotweax::srt;

TEST(arrival_rate_estimator_reports_ack_rate_fields)
{
    ArrivalRateEstimator estimator;
    estimator.observe(1'000, 1'000);
    estimator.observe(1'000, 2'000);
    estimator.observe(1'000, 3'000);
    estimator.observe_probe_pair(4'000, 4'500);

    const auto rates = estimator.rates();
    REQUIRE(rates.valid);
    REQUIRE_EQ(rates.packets_per_second, 1'000U);
    REQUIRE_EQ(rates.bytes_per_second, 1'044'000U);
    REQUIRE_EQ(rates.link_capacity_packets_per_second, 2'000U);
}

TEST(live_rate_controller_defaults_to_reference_one_gigabit_ceiling)
{
    LiveRateController controller{{}};
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 125'000'000U);
}

TEST(live_rate_controller_applies_overhead_cap_and_packet_size)
{
    LiveRateController controller{{
        .input_bandwidth_bytes_per_second = 1'000'000,
        .maximum_bandwidth_bytes_per_second = 1'100'000,
        .overhead_percent = 25,
        .maximum_payload_size = 1'000,
        .packet_header_size = 40,
    }};
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 1'100'000U);
    REQUIRE_EQ(controller.packet_interval_microseconds(), 946U);
    controller.set_maximum_bandwidth(0);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 1'250'000U);
}

TEST(live_rate_controller_uses_minimum_input_only_for_auto_estimation)
{
    LiveRateController controller{{
        .minimum_input_bandwidth_bytes_per_second = 400'000,
        .maximum_bandwidth_bytes_per_second = 0,
        .overhead_percent = 25,
    }};
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 500'000U);

    controller.set_input_bandwidth(600'000);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 750'000U);
    controller.set_maximum_bandwidth(700'000);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 700'000U);
    controller.set_maximum_bandwidth(-1);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 125'000'000U);
}

TEST(live_rate_controller_estimates_input_with_fixed_memory)
{
    LiveRateController controller{{
        .maximum_bandwidth_bytes_per_second = 0,
        .overhead_percent = 0,
    }};
    controller.observe_input(1'000, 1);
    controller.observe_input(1'000, 100'001);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 20'000U);
}

TEST(live_rate_controller_absolute_bandwidth_ignores_relative_inputs)
{
    LiveRateController controller {{
        .input_bandwidth_bytes_per_second = 1'000'000,
        .minimum_input_bandwidth_bytes_per_second = 2'000'000,
        .maximum_bandwidth_bytes_per_second = 1'250'000'000,
        .overhead_percent = 25,
    }};
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 1'250'000'000U);
    controller.set_input_bandwidth(0);
    controller.observe_input(1'000, 1);
    controller.observe_input(1'000, 100'001);
    controller.set_overhead_percent(50);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 1'250'000'000U);

    controller.set_maximum_bandwidth(0);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 3'000'000U);
    controller.set_minimum_input_bandwidth(0);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 30'000U);
    controller.set_maximum_bandwidth(10'000);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 10'000U);
    controller.set_maximum_bandwidth(1'250'000'000);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 1'250'000'000U);
    controller.set_maximum_bandwidth(-1);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 125'000'000U);
}

TEST(live_rate_controller_framed_estimate_preserves_explicit_bandwidth)
{
    LiveRateController controller {{}};
    controller.observe_input(64, 1, 32);
    controller.observe_input(64, 50'001, 32);
    controller.observe_input(64, 100'001, 32);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 3'600U);

    // A nonbinding floor leaves the framed estimate selected. A binding floor
    // applies before overhead, and explicit input, fixed and unlimited win.
    controller.set_minimum_input_bandwidth(1'000);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 3'600U);
    controller.set_minimum_input_bandwidth(4'000);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 5'000U);
    controller.set_input_bandwidth(1'600);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 2'000U);
    controller.set_maximum_bandwidth(1'200);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 1'200U);
    controller.set_maximum_bandwidth(-1);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 125'000'000U);

    controller.set_input_bandwidth(0);
    controller.set_minimum_input_bandwidth(0);
    controller.set_maximum_bandwidth(0);
    REQUIRE_EQ(controller.pacing_rate_bytes_per_second(), 3'600U);
}

TEST(drift_sampler_bounds_each_timebase_correction)
{
    DriftSampler sampler{4, 5'000};
    for (int index = 0; index < 3; ++index) {
        REQUIRE(!sampler.observe(1'000).window_complete);
    }
    REQUIRE(sampler.observe(1'000).window_complete);
    REQUIRE(!sampler.has_reference());

    const auto window = [&sampler](std::int64_t sample) {
        for (int index = 0; index < 3; ++index) {
            REQUIRE(!sampler.observe(sample).window_complete);
        }
        const auto update = sampler.observe(sample);
        REQUIRE(update.window_complete);
        return update;
    };
    REQUIRE_EQ(window(1'000).correction_microseconds, 0);
    REQUIRE(sampler.has_reference());
    REQUIRE_EQ(window(9'000).correction_microseconds, 0);

    const auto positive = window(9'000);
    REQUIRE_EQ(positive.correction_microseconds, 5'000);
    REQUIRE_EQ(positive.residual_drift_microseconds, 3'000);

    for (int index = 0; index < 3; ++index) {
        static_cast<void>(sampler.observe(-6'000));
    }
    const auto negative = sampler.observe(-6'000);
    REQUIRE_EQ(negative.correction_microseconds, -5'000);
    REQUIRE_EQ(negative.residual_drift_microseconds, -7'000);

    for (int index = 0; index < 3; ++index) {
        static_cast<void>(sampler.observe(-6'000));
    }
    const auto converging = sampler.observe(-6'000);
    REQUIRE_EQ(converging.correction_microseconds, -5'000);
    REQUIRE_EQ(converging.residual_drift_microseconds, -2'000);
}

TEST(drift_sampler_does_not_correct_a_constant_offset_or_late_samples)
{
    // Robotweax relays on one host (D-013 S1): the receive path observes
    // DATA 0..2 ms after it reached the socket, so the samples sit about
    // 0.9 ms above the handshake mapping on average. That is dispatch delay,
    // not drift. A 3 s receiver stall then adds a backlog that is observed
    // seconds late (D-013 S2b).
    DriftSampler sampler;
    std::uint32_t state = 12'345;
    const auto dispatch_delay = [&state] {
        state = state * 1'103'515'245U + 12'345U;
        return static_cast<std::int64_t>((state >> 8) % 2'000U);
    };
    std::size_t windows = 0;
    for (int window = 0; window < 12; ++window) {
        for (int index = 0; index < 1'000; ++index) {
            std::int64_t sample = 850 + dispatch_delay();
            if (window == 4 && index < 600) {
                sample += 3'000'000 - index * 5'000;
            }
            const auto update = sampler.observe(sample);
            REQUIRE_EQ(update.correction_microseconds, 0);
            if (update.window_complete) {
                ++windows;
            }
        }
    }
    REQUIRE_EQ(windows, 12U);
}

TEST(drift_sampler_qualifies_the_reference_after_a_delayed_startup_window)
{
    for (const int delayed_window : {0, 1}) {
        DriftSampler sampler;
        for (int window = 0; window < 6; ++window) {
            const std::int64_t sample = window == delayed_window ? 20'000 : 0;
            for (int index = 0; index < 1'000; ++index) {
                const auto update = sampler.observe(sample);
                REQUIRE_EQ(update.correction_microseconds, 0);
                REQUIRE_EQ(update.residual_drift_microseconds, 0);
            }
        }
        REQUIRE(sampler.has_reference());
    }
}

TEST(drift_sampler_ignores_a_stall_that_delays_a_full_window)
{
    DriftSampler sampler;
    for (int window = 0; window < 8; ++window) {
        const std::int64_t sample = window == 4 ? 20'400 : 400;
        for (int index = 0; index < 1'000; ++index) {
            const auto update = sampler.observe(sample);
            REQUIRE_EQ(update.correction_microseconds, 0);
            REQUIRE_EQ(update.residual_drift_microseconds, 0);
        }
    }
}

TEST(drift_sampler_tracks_real_drift_from_the_lower_envelope)
{
    // A 40 ppm drift at 2.2 ms spacing moves the envelope by 88 us per
    // window. Late samples on top of it do not change the estimate.
    DriftSampler sampler;
    std::int64_t corrected = 0;
    std::size_t corrections = 0;
    for (int window = 0; window < 30; ++window) {
        for (int index = 0; index < 1'000; ++index) {
            const std::int64_t drift = (window * 1'000 + index) * 88 / 1'000;
            const std::int64_t late = (index * 7'919) % 1'500;
            const auto update = sampler.observe(400 + drift + late);
            if (update.window_complete && update.correction_microseconds != 0) {
                ++corrections;
                corrected += update.correction_microseconds;
                // The deadband only delays a correction; it never loses one.
                REQUIRE(update.correction_microseconds > 250);
                REQUIRE(update.correction_microseconds < 350);
            }
        }
    }
    // The final confirmed envelope trails the newest one by one window.
    REQUIRE(corrections >= 7U);
    REQUIRE(corrected <= 28 * 88 + 50);
    REQUIRE(corrected > 28 * 88 - 350);
}

TEST(drift_sampler_deadband_withholds_but_retains_small_errors)
{
    DriftSampler sampler {2, 5'000, 250};
    const auto window = [&sampler](std::int64_t value) {
        static_cast<void>(sampler.observe(value));
        return sampler.observe(value);
    };
    REQUIRE_EQ(window(0).correction_microseconds, 0);
    REQUIRE_EQ(window(0).correction_microseconds, 0);
    REQUIRE_EQ(window(100).correction_microseconds, 0);
    REQUIRE_EQ(window(200).residual_drift_microseconds, 100);
    REQUIRE_EQ(window(300).residual_drift_microseconds, 200);
    const auto due = window(300);
    REQUIRE_EQ(due.correction_microseconds, 300);
    REQUIRE_EQ(due.residual_drift_microseconds, 0);
    REQUIRE_EQ(window(-200).correction_microseconds, -500);
}

TEST(drift_sampler_corrects_a_lasting_path_delay_change_once)
{
    // There is no RTT term: a lasting 3 ms rise of the one-way delay moves
    // the lower envelope and is corrected once, like drift, within bounds.
    DriftSampler sampler;
    std::int64_t total = 0;
    std::size_t corrections = 0;
    for (int window = 0; window < 8; ++window) {
        const std::int64_t path = window >= 3 ? 3'400 : 400;
        for (int index = 0; index < 1'000; ++index) {
            const auto update = sampler.observe(path + (index * 7'919) % 1'500);
            if (update.correction_microseconds != 0) {
                REQUIRE_EQ(window, 4);
                ++corrections;
                total += update.correction_microseconds;
            }
        }
    }
    REQUIRE_EQ(corrections, 1U);
    REQUIRE_EQ(total, 3'000);
}

TEST(drift_sampler_discards_windows_caught_up_on_a_backlog)
{
    // A 7 s receiver stall at 2.2 ms spacing (D-013 S2b C4c): about 3,200
    // packets wait in the socket and are dispatched within a few ms. Every
    // sample of three whole windows is late, so the lower envelope is late.
    const auto run = [](bool with_source_time) {
        DriftSampler sampler;
        std::size_t corrections = 0;
        std::size_t discarded = 0;
        constexpr std::uint64_t spacing = 2'200;
        constexpr std::uint64_t stall_start = 1'500;
        constexpr std::uint64_t stall_packets = 3'200;
        const std::uint64_t resume = (stall_start + stall_packets) * spacing;
        for (std::uint64_t index = 0; index < 9'000; ++index) {
            const std::uint64_t source = index * spacing;
            std::int64_t sample =
                400 + static_cast<std::int64_t>(index % 7) * 50;
            if (index >= stall_start && index < stall_start + stall_packets) {
                // Dispatched at the resume, 4 us apart.
                const std::uint64_t arrival =
                    resume + (index - stall_start) * 4;
                sample += static_cast<std::int64_t>(arrival)
                    - static_cast<std::int64_t>(source);
            }
            const auto update = with_source_time
                ? sampler.observe(sample, source)
                : sampler.observe(sample);
            corrections += update.correction_microseconds != 0 ? 1U : 0U;
            discarded += update.window_discarded ? 1U : 0U;
        }
        return std::pair {corrections, discarded};
    };
    const auto [guarded, discarded] = run(true);
    REQUIRE_EQ(guarded, 0U);
    REQUIRE(discarded >= 3U);
    // Without source times the catch-up windows pass as two windows of
    // evidence and move the clock by the 5 ms bound.
    REQUIRE(run(false).first != 0U);
}

TEST(drift_sampler_keeps_windows_with_real_drift_and_idle_gaps)
{
    // 100 ppm drift and a 3 s sender idle gap (no samples) inside a window
    // change the spans by far less than an eighth.
    DriftSampler sampler;
    std::int64_t total = 0;
    std::uint64_t source = 0;
    for (std::uint64_t index = 0; index < 12'000; ++index) {
        source += index == 5'500U ? 3'000'000U : 2'200U;
        const auto drift = static_cast<std::int64_t>(source / 10'000U);
        const auto update = sampler.observe(400 + drift, source);
        REQUIRE(!update.window_discarded);
        total += update.correction_microseconds;
    }
    REQUIRE(total > 2'000);
}

TEST(drift_sampler_keeps_recovered_windows_after_short_stalls)
{
    DriftSampler sampler;
    constexpr std::int64_t spacing = 500;
    constexpr std::int64_t window_samples = 1'000;
    std::int64_t correction = 0;
    for (std::int64_t window = 0; window < 60; ++window) {
        const auto start = window * window_samples * spacing;
        for (std::int64_t index = 0; index < window_samples; ++index) {
            const auto source = start + index * spacing;
            const auto punctual = source + 400 + source / 10'000;
            // After a 100 ms stall, queued samples are dispatched 4 us
            // apart until the receiver catches up. The later samples still
            // measure the real 100 ppm clock drift.
            const auto arrival = window < 2
                ? punctual
                : std::max(
                      punctual, start + 100'400 + start / 10'000 + index * 4);
            const auto update = sampler.observe(
                arrival - source, static_cast<std::uint64_t>(source));
            REQUIRE(!update.window_discarded);
            correction += update.correction_microseconds;
        }
    }
    REQUIRE(correction > 2'000);
}

TEST(drift_sampler_discard_breaks_consecutive_window_evidence)
{
    DriftSampler sampler {4};
    constexpr std::int64_t spacing = 10'000;
    std::int64_t source = 0;
    const auto observe_window = [&](std::int64_t offset, bool backlog = false) {
        DriftUpdate update;
        for (std::int64_t index = 0; index < 4; ++index) {
            const auto sample =
                backlog ? offset + (3 - index) * (spacing - 10) : offset;
            update =
                sampler.observe(sample, static_cast<std::uint64_t>(source));
            source += spacing;
        }
        REQUIRE(update.window_complete);
        return update;
    };

    observe_window(400);
    observe_window(400);
    REQUIRE(sampler.has_reference());
    observe_window(1'400);
    REQUIRE_EQ(observe_window(1'400).correction_microseconds, 1'000);
    observe_window(1'500);
    REQUIRE_EQ(observe_window(1'500).residual_drift_microseconds, 100);
    REQUIRE_EQ(observe_window(8'400).correction_microseconds, 0);

    const auto discarded = observe_window(1'400, true);
    REQUIRE(discarded.window_discarded);
    REQUIRE_EQ(discarded.residual_drift_microseconds, 100);
    REQUIRE(sampler.has_reference());

    const auto isolated = observe_window(8'400);
    REQUIRE_EQ(isolated.correction_microseconds, 0);
    REQUIRE_EQ(isolated.residual_drift_microseconds, 100);
    REQUIRE_EQ(observe_window(1'400).correction_microseconds, 0);
    REQUIRE_EQ(observe_window(8'400).correction_microseconds, 0);
    REQUIRE_EQ(observe_window(8'400).correction_microseconds, 5'000);
}
