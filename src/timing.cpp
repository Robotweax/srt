#include "compat/ag1_lock_diagnostics.hpp"
#include "robotweax/srt/timing.hpp"
#include "compat/submillisecond_pacing_platform.hpp"

#include <algorithm>
#include <limits>
#include <mutex>

namespace robotweax::srt {

struct TsbpdClockState {
    explicit TsbpdClockState(const TsbpdClock& initial)
        : clock(initial)
    {
    }
    ::robotweax::srt::compat::lks::Mutex<> mutex;
    TsbpdClock clock;
};

void TsbpdClock::share_group_clock(std::shared_ptr<TsbpdClockState>& state)
{
    if (!state) {
        state = std::make_shared<TsbpdClockState>(*this);
    } else {
        std::lock_guard lock(state->mutex);
        // A late member must not shorten any member's negotiated buffering.
        state->clock.delay_microseconds_ =
            std::max(state->clock.delay_microseconds_, delay_microseconds_);
    }
    shared_state_ = state;
}

namespace {

// Correcting receiver clock phase as a step can move queued TSBPD deadlines
// backwards and release a burst of already-due messages. A 1000 ppm slew is
// fast enough to track realistic oscillator error while preserving the source
// timeline to within one microsecond per millisecond.
constexpr std::uint64_t maximum_tsbpd_slew_parts_per_million = 1'000;
constexpr std::uint64_t parts_per_million = 1'000'000;

} // namespace

ControlTimerScheduler::ControlTimerScheduler(std::uint64_t start_microseconds)
    : ControlTimerScheduler(start_microseconds, Configuration{})
{
}

ControlTimerScheduler::ControlTimerScheduler(std::uint64_t start_microseconds,
    Configuration configuration)
    : configuration_({
          .acknowledgement_interval_microseconds = std::max<std::uint64_t>(
              configuration.acknowledgement_interval_microseconds, 1U),
          .keepalive_interval_microseconds = std::max<std::uint64_t>(
              configuration.keepalive_interval_microseconds, 1U),
          .lite_acknowledgement_packet_interval = std::max<std::uint32_t>(
              configuration.lite_acknowledgement_packet_interval, 1U),
      })
    , next_ack_microseconds_(start_microseconds
          + configuration_.acknowledgement_interval_microseconds)
    , next_nak_microseconds_(
          start_microseconds + minimum_nak_interval_microseconds)
    , last_send_microseconds_(start_microseconds)
    , next_lite_ack_threshold_(configuration_.lite_acknowledgement_packet_interval)
{
}

void ControlTimerScheduler::set_keepalive_interval(
    std::uint64_t microseconds) noexcept
{
    configuration_.keepalive_interval_microseconds =
        std::max<std::uint64_t>(microseconds, 1U);
}

void ControlTimerScheduler::on_data_received(std::uint64_t) noexcept
{
    acknowledgement_dirty_ = true;
    ++packets_since_full_ack_;
}

void ControlTimerScheduler::on_receive_buffer_released(
    std::uint64_t now_microseconds, bool expedite) noexcept
{
    // A peer that stopped at an advertised zero receive window needs a fresh
    // full ACK as soon as the application makes space available. This event
    // does not count as a newly received packet and therefore must not advance
    // the lite-ACK threshold.
    acknowledgement_dirty_ = true;
    if (expedite) {
        next_ack_microseconds_ =
            std::min(next_ack_microseconds_, now_microseconds);
    }
}

bool ControlTimerScheduler::flush_full_acknowledgement(
    std::uint64_t now_microseconds) noexcept
{
    if (!acknowledgement_dirty_) {
        return false;
    }
    acknowledgement_dirty_ = false;
    packets_since_full_ack_ = 0;
    next_lite_ack_threshold_ =
        configuration_.lite_acknowledgement_packet_interval;
    next_ack_microseconds_ =
        now_microseconds + configuration_.acknowledgement_interval_microseconds;
    return true;
}

void ControlTimerScheduler::on_packet_sent(std::uint64_t now_microseconds) noexcept
{
    last_send_microseconds_ = now_microseconds;
}

void ControlTimerScheduler::set_loss_state(bool has_loss,
    std::uint64_t now_microseconds,
    std::uint32_t nak_interval_microseconds,
    bool defer_initial_report) noexcept
{
    const auto previous_interval = nak_interval_microseconds_;
    nak_interval_microseconds_ =
        std::max(
            nak_interval_microseconds,
            minimum_nak_interval_microseconds);
    if (has_loss && !has_loss_) {
        next_nak_microseconds_ = now_microseconds;
        if (defer_initial_report) {
            next_nak_microseconds_ =
                now_microseconds
                    > std::numeric_limits<std::uint64_t>::max()
                        - nak_interval_microseconds_
                ? std::numeric_limits<std::uint64_t>::max()
                : now_microseconds + nak_interval_microseconds_;
        }
    }
    if (has_loss && has_loss_
        && nak_interval_microseconds_ < previous_interval) {
        // A newly measured RTT can replace the conservative startup estimate.
        // Do not leave the first repeat past a short live delivery deadline,
        // and never postpone a report which is already scheduled sooner.
        const auto maximum = std::numeric_limits<std::uint64_t>::max();
        const auto revised = now_microseconds
            + std::min<std::uint64_t>(
                nak_interval_microseconds_, maximum - now_microseconds);
        next_nak_microseconds_ = std::min(next_nak_microseconds_, revised);
    }
    has_loss_ = has_loss;
}

std::uint64_t ControlTimerScheduler::next_deadline(
    std::uint64_t now, bool retry_full_ack) const noexcept
{
    const auto maximum = (std::numeric_limits<std::uint64_t>::max)();
    auto deadline = last_send_microseconds_
        + std::min(configuration_.keepalive_interval_microseconds,
            maximum - last_send_microseconds_);
    if (acknowledgement_dirty_ || retry_full_ack) {
        deadline = std::min(deadline, next_ack_microseconds_);
        if (acknowledgement_dirty_
            && packets_since_full_ack_ >= next_lite_ack_threshold_) {
            deadline = std::min(deadline, now);
        }
    }
    if (has_loss_) {
        deadline = std::min(deadline, next_nak_microseconds_);
    }
    return deadline;
}

TimerActions ControlTimerScheduler::poll(
    std::uint64_t now_microseconds, bool retry_full_ack) noexcept
{
    TimerActions actions;
    if ((acknowledgement_dirty_ || retry_full_ack)
        && now_microseconds >= next_ack_microseconds_) {
        actions.push(TimerActionKind::full_acknowledgement);
        acknowledgement_dirty_ = false;
        packets_since_full_ack_ = 0;
        next_lite_ack_threshold_ = configuration_.lite_acknowledgement_packet_interval;
        next_ack_microseconds_ = now_microseconds
            + configuration_.acknowledgement_interval_microseconds;
    } else if (acknowledgement_dirty_
        && packets_since_full_ack_ >= next_lite_ack_threshold_) {
        actions.push(TimerActionKind::lite_acknowledgement);
        const auto step = configuration_.lite_acknowledgement_packet_interval;
        if (step != 0U) {
            const auto excess =
                packets_since_full_ack_ - next_lite_ack_threshold_;
            next_lite_ack_threshold_ += ((excess / step) + 1U) * step;
        }
    }
    if (has_loss_ && now_microseconds >= next_nak_microseconds_) {
        actions.push(TimerActionKind::periodic_loss_report);
        next_nak_microseconds_ = now_microseconds + nak_interval_microseconds_;
    }
    if (now_microseconds >= last_send_microseconds_
            + configuration_.keepalive_interval_microseconds) {
        actions.push(TimerActionKind::keepalive);
        last_send_microseconds_ = now_microseconds;
    }
    return actions;
}

void SenderRetransmissionTimer::on_data_packet_sent(
    std::uint64_t now_microseconds) noexcept
{
    if (armed_) {
        return;
    }
    last_acknowledgement_microseconds_ = now_microseconds;
    timeout_multiplier_ = 1;
    armed_ = true;
}

void SenderRetransmissionTimer::on_acknowledgement_received(
    std::uint64_t now_microseconds,
    bool has_packets_in_flight) noexcept
{
    last_acknowledgement_microseconds_ = now_microseconds;
    timeout_multiplier_ = 1;
    armed_ = has_packets_in_flight;
}

void SenderRetransmissionTimer::on_no_packets_in_flight() noexcept
{
    timeout_multiplier_ = 1;
    armed_ = false;
}

std::uint64_t SenderRetransmissionTimer::timeout_interval(
    std::uint32_t smoothed_round_trip_time_microseconds,
    std::uint32_t round_trip_time_variation_microseconds) const noexcept
{
    constexpr std::uint64_t synchronization_interval_microseconds = 10'000;
    const std::uint64_t round_trip_timeout =
        static_cast<std::uint64_t>(smoothed_round_trip_time_microseconds)
        + 4ULL * round_trip_time_variation_microseconds
        + 2ULL * synchronization_interval_microseconds;
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    if (round_trip_timeout != 0U
        && timeout_multiplier_
            > (maximum - synchronization_interval_microseconds)
                / round_trip_timeout) {
        return maximum;
    }
    return static_cast<std::uint64_t>(timeout_multiplier_)
            * round_trip_timeout
        + synchronization_interval_microseconds;
}

std::optional<std::uint64_t> SenderRetransmissionTimer::next_deadline(
    std::uint32_t smoothed_round_trip_time_microseconds,
    std::uint32_t round_trip_time_variation_microseconds) const noexcept
{
    if (!armed_) {
        return std::nullopt;
    }
    const auto interval = timeout_interval(
        smoothed_round_trip_time_microseconds,
        round_trip_time_variation_microseconds);
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    if (interval > maximum - last_acknowledgement_microseconds_) {
        return maximum;
    }
    return last_acknowledgement_microseconds_ + interval;
}

bool SenderRetransmissionTimer::poll(
    std::uint64_t now_microseconds,
    std::uint32_t smoothed_round_trip_time_microseconds,
    std::uint32_t round_trip_time_variation_microseconds) noexcept
{
    const auto deadline = next_deadline(
        smoothed_round_trip_time_microseconds,
        round_trip_time_variation_microseconds);
    if (!deadline.has_value() || now_microseconds < *deadline) {
        return false;
    }
    if (timeout_multiplier_ != std::numeric_limits<std::uint32_t>::max()) {
        ++timeout_multiplier_;
    }
    return true;
}

PacketPacer::PacketPacer(std::uint64_t bytes_per_second,
    std::size_t flow_window_packets) noexcept
    : bytes_per_second_(std::max<std::uint64_t>(bytes_per_second, 1U))
    , flow_window_packets_(std::max<std::size_t>(flow_window_packets, 1U))
{
}

PaceDecision PacketPacer::query(std::uint64_t now_microseconds,
    std::size_t packets_in_flight) const noexcept
{
    const std::size_t effective_window =
        std::min(flow_window_packets_, congestion_window_packets_);
    return {
        .ready = packets_in_flight < effective_window
            && now_microseconds >= next_send_microseconds_,
        .next_ready_microseconds = next_send_microseconds_,
    };
}

void PacketPacer::on_packet_sent(std::size_t bytes,
    std::uint64_t now_microseconds) noexcept
{
    if (!has_cached_interval_ || bytes != cached_packet_bytes_) {
        const std::uint64_t scaled_packet =
            static_cast<std::uint64_t>(bytes) * 1'000'000ULL;
        cached_packet_bytes_ = bytes;
        cached_quotient_ = scaled_packet / bytes_per_second_;
        cached_remainder_ = scaled_packet % bytes_per_second_;
        has_cached_interval_ = true;
    }

#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
    // Keep the ideal schedule while this send is no later than the credit
    // after its slot; otherwise start a fresh schedule at the send time.
    const bool keeps_schedule = has_schedule_
        && now_microseconds <= next_send_microseconds_
                + schedule_credit_microseconds_
                + coalescing_quantum_microseconds_;
#else
    const bool keeps_schedule = has_schedule_;
#endif

    std::uint64_t interval = 0;
    std::uint64_t remainder = 0;
    if (!keeps_schedule) {
        // A fresh schedule owes nothing to the one it replaces. Its first
        // interval is rounded up so a restart never runs ahead of the rate.
        interval = std::max<std::uint64_t>(
            1U, cached_quotient_ + (cached_remainder_ != 0U ? 1U : 0U));
    } else if (interval_remainder_ < bytes_per_second_) {
        // Whole microseconds for this packet plus the fraction carried from the
        // packets before it, so the schedule averages the configured rate. A
        // rounded-up interval alone loses up to a microsecond per packet, which
        // at a 2.5 us period is a sixth of the rate.
        interval = cached_quotient_;
        const std::uint64_t headroom = bytes_per_second_ - cached_remainder_;
        if (interval_remainder_ >= headroom) {
            ++interval;
            remainder = interval_remainder_ - headroom;
        } else {
            remainder = cached_remainder_ + interval_remainder_;
        }
        if (interval == 0U) {
            // No more than one packet per microsecond, as before.
            interval = 1U;
            remainder = 0U;
        }
    } else {
        // Rare fallback when set_rate() lowered bytes_per_second_ below the
        // previously carried remainder.
        const std::uint64_t scaled =
            static_cast<std::uint64_t>(bytes) * 1'000'000ULL
            + interval_remainder_;
        interval = scaled / bytes_per_second_;
        remainder = scaled % bytes_per_second_;
        if (interval == 0U) {
            interval = 1U;
            remainder = 0U;
        }
    }
#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
    // A fresh schedule starts at the send time. With a coalescing quantum a
    // late send has two parts: the wait the owner chose, up to the quantum,
    // and the lateness of the wake-up. Only the second is forgiven, so the
    // fresh schedule starts the quantum before the send time. Forgiving both
    // would lose the deliberate wait at every late wake-up and lower the
    // rate. A send later than the credit and the quantum is then followed
    // by at most the quantum's worth of packets.
    const std::uint64_t fresh_base = has_schedule_
        ? now_microseconds - coalescing_quantum_microseconds_
        : now_microseconds;
    const std::uint64_t base =
        keeps_schedule ? next_send_microseconds_ : fresh_base;
    next_send_microseconds_ = base + interval;
    has_schedule_ = true;
#else
    // Preserve the previous schedule on Windows and other platforms: a late
    // send starts the next interval at its actual send time. The very first
    // interval is rounded up, like the first of a fresh schedule above.
    has_schedule_ = true;
    next_send_microseconds_ =
        std::max(next_send_microseconds_, now_microseconds) + interval;
#endif
    interval_remainder_ = remainder;
    last_interval_microseconds_ = interval;
}

void PacketPacer::set_schedule_credit(std::uint64_t microseconds) noexcept
{
    schedule_credit_microseconds_ = microseconds;
}

void PacketPacer::set_coalescing_quantum(std::uint64_t microseconds) noexcept
{
    coalescing_quantum_microseconds_ =
        std::min(microseconds, maximum_coalescing_quantum_microseconds);
}

std::uint64_t PacketPacer::coalesced_ready_microseconds(
    std::size_t waiting_packets) const noexcept
{
    if (coalescing_quantum_microseconds_ == 0U || !has_schedule_
        || last_interval_microseconds_ == 0U || waiting_packets < 2U) {
        return next_send_microseconds_;
    }
    // Whole packet intervals only, and no more of them than packets wait:
    // waiting longer than the last slot that can be filled would delay every
    // packet of the batch without adding one to it.
    // A carried fraction makes some intervals one microsecond longer than
    // the last one; allow for it so the last packet of the batch is due.
    const std::uint64_t interval =
        last_interval_microseconds_ + (interval_remainder_ != 0U ? 1U : 0U);
    const std::uint64_t further_packets = std::min<std::uint64_t>(
        coalescing_quantum_microseconds_ / interval, waiting_packets - 1U);
    return next_send_microseconds_ + further_packets * interval;
}

void TimerWakeMonitor::observe(std::uint64_t lateness_microseconds) noexcept
{
    if (lateness_microseconds > late_threshold_microseconds) {
        punctual_streak_ = 0;
        if (late_streak_ < late_streak_to_enter) {
            ++late_streak_;
        }
        if (late_streak_ >= late_streak_to_enter) {
            coarse_ = true;
        }
        return;
    }
    late_streak_ = 0;
    if (lateness_microseconds <= punctual_threshold_microseconds) {
        if (punctual_streak_ < punctual_streak_to_leave) {
            ++punctual_streak_;
        }
        if (punctual_streak_ >= punctual_streak_to_leave) {
            coarse_ = false;
        }
    }
}

void CoarseTimerProbeSpacing::on_enter(std::uint64_t now_microseconds) noexcept
{
    const bool reentered = has_left_
        && now_microseconds - left_microseconds_ < reentry_window_microseconds;
    episode_start_interval_microseconds_ = reentered
        ? std::min(
              episode_start_interval_microseconds_ * 2U, maximum_microseconds)
        : initial_microseconds;
    interval_microseconds_ = episode_start_interval_microseconds_;
}

void CoarseTimerProbeSpacing::on_leave(std::uint64_t now_microseconds) noexcept
{
    left_microseconds_ = now_microseconds;
    has_left_ = true;
}

void CoarseTimerProbeSpacing::on_wake(
    std::uint64_t lateness_microseconds) noexcept
{
    if (lateness_microseconds
        > TimerWakeMonitor::punctual_threshold_microseconds) {
        interval_microseconds_ =
            std::min(interval_microseconds_ * 2U, maximum_microseconds);
    }
}

void PacketPacer::set_rate(std::uint64_t bytes_per_second) noexcept
{
    const std::uint64_t clamped = std::max<std::uint64_t>(bytes_per_second, 1U);
    if (clamped == bytes_per_second_) {
        return;
    }
    bytes_per_second_ = clamped;
    has_cached_interval_ = false;
}

void PacketPacer::set_flow_window(std::size_t packets) noexcept
{
    flow_window_packets_ = std::max<std::size_t>(packets, 1U);
}

void PacketPacer::set_congestion_window(std::size_t packets) noexcept
{
    congestion_window_packets_ = std::max<std::size_t>(packets, 1U);
}

void PacketPacer::clear_congestion_window() noexcept
{
    congestion_window_packets_ = (std::numeric_limits<std::size_t>::max)();
}

TsbpdClock::TsbpdClock(std::uint64_t handshake_arrival_microseconds,
    PacketTimestamp handshake_timestamp,
    std::uint32_t delay_microseconds) noexcept
    : time_base_microseconds_(
          static_cast<std::int64_t>(handshake_arrival_microseconds)
          - static_cast<std::int64_t>(handshake_timestamp.value()))
    , latest_unwrapped_timestamp_(handshake_timestamp.value())
    , last_slew_timestamp_(handshake_timestamp.value())
    , delay_microseconds_(delay_microseconds)
{
}

std::uint64_t TsbpdClock::project(PacketTimestamp timestamp) const noexcept
{
    // Unwrap relative to the latest value using the signed 32-bit distance, so
    // a timestamp that is slightly behind the latest one (a reordered packet,
    // or a source time before the connection origin that wrapped to a large
    // 32-bit value) resolves to a point just below the latest value instead of
    // being mistaken for a nearly-full-period jump ahead. The base is never
    // moved backwards through a wrap, and a distance that would place the
    // packet before time zero is clamped there.
    const std::uint32_t latest_low =
        static_cast<std::uint32_t>(latest_unwrapped_timestamp_);
    const std::int32_t distance =
        static_cast<std::int32_t>(timestamp.value() - latest_low);
    const std::int64_t candidate_signed =
        static_cast<std::int64_t>(latest_unwrapped_timestamp_)
        + static_cast<std::int64_t>(distance);
    const std::uint64_t candidate = candidate_signed <= 0
        ? 0ULL
        : static_cast<std::uint64_t>(candidate_signed);
    return candidate;
}

std::uint64_t TsbpdClock::unwrap(PacketTimestamp timestamp) noexcept
{
    const auto candidate = project(timestamp);
    latest_unwrapped_timestamp_ =
        std::max(latest_unwrapped_timestamp_, candidate);
    return candidate;
}

void TsbpdClock::advance_applied_drift(
    std::uint64_t unwrapped_timestamp) noexcept
{
    if (unwrapped_timestamp <= last_slew_timestamp_) {
        return;
    }
    const std::uint64_t elapsed =
        unwrapped_timestamp - last_slew_timestamp_;
    last_slew_timestamp_ = unwrapped_timestamp;

    if (applied_drift_microseconds_ == target_drift_microseconds_) {
        slew_remainder_ = 0;
        return;
    }

    const std::uint64_t scaled_budget =
        elapsed * maximum_tsbpd_slew_parts_per_million + slew_remainder_;
    const std::uint64_t budget = scaled_budget / parts_per_million;
    slew_remainder_ = scaled_budget % parts_per_million;
    if (budget == 0U) {
        return;
    }

    const std::int64_t difference =
        target_drift_microseconds_ - applied_drift_microseconds_;
    const std::uint64_t magnitude = difference < 0
        ? static_cast<std::uint64_t>(-difference)
        : static_cast<std::uint64_t>(difference);
    const auto step = static_cast<std::int64_t>(
        std::min(budget, magnitude));
    applied_drift_microseconds_ += difference < 0 ? -step : step;
    if (applied_drift_microseconds_ == target_drift_microseconds_) {
        slew_remainder_ = 0;
    }
}

std::uint64_t TsbpdClock::delivery_time(PacketTimestamp timestamp) noexcept
{
    if (shared_state_) {
        std::lock_guard lock(shared_state_->mutex);
        return shared_state_->clock.delivery_time(timestamp);
    }
    const auto unwrapped = unwrap(timestamp);
    advance_applied_drift(unwrapped);
    const std::int64_t signed_delivery = time_base_microseconds_
        + static_cast<std::int64_t>(unwrapped)
        + delay_microseconds_ + applied_drift_microseconds_;
    return signed_delivery <= 0 ? 0U : static_cast<std::uint64_t>(signed_delivery);
}

std::uint64_t TsbpdClock::control_delivery_time(
    PacketTimestamp timestamp) const noexcept
{
    if (shared_state_) {
        std::lock_guard lock(shared_state_->mutex);
        return shared_state_->clock.control_delivery_time(timestamp);
    }
    const auto signed_delivery = time_base_microseconds_
        + static_cast<std::int64_t>(project(timestamp)) + delay_microseconds_
        + applied_drift_microseconds_;
    return signed_delivery <= 0 ? 0U
                                : static_cast<std::uint64_t>(signed_delivery);
}

bool TsbpdClock::ready(PacketTimestamp timestamp,
    std::uint64_t now_microseconds) noexcept
{
    return now_microseconds >= delivery_time(timestamp);
}

bool TsbpdClock::too_late(PacketTimestamp timestamp,
    std::uint64_t now_microseconds,
    std::uint32_t tolerance_microseconds) noexcept
{
    const auto delivery = delivery_time(timestamp);
    return now_microseconds > delivery
        && now_microseconds - delivery > tolerance_microseconds;
}

void TsbpdClock::advance_idle_epoch(std::uint64_t arrival_microseconds) noexcept
{
    // Keep idle connections on the local elapsed-time epoch. A control's
    // timestamp is only a drift sample, never the epoch reference. This
    // also avoids the half-wrap ambiguity after a long DATA-free interval.
    const auto local_source_time =
        static_cast<std::int64_t>(arrival_microseconds)
        - time_base_microseconds_ - applied_drift_microseconds_;
    if (local_source_time > 0) {
        latest_unwrapped_timestamp_ = std::max(latest_unwrapped_timestamp_,
            static_cast<std::uint64_t>(local_source_time));
    }
}

void TsbpdClock::observe_idle_arrival(
    std::uint64_t arrival_microseconds) noexcept
{
    if (shared_state_) {
        std::lock_guard lock(shared_state_->mutex);
        shared_state_->clock.observe_idle_arrival(arrival_microseconds);
        return;
    }
    advance_idle_epoch(arrival_microseconds);
}

DriftUpdate TsbpdClock::observe_arrival(PacketTimestamp timestamp,
    std::uint64_t arrival_microseconds,
    std::optional<std::uint32_t> round_trip_time_microseconds,
    bool advance_epoch) noexcept
{
    if (shared_state_) {
        std::lock_guard lock(shared_state_->mutex);
        return shared_state_->clock.observe_arrival(timestamp,
            arrival_microseconds, round_trip_time_microseconds, advance_epoch);
    }
    if (!first_round_trip_time_microseconds_.has_value()
        && round_trip_time_microseconds.has_value()) {
        first_round_trip_time_microseconds_ = round_trip_time_microseconds;
    }
    if (!advance_epoch)
        advance_idle_epoch(arrival_microseconds);
    const auto unwrapped =
        advance_epoch ? unwrap(timestamp) : project(timestamp);
    // An estimator's startup default is not a path-delay observation. Keep
    // sampling physical drift without the RTT term until a valid RTT exists,
    // including samples from an unmeasured member of a shared group clock.
    const auto rtt_delta = round_trip_time_microseconds.has_value()
        ? (static_cast<std::int64_t>(*round_trip_time_microseconds)
              - static_cast<std::int64_t>(*first_round_trip_time_microseconds_))
            / 2
        : 0;
    const auto expected_arrival = time_base_microseconds_
        + static_cast<std::int64_t>(unwrapped) + rtt_delta;
    const auto update = drift_sampler_.observe(
        static_cast<std::int64_t>(arrival_microseconds) - expected_arrival);
    if (update.window_complete) {
        target_drift_microseconds_ += update.correction_microseconds;
    }
    return update;
}

} // namespace robotweax::srt
