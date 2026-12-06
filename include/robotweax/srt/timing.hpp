#pragma once

#include "robotweax/srt/live.hpp"
#include "robotweax/srt/rtt.hpp"
#include "robotweax/srt/sequence.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>

namespace robotweax::srt {

struct TsbpdClockState;
namespace compat {
class ConnectionRuntime;
}

enum class TimerActionKind : std::uint8_t {
    full_acknowledgement,
    lite_acknowledgement,
    periodic_loss_report,
    keepalive,
};

struct TimerActions {
    std::array<TimerActionKind, 4> values{};
    std::size_t size = 0;

    constexpr void push(TimerActionKind action) noexcept
    {
        if (size < values.size()) {
            values[size++] = action;
        }
    }
};

class ControlTimerScheduler {
public:
    struct Configuration {
        std::uint64_t acknowledgement_interval_microseconds = 10'000;
        std::uint64_t keepalive_interval_microseconds = 1'000'000;
        std::uint32_t lite_acknowledgement_packet_interval = 64;
    };

    explicit ControlTimerScheduler(std::uint64_t start_microseconds);
    ControlTimerScheduler(std::uint64_t start_microseconds,
        Configuration configuration);

    // Change cadence without resetting the last DATA send time.
    void set_keepalive_interval(std::uint64_t microseconds) noexcept;
    void on_data_received(std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool acknowledgement_dirty() const noexcept
    {
        return acknowledgement_dirty_;
    }
    void on_receive_buffer_released(
        std::uint64_t now_microseconds, bool expedite = true) noexcept;
    // Force the pending full acknowledgement out of cadence, e.g. on close, so
    // a peer waiting to drain its send buffer still receives the final
    // cumulative ACK when the 10 ms deadline has not yet elapsed. Returns true
    // when a full acknowledgement is due and resets the cadence bookkeeping the
    // same way a scheduled full ACK does.
    [[nodiscard]] bool flush_full_acknowledgement(
        std::uint64_t now_microseconds) noexcept;

    void on_packet_sent(std::uint64_t now_microseconds) noexcept;
    void set_loss_state(bool has_loss, std::uint64_t now_microseconds,
        std::uint32_t nak_interval_microseconds,
        bool defer_initial_report = false) noexcept;
    [[nodiscard]] TimerActions poll(
        std::uint64_t now_microseconds, bool retry_full_ack = false) noexcept;
    [[nodiscard]] std::uint64_t next_deadline(std::uint64_t now_microseconds,
        bool retry_full_ack = false) const noexcept;

private:
    Configuration configuration_;
    std::uint64_t next_ack_microseconds_ = 0;
    std::uint64_t next_nak_microseconds_ = 0;
    std::uint64_t last_send_microseconds_ = 0;
    std::uint32_t packets_since_full_ack_ = 0;
    std::uint32_t next_lite_ack_threshold_ = 64;
    std::uint32_t nak_interval_microseconds_ =
        minimum_nak_interval_microseconds;
    bool acknowledgement_dirty_ = false;
    bool has_loss_ = false;
};

// Tracks the sender-side acknowledgement timeout independently from loss
// detection and congestion control. SRT grows the timeout linearly after
// every consecutive expiration:
//
//   timeout = count * (SRTT + 4 * RTTVar + 2 * SYN) + SYN
//
// where SYN is the 10 ms control interval. An accepted cumulative ACK resets
// the count, while an idle sender disarms the timer.
class SenderRetransmissionTimer {
public:
    explicit SenderRetransmissionTimer(
        std::uint64_t start_microseconds = 0) noexcept
        : last_acknowledgement_microseconds_(start_microseconds)
    {
    }

    void on_data_packet_sent(std::uint64_t now_microseconds) noexcept;
    void on_acknowledgement_received(
        std::uint64_t now_microseconds,
        bool has_packets_in_flight) noexcept;
    void on_no_packets_in_flight() noexcept;

    [[nodiscard]] bool poll(
        std::uint64_t now_microseconds,
        std::uint32_t smoothed_round_trip_time_microseconds,
        std::uint32_t round_trip_time_variation_microseconds) noexcept;
    [[nodiscard]] std::optional<std::uint64_t> next_deadline(
        std::uint32_t smoothed_round_trip_time_microseconds,
        std::uint32_t round_trip_time_variation_microseconds) const noexcept;
    [[nodiscard]] std::uint32_t timeout_multiplier() const noexcept
    {
        return timeout_multiplier_;
    }
    [[nodiscard]] bool armed() const noexcept { return armed_; }

private:
    [[nodiscard]] std::uint64_t timeout_interval(
        std::uint32_t smoothed_round_trip_time_microseconds,
        std::uint32_t round_trip_time_variation_microseconds) const noexcept;

    std::uint64_t last_acknowledgement_microseconds_ = 0;
    std::uint32_t timeout_multiplier_ = 1;
    bool armed_ = false;
};

struct PaceDecision {
    bool ready = false;
    std::uint64_t next_ready_microseconds = 0;
};

// On Linux and macOS, rate pacer with a bounded schedule credit. The next
// send slot advances along the ideal schedule when a send is no later than
// the credit after its slot. A late timer wake can then send missed packets
// back to back without lowering the average rate.
// Intervals are whole microseconds; the fraction left over is carried to the
// following packets while a schedule is kept, so the average rate is exact.
// A send later than the credit (an idle source, a closed flow window) starts
// a fresh schedule at the send time, so a pause is never followed by a burst
// larger than the credit's worth of packets. Windows and other platforms
// retain the previous schedule based on the actual send time.
//
// A coalescing quantum lets the owner serve a pacing wait late on purpose:
// coalesced_ready_microseconds() is the slot of the last packet that becomes
// due within the quantum after the next slot, so one wake-up sends that many
// packets back to back. The quantum is added to the schedule credit, which
// keeps the average rate and bounds a burst to the quantum plus the credit.
// A send later than that starts a fresh schedule the quantum before the send
// time: the deliberate wait is kept and only the lateness beyond it is
// forgiven, so such a send is followed by the quantum's worth of packets.
class PacketPacer {
public:
    static constexpr std::uint64_t default_schedule_credit_microseconds = 1'000;
    static constexpr std::uint64_t maximum_coalescing_quantum_microseconds =
        10'000;

    PacketPacer(std::uint64_t bytes_per_second,
        std::size_t flow_window_packets) noexcept;

    [[nodiscard]] PaceDecision query(std::uint64_t now_microseconds,
        std::size_t packets_in_flight) const noexcept;
    void on_packet_sent(std::size_t bytes,
        std::uint64_t now_microseconds) noexcept;
    void set_rate(std::uint64_t bytes_per_second) noexcept;
    void set_flow_window(std::size_t packets) noexcept;
    [[nodiscard]] std::size_t flow_window() const noexcept
    {
        return flow_window_packets_;
    }
    void set_congestion_window(std::size_t packets) noexcept;
    void clear_congestion_window() noexcept;
    void set_schedule_credit(std::uint64_t microseconds) noexcept;
    [[nodiscard]] std::uint64_t schedule_credit_microseconds() const noexcept
    {
        return schedule_credit_microseconds_;
    }
    // Values above maximum_coalescing_quantum_microseconds are clamped.
    void set_coalescing_quantum(std::uint64_t microseconds) noexcept;
    [[nodiscard]] std::uint64_t coalescing_quantum_microseconds() const noexcept
    {
        return coalescing_quantum_microseconds_;
    }
    // The time to wake for the next send when it may be served late, given
    // how many packets are waiting to be sent. Equal to the next slot when
    // the quantum is zero, no schedule exists yet, fewer than two packets
    // wait, or not even one further packet becomes due within the quantum.
    [[nodiscard]] std::uint64_t coalesced_ready_microseconds(
        std::size_t waiting_packets) const noexcept;

private:
    std::uint64_t bytes_per_second_ = 1;
    std::size_t flow_window_packets_ = 1;
    std::size_t congestion_window_packets_ =
        (std::numeric_limits<std::size_t>::max)();
    std::uint64_t next_send_microseconds_ = 0;
    // Fraction of a microsecond owed to the schedule, in units of
    // 1 / bytes_per_second_ microseconds.
    std::uint64_t interval_remainder_ = 0;
    std::uint64_t schedule_credit_microseconds_ =
        default_schedule_credit_microseconds;
    std::uint64_t coalescing_quantum_microseconds_ = 0;
    // Whole-microsecond interval of the most recent packet, the estimate for
    // the packets that follow it.
    std::uint64_t last_interval_microseconds_ = 0;
    std::size_t cached_packet_bytes_ = 0;
    std::uint64_t cached_quotient_ = 0;
    std::uint64_t cached_remainder_ = 0;
    bool has_cached_interval_ = false;
    bool has_schedule_ = false;
};

// Watches how late timer-driven wake-ups arrive. When wake-ups are
// repeatedly later than a pacer can absorb (coarse OS timers), it reports
// that sub-millisecond deadlines should be served by resubmitting instead
// of by a timer, and it returns to timer waits once wake-ups are punctual
// again.
class TimerWakeMonitor {
public:
    static constexpr std::uint64_t late_threshold_microseconds = 1'000;
    static constexpr std::uint64_t punctual_threshold_microseconds = 250;
    static constexpr unsigned late_streak_to_enter = 3;
    static constexpr unsigned punctual_streak_to_leave = 4;

    // Records one timer wake-up that arrived `lateness` after its deadline.
    void observe(std::uint64_t lateness_microseconds) noexcept;
    [[nodiscard]] bool coarse() const noexcept
    {
        return coarse_;
    }

private:
    unsigned late_streak_ = 0;
    unsigned punctual_streak_ = 0;
    bool coarse_ = false;
};

// Spaces the timer probes a channel takes while its wake-ups are coarse.
// Between probes the channel resubmits instead of waiting, which keeps a
// worker busy, so a short stall should be probed and left quickly: the
// first probes follow closely. Probes that are still not punctual, and
// episodes that follow each other closely, back the spacing off to the
// maximum, where a host whose timers are coarse throughout settles.
class CoarseTimerProbeSpacing {
public:
    static constexpr std::uint64_t initial_microseconds = 5'000;
    static constexpr std::uint64_t maximum_microseconds = 100'000;
    static constexpr std::uint64_t reentry_window_microseconds = 1'000'000;

    // The monitor entered or left coarse mode at `now`.
    void on_enter(std::uint64_t now_microseconds) noexcept;
    void on_leave(std::uint64_t now_microseconds) noexcept;
    // A wake-up observed while coarse arrived `lateness` after its deadline.
    void on_wake(std::uint64_t lateness_microseconds) noexcept;
    [[nodiscard]] std::uint64_t interval_microseconds() const noexcept
    {
        return interval_microseconds_;
    }

private:
    std::uint64_t interval_microseconds_ = initial_microseconds;
    std::uint64_t episode_start_interval_microseconds_ = initial_microseconds;
    std::uint64_t left_microseconds_ = 0;
    bool has_left_ = false;
};

class TsbpdClock {
public:
    TsbpdClock(std::uint64_t handshake_arrival_microseconds,
        PacketTimestamp handshake_timestamp,
        std::uint32_t delay_microseconds) noexcept;

    [[nodiscard]] std::uint64_t delivery_time(
        PacketTimestamp timestamp) noexcept;
    // Control timestamps may be projected, but must not advance the DATA
    // epoch or the drift slew.
    [[nodiscard]] std::uint64_t control_delivery_time(
        PacketTimestamp timestamp) const noexcept;
    [[nodiscard]] bool ready(PacketTimestamp timestamp,
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool too_late(PacketTimestamp timestamp,
        std::uint64_t now_microseconds,
        std::uint32_t tolerance_microseconds) noexcept;
    // Keeps the DATA epoch on the local elapsed time while only controls
    // arrive, so the first DATA after a long idle interval unwraps correctly.
    // Takes no drift sample.
    void observe_idle_arrival(std::uint64_t arrival_microseconds) noexcept;
    [[nodiscard]] DriftUpdate observe_arrival(PacketTimestamp timestamp,
        std::uint64_t arrival_microseconds,
        std::optional<std::uint32_t> round_trip_time_microseconds,
        bool advance_epoch = true) noexcept;

private:
    friend class compat::ConnectionRuntime;
    void advance_idle_epoch(std::uint64_t arrival_microseconds) noexcept;
    // Only the compatibility runtime opts group members into this shared
    // clock. Ordinary connections retain their allocation-free local clock.
    void share_group_clock(std::shared_ptr<TsbpdClockState>& state);
    std::shared_ptr<TsbpdClockState> shared_state_;
    [[nodiscard]] std::uint64_t project(
        PacketTimestamp timestamp) const noexcept;
    [[nodiscard]] std::uint64_t unwrap(PacketTimestamp timestamp) noexcept;
    void advance_applied_drift(std::uint64_t unwrapped_timestamp) noexcept;

    std::int64_t time_base_microseconds_ = 0;
    std::uint64_t latest_unwrapped_timestamp_ = 0;
    std::uint64_t last_slew_timestamp_ = 0;
    std::uint32_t delay_microseconds_ = 0;
    std::int64_t target_drift_microseconds_ = 0;
    std::int64_t applied_drift_microseconds_ = 0;
    std::uint64_t slew_remainder_ = 0;
    DriftSampler drift_sampler_{};
    std::optional<std::uint32_t> first_round_trip_time_microseconds_;
};

} // namespace robotweax::srt
