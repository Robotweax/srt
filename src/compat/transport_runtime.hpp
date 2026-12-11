#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/ag1_receive_observations.hpp"
#pragma once

#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/fec.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/session.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "robotweax/srt/udp.hpp"
#include "compat/acp1_group_context.hpp"
#include "compat/dispatch_transmit_state.hpp"
#include "compat/runtime_scheduler.hpp"
#include "compat/standby_rtt_service.hpp"
#include "compat/readiness.hpp"
#include "compat/socket_readiness.hpp"
#include "compat/statistics.hpp"
#include "compat/submillisecond_pacing_platform.hpp"
#include "compat/hybrid/hybrid_native.hpp"
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#include "compat/ag1_key_lifetime.hpp"
#endif
#ifdef ENABLE_MAXREXMITBW
#include "compat/retransmission_budget.hpp"
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <thread>
#include <unordered_map>
#include <vector>

namespace robotweax::srt::extensions {
class MemberFilterRuntime;
}

namespace robotweax::srt::compat {

class ConnectionBreakCallback;
class ConnectionRuntime;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
class Ag1ChannelLease;
class PreparedGroupMember;
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
namespace ag1 {
class PreparedMember;
}
#endif
class DispatchTransmitState;
class RuntimeWorkExecutor;
class GroupRuntimeAdmission;
class GroupSendBinding;
struct GroupRuntimeSendState;
struct GroupRecord;
struct RetainedGroupReceiveBatch;

// Local routing metadata, never inferred from a packet's destination ID.
enum class PacketIngress : std::uint8_t {
    unicast_session,
    multicast_data,
};

// A source announcement is wire metadata; a scope selector belongs to the
// receiver's local interface. Neither is learned from incoming datagrams.
struct MulticastIngressConfiguration {
    MulticastSource source;
    std::uint32_t interface_scope_id = 0;
};

// Immutable after route publication. Shared ownership keeps an old identity
// alive across the route lookup/admission gap, preventing address reuse (ABA).
class DatagramChannel;
class MulticastIngressBinding {
    friend class DatagramChannel;
    friend class ConnectionRuntime;
    friend struct MulticastIngressTestAccess;
    std::uint64_t generation_ = 0;
    std::uint32_t destination_socket_id_ = 0;
    IpEndpoint source_ {};
    // The channel that published this identity. A replacement retires the
    // route there, so no stale entry outlives the identity it carried.
    std::weak_ptr<DatagramChannel> owner_;
};

struct HandshakeRouteKey {
    IpEndpoint peer{};
    std::uint32_t peer_socket_id = 0;

    [[nodiscard]] friend constexpr bool operator==(
        const HandshakeRouteKey&,
        const HandshakeRouteKey&) noexcept = default;
};

struct HandshakeRouteKeyHash {
    [[nodiscard]] std::size_t operator()(
        const HandshakeRouteKey& key) const noexcept;
};

struct HandshakeEnvelope {
    HandshakeMessage message{};
    ControlHeader control{};
    IpEndpoint peer{};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::array<std::byte, 1500> raw_datagram {};
    std::size_t raw_size = 0;
#endif
};

struct DatagramEnvelope {
    static constexpr std::size_t maximum_size = 1500U;

    std::array<std::byte, maximum_size> bytes{};
    std::size_t size = 0;
    IpEndpoint peer{};
};

enum class InboxPopStatus : std::uint8_t {
    received,
    timeout,
    closed,
};

class HandshakeInbox {
public:
    using ReadyFunction = void (*)(void*) noexcept;

    explicit HandshakeInbox(std::size_t capacity);

    [[nodiscard]] bool push(const HandshakeEnvelope& envelope) noexcept;
    [[nodiscard]] InboxPopStatus pop_for(
        HandshakeEnvelope& envelope,
        std::chrono::milliseconds timeout) noexcept;
    [[nodiscard]] InboxPopStatus pop_matching(HandshakeEnvelope& envelope,
        IpEndpoint peer, std::uint32_t peer_socket_id) noexcept;
    struct ExtractionResult {
        std::size_t copied = 0;
        std::size_t discarded = 0;
        std::size_t examined = 0;
        std::size_t moved = 0;
    };

    // Remove all matches in one stable pass. Copy only the bounded output
    // prefix; excess matches are discarded and may be retried on the setup
    // route. No encoding, allocation or callback runs under the inbox lock.
    [[nodiscard]] ExtractionResult extract_matching(
        std::span<HandshakeEnvelope> output, IpEndpoint peer,
        std::uint32_t peer_socket_id) noexcept;
    [[nodiscard]] bool set_ready_handler(
        ReadyFunction function, std::weak_ptr<void> context) noexcept;
    void clear_ready_handler() noexcept;
    [[nodiscard]] bool ready() noexcept;
    [[nodiscard]] bool empty() noexcept;
    void close() noexcept;

private:
    ::robotweax::srt::compat::lks::Mutex<> mutex_;
    ::robotweax::srt::compat::lks::ConditionVariable ready_;
    std::vector<HandshakeEnvelope> entries_;
    std::size_t capacity_ = 0;
    std::size_t head_ = 0;
    std::size_t size_ = 0;
    ReadyFunction ready_handler_ = nullptr;
    std::weak_ptr<void> ready_context_;
    bool closed_ = false;
};

class DatagramInbox {
public:
    using ReadyFunction = void (*)(void*) noexcept;

    explicit DatagramInbox(std::size_t capacity);

    [[nodiscard]] bool push(
        std::span<const std::byte> datagram,
        IpEndpoint peer) noexcept;
    [[nodiscard]] InboxPopStatus pop_for(
        DatagramEnvelope& envelope,
        std::chrono::milliseconds timeout) noexcept;
    [[nodiscard]] bool set_ready_handler(
        ReadyFunction function, std::weak_ptr<void> context) noexcept;
    void clear_ready_handler() noexcept;
    [[nodiscard]] bool ready() noexcept;
    void close() noexcept;

private:
    ::robotweax::srt::compat::lks::Mutex<> mutex_;
    ::robotweax::srt::compat::lks::ConditionVariable ready_;
    std::vector<DatagramEnvelope> entries_;
    std::size_t capacity_ = 1U;
    std::size_t head_ = 0;
    std::size_t size_ = 0;
    ReadyFunction ready_handler_ = nullptr;
    std::weak_ptr<void> ready_context_;
    bool closed_ = false;
};

enum class MessageIoStatus : std::uint8_t {
    success,
    would_block,
    timeout,
    local_closed,
    peer_closed,
    peer_error,
    broken,
    buffer_too_small,
    invalid_state,
};

struct ValidatedPeerAck {
    SequenceNumber next_send_sequence {};
    std::uint64_t next_send_position = 0;
    std::uint64_t position = 0;

    [[nodiscard]] SequenceNumber initial_sequence() const noexcept
    {
        return next_send_sequence.advanced(
            0U - static_cast<std::uint32_t>(next_send_position));
    }

    [[nodiscard]] SequenceNumber next_sequence() const noexcept
    {
        return initial_sequence().advanced(
            static_cast<std::uint32_t>(position));
    }

    [[nodiscard]] std::int32_t progress_from(
        SequenceNumber boundary) const noexcept
    {
        const auto lag = next_send_sequence.distance_from(boundary);
        if (lag <= 0 || !covers_start(boundary))
            return 0;
        // Compare positions in the member's current epoch so an ACK left
        // behind across rollover cannot qualify as new progress.
        const auto unacknowledged = next_send_position - position;
        return static_cast<std::uint64_t>(lag) > unacknowledged
            ? lag - static_cast<std::int32_t>(unacknowledged)
            : 0;
    }

    [[nodiscard]] bool covers_start(SequenceNumber boundary) const noexcept
    {
        const auto distance = next_send_sequence.distance_from(boundary);
        return distance <= 0
            || static_cast<std::uint64_t>(distance) <= next_send_position;
    }
};

struct GroupAckTrackingSnapshot {
    bool group_bound = false;
    bool caller_committed = false;
    bool authenticated_peer_ack_known = false;
    bool ack_interval_overflow = false;
    std::uint64_t ack_interval_overflow_events = 0;
    std::uint64_t authenticated_peer_ack_watermark = 0;
    CoalescedPositionIntervals clean_ack_ranges {};
    CoalescedPositionIntervals sender_dropped_ranges {};
};

struct RuntimeResponseHealth {
    std::uint64_t now_microseconds = 0;
    std::uint64_t last_response_microseconds = 0;
    bool last_authenticated_peer_control_known = false;
    std::uint64_t last_authenticated_peer_control_microseconds = 0;
    std::uint64_t peer_idle_timeout_microseconds = 0;
    std::uint32_t smoothed_rtt_microseconds = 0;
    std::uint32_t rtt_variation_microseconds = 0;
    std::uint32_t peer_latency_microseconds = 0;
    SequenceNumber acknowledged_sequence{};
    ValidatedPeerAck peer_ack {};
    SequenceNumber next_send_sequence{};
    bool send_buffer_empty = true;
    // Since when the oldest retained packet awaits ACK; empty when none does.
    std::optional<std::uint64_t> outstanding_since_microseconds;
};

struct RuntimeBufferPacketCounts {
    std::size_t unacknowledged_send = 0;
    std::size_t available_receive = 0;
};

struct RuntimeReceiveSnapshot {
    std::optional<SequenceNumber> readable_sequence = std::nullopt;
    std::optional<std::chrono::steady_clock::time_point> next_delivery =
        std::nullopt;
    SequenceNumber floor_sequence {};
    bool complete_expected = false;
    bool buffered = false;
    bool terminal = false;
};

struct RuntimePollResult {
    bool immediate_work = false;
    std::optional<std::chrono::microseconds> next_work_delay = std::nullopt;
    bool receive_wait_safe = false;
    // Set when every known deadline lies in the future: the wait until the
    // earliest one. While traffic is sparse the channel may then wait for
    // socket readiness this long instead of using the short poll. Dense
    // traffic ignores it and keeps next_work_delay unchanged.
    std::optional<std::chrono::microseconds> quiet_receive_wait = std::nullopt;
    bool coarse_timer_probe = false;
    std::optional<std::chrono::steady_clock::time_point> next_work_deadline =
        std::nullopt;
};

struct MessageIoResult {
    MessageIoStatus status = MessageIoStatus::success;
    std::size_t bytes = 0;
    std::uint32_t message_number = 0;
    SequenceNumber first_sequence{};
    SequenceNumber next_sequence{};
    std::int64_t source_time_microseconds = 0;
    int system_error = 0;
};

class DatagramChannel : public std::enable_shared_from_this<DatagramChannel> {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    friend class hybrid::MembershipRecovery;
#endif
public:
    using SendHook = UdpIoResult (*)(
        std::span<const std::byte>,
        IpEndpoint,
        void*) noexcept;

    DatagramChannel() = default;
    explicit DatagramChannel(IpAddressFamily family) noexcept;
    explicit DatagramChannel(UdpSocket acquired_socket) noexcept;
    ~DatagramChannel();

    DatagramChannel(const DatagramChannel&) = delete;
    DatagramChannel& operator=(const DatagramChannel&) = delete;

    UdpSocket socket;

    [[nodiscard]] UdpIoResult send_datagram(
        std::span<const std::byte> bytes,
        IpEndpoint peer) noexcept;
    [[nodiscard]] UdpIoResult try_send_monitoring_datagram(
        std::span<const std::byte> bytes, IpEndpoint peer) noexcept;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
    // Submits one connection's due datagrams in order and returns the
    // accepted prefix length; see UdpSocket::send_batch for `rejection`. The
    // testing send hook sees every datagram of the prefix, one call each.
    [[nodiscard]] std::size_t send_datagram_batch(
        std::span<const std::span<const std::byte>> datagrams, IpEndpoint peer,
        UdpIoResult& rejection) noexcept;
#endif
    void set_send_hook_for_testing(
        SendHook hook, void* context) noexcept;
    void inject_setup_datagram_for_testing(
        std::span<const std::byte> datagram, IpEndpoint peer) noexcept;
    [[nodiscard]] bool register_connection(
        std::uint32_t protocol_socket_id,
        std::shared_ptr<ConnectionRuntime> runtime) noexcept;
    // The factory runs under the routing lock and must not call the channel.
    // Failure leaves the setup route and queued input available for retry.
    using RuntimeFactory = std::shared_ptr<ConnectionRuntime> (*)(void*);
    [[nodiscard]] std::shared_ptr<ConnectionRuntime> promote_setup_connection(
        std::uint32_t protocol_socket_id,
        const std::shared_ptr<DatagramInbox>& inbox, RuntimeFactory factory,
        void* context);

    // Routes datagrams whose destination socket ID is `protocol_socket_id`
    // to `runtime` without polling it from this channel: the runtime stays
    // driven by the channel it sends on. A dispatch receiver uses this on
    // the socket joined to the multicast group, keyed by the dispatch group
    // ID the Listener announced. Removed with unregister_connection. Callers
    // must distinguish the dedicated multicast socket from unicast aliases.
    // The optional source is supplied only after bilateral negotiation; absent
    // metadata retains the legacy complete unicast-peer endpoint as source.
    [[nodiscard]] bool register_ingress_route(std::uint32_t protocol_socket_id,
        std::shared_ptr<ConnectionRuntime> runtime, PacketIngress provenance,
        std::optional<MulticastIngressConfiguration> multicast = std::nullopt,
        std::shared_ptr<const void> membership = {}) noexcept;
    [[nodiscard]] bool has_ingress_route(std::uint32_t protocol_socket_id,
        const ConnectionRuntime*, PacketIngress) noexcept;
    // With `expected`, only a route to that runtime is removed. With
    // `expected_binding` as well, only the route that still carries that
    // multicast identity: a route registered again since is left alone.
    void unregister_connection(std::uint32_t protocol_socket_id,
        const ConnectionRuntime* expected = nullptr,
        const MulticastIngressBinding* expected_binding = nullptr) noexcept;
    // Only no_route permits fresh listener admission.
    enum class HandshakeReplayResult { no_route, declined, replayed };
    [[nodiscard]] HandshakeReplayResult replay_established_handshake(
        const HandshakeEnvelope& envelope) noexcept;
    [[nodiscard]] bool register_setup_inbox(
        std::uint32_t protocol_socket_id, IpEndpoint peer,
        std::shared_ptr<DatagramInbox> inbox, std::uint32_t peer_socket_id = 0U
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        ,
        bool live_ag1 = false
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        ,
        std::shared_ptr<ag1::ReceiveObservations> ag1_observations = {}
#endif
#endif
        ) noexcept;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    // Models an envelope queued while its route was still being resolved:
    // live setup DATA is queued instead of dropped at the route, so the
    // promotion drain has to discard and count it.
    void queue_ag1_setup_data_for_testing() noexcept
    {
        ag1_queue_setup_data_.store(true, std::memory_order_release);
    }
    [[nodiscard]] std::uint64_t
    ag1_setup_data_queued_for_testing() const noexcept
    {
        return ag1_setup_data_queued_.load(std::memory_order_acquire);
    }
    // Datagrams that have received their native stamp on this channel.
    [[nodiscard]] std::uint64_t ag1_stamped_for_testing() const noexcept
    {
        return ag1_stamped_.load(std::memory_order_acquire);
    }
#endif
    void unregister_setup_inbox(
        std::uint32_t protocol_socket_id,
        const std::shared_ptr<DatagramInbox>& inbox) noexcept;
    [[nodiscard]] bool set_listener_inbox(
        std::shared_ptr<HandshakeInbox> inbox) noexcept;
    void clear_listener_inbox(
        const std::shared_ptr<HandshakeInbox>& inbox) noexcept;
    [[nodiscard]] bool start() noexcept;
    [[nodiscard]] bool start(std::shared_ptr<RuntimeScheduler> scheduler,
        std::uint64_t affinity) noexcept;
    void notify_send_work() noexcept;
    void notify_receive_release() noexcept;
    void set_idle_wait_for_testing(std::chrono::milliseconds timeout) noexcept;
    [[nodiscard]] bool coarse_timer_mode_for_testing() const noexcept
    {
        return coarse_timer_mode_.load(std::memory_order_relaxed);
    }
    void observe_timer_wake_for_testing(
        std::optional<std::uint64_t> lateness_microseconds) noexcept;
    [[nodiscard]] std::uint64_t
    coarse_timer_probe_wakes_for_testing() const noexcept
    {
        return coarse_timer_probe_wakes_.load(std::memory_order_relaxed);
    }
    // Drive one complete receive/poll slice without starting the scheduler.
    [[nodiscard]] RuntimePollResult run_once_for_testing() noexcept
    {
        std::lock_guard slice_lock(receive_mutex);
        return run_once();
    }
    // Exercise the same slice with a deterministic datagram source. The native
    // path is statically bound to UdpSocket; no receive hook is stored or polled.
    template <typename Receive>
    [[nodiscard]] RuntimePollResult run_once_for_testing(
        Receive& receive) noexcept
    {
        std::lock_guard slice_lock(receive_mutex);
        return run_receive_slice(receive);
    }
    // Drive the connection slice without socket I/O or a running scheduler.
    [[nodiscard]] RuntimePollResult poll_connections_for_testing(
        std::optional<std::chrono::steady_clock::time_point> now = std::nullopt,
        std::chrono::steady_clock::time_point (*clock)(
            void*) noexcept = nullptr,
        void* clock_context = nullptr) noexcept
    {
        std::lock_guard slice_lock(receive_mutex);
        return poll_connections(now, clock, clock_context);
    }
    [[nodiscard]] bool running() const noexcept
    {
        return running_.load(std::memory_order_acquire);
    }
    // Datagrams that decoded as a packet and found no route, setup inbox or
    // listener; a dispatch receiver's multicast socket reports them as
    // filtered. Also the total decoded datagrams, for the same report.
    [[nodiscard]] std::uint64_t unrouted_datagrams() const noexcept
    {
        return unrouted_datagrams_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] std::uint64_t routed_datagrams() const noexcept
    {
        return routed_datagrams_.load(std::memory_order_relaxed);
    }

private:
    friend struct MulticastIngressTestAccess;
    struct ScheduledWorkContext {
        std::weak_ptr<DatagramChannel> owner;
    };

    [[nodiscard]] bool register_connection_locked(
        std::uint32_t protocol_socket_id,
        const std::shared_ptr<ConnectionRuntime>& runtime);
    void drain_setup_inbox_locked(
        const std::shared_ptr<DatagramInbox>& inbox,
        const std::shared_ptr<ConnectionRuntime>& runtime,
        IpEndpoint peer) noexcept;
    [[nodiscard]] bool start_with_affinity(
        std::shared_ptr<RuntimeScheduler> scheduler,
        std::optional<std::uint64_t> affinity) noexcept;
    static void run_scheduled(void* context) noexcept;
    static void run_scheduled_timer(void* context,
        std::optional<std::chrono::steady_clock::time_point>
            idle_wake) noexcept;
    static void socket_readable(void* context) noexcept;
    void run_scheduled(const ScheduledWorkContext* context,
        std::optional<std::chrono::steady_clock::time_point> idle_wake =
            std::nullopt) noexcept;
    // Scheduled and test-driven slices share the channel's polling state.
    ::robotweax::srt::compat::lks::Mutex<> receive_mutex;
    [[nodiscard]] RuntimePollResult run_once() noexcept;
    template <typename Receive>
    [[nodiscard]] RuntimePollResult run_receive_slice(
        Receive&& receive) noexcept
    {
        // receive() writes the prefix [0, bytes_transferred) that
        // accept_received() reads on success.
        std::array<std::byte, receive_slot_size> datagram;
        std::size_t received_count = 0;
        for (; received_count < maximum_receive_batch; ++received_count) {
            const UdpIoResult received = receive(datagram);
            if (!accept_received(received, datagram)) {
                break;
            }
        }
        return finish_receive_slice(received_count);
    }
    static constexpr std::size_t maximum_receive_batch = 64;
    static constexpr std::size_t receive_slot_size = 1500;
    // Handles one receive result. Returns false when the slice must stop
    // receiving: the socket is drained, or it failed and every connection
    // was marked broken.
    [[nodiscard]] bool accept_received(const UdpIoResult& received,
        std::span<const std::byte> datagram) noexcept;
    // Polls the connections after a slice consumed received_count results.
    [[nodiscard]] RuntimePollResult finish_receive_slice(
        std::size_t received_count) noexcept;
    [[nodiscard]] RuntimePollResult poll_connections(
        std::optional<std::chrono::steady_clock::time_point> injected_now =
            std::nullopt,
        std::chrono::steady_clock::time_point (*clock)(
            void*) noexcept = nullptr,
        void* clock_context = nullptr) noexcept;
    [[nodiscard]] bool schedule_next_locked(bool immediate,
        std::chrono::microseconds delay, bool coarse_timer_probe = false,
        std::optional<std::chrono::steady_clock::time_point> deadline =
            std::nullopt) noexcept;
    void observe_timer_wake_locked(
        std::optional<std::uint64_t> lateness_microseconds,
        std::chrono::steady_clock::time_point now) noexcept;
    void dispatch(const PacketView& packet, std::span<const std::byte> datagram,
        IpEndpoint peer, std::chrono::steady_clock::time_point ingress,
        bool setup_only = false) noexcept;
    void mark_connections_broken(int system_error) noexcept;
    void stop() noexcept;
    void notify_work(bool receive_release) noexcept;

    // Written and read only by the thread that runs the current slice.
    std::shared_ptr<ConnectionRuntime> gap_runtime_;
    SequenceNumber gap_sequence_;
    std::uint32_t gap_destination_ = 0;
    void flush_gap_recheck() noexcept;
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING)
    // Slots for one batched receive, allocated by the first slice.
    std::unique_ptr<std::byte[]> receive_batch_storage_;
#endif
    static constexpr int quiet_traffic_intervals = 10;
    bool slice_quiet_ = false;
    std::chrono::steady_clock::time_point last_datagram_time_ {};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    friend class Ag1ChannelLease;
    friend struct Ag1ChannelTestAccess;
    // Monotonic for this channel lifetime; start() never revives old AG1 leases.
    bool ag1_sends_retired_ = false; // protected by send_mutex_
#endif
    ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::send>
        send_mutex_;
    ::robotweax::srt::compat::lks::Mutex<> lifecycle_mutex_;
    ::robotweax::srt::compat::lks::ConditionVariable lifecycle_idle_;
    SendHook send_hook_ = nullptr;
    void* send_hook_context_ = nullptr;
    ::robotweax::srt::compat::lks::Mutex<> routes_mutex_;
    struct ConnectionRoute {
        std::shared_ptr<ConnectionRuntime> runtime;
        PacketIngress provenance = PacketIngress::unicast_session;
        std::shared_ptr<const MulticastIngressBinding> multicast_binding {};
        ConnectionRoute* previous = nullptr;
        ConnectionRoute* next = nullptr;
    };
    std::unordered_map<std::uint32_t, ConnectionRoute> routes_;
    std::atomic<std::uint64_t> routes_version_ {1};
    // Slice-local 1-entry route cache owned exclusively by the active receive
    // slice thread and cleared in finish_receive_slice().
    struct SliceRouteCache {
        std::uint64_t version = 0;
        std::uint32_t destination_socket_id = 0;
        std::shared_ptr<ConnectionRuntime> runtime;
        bool ingress_only = false;
        PacketIngress provenance = PacketIngress::unicast_session;
        std::shared_ptr<const MulticastIngressBinding> multicast_binding;
        void clear() noexcept
        {
            runtime.reset();
            multicast_binding.reset();
            destination_socket_id = 0;
            version = 0;
        }
    };
    SliceRouteCache slice_route_cache_;
    std::atomic<std::uint64_t> unrouted_datagrams_ {0};
    std::atomic<std::uint64_t> routed_datagrams_ {0};
    // unordered_map rehash preserves element addresses. Erasure unlinks the
    // node and advances this cursor under routes_mutex_.
    ConnectionRoute* next_poll_route_ = nullptr;
    std::size_t poll_route_count_ = 0;
    std::size_t poll_round_remaining_ = 0;
    bool poll_round_immediate_ = false;
    bool poll_round_receive_wait_safe_ = true;
    std::optional<std::chrono::steady_clock::time_point> poll_round_deadline_;
    std::unordered_map<HandshakeRouteKey,
        std::shared_ptr<ConnectionRuntime>,
        HandshakeRouteKeyHash> handshake_routes_;
    // Zero peer ID indexes all setups for an endpoint; nonzero IDs index
    // exact peer identities. Count/XOR preserves ambiguity in O(1), including
    // erasure, without traversing colliding routes.
    struct SetupSelection {
        std::size_t count = 0;
        std::uint32_t socket_xor = 0;
    };
    std::unordered_map<HandshakeRouteKey, SetupSelection, HandshakeRouteKeyHash>
        setup_index_;
    void unindex_setup_locked(std::uint32_t socket_id, IpEndpoint peer,
        std::uint32_t peer_socket_id) noexcept;
    struct SetupRoute {
        IpEndpoint peer{};
        std::shared_ptr<DatagramInbox> inbox;
        std::uint32_t peer_socket_id = 0U;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        bool live_ag1 = false;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        std::shared_ptr<ag1::ReceiveObservations> ag1_observations;
#endif
#endif
    };
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    std::atomic<bool> ag1_queue_setup_data_ {false};
    std::atomic<std::uint64_t> ag1_setup_data_queued_ {0};
    std::atomic<std::uint64_t> ag1_stamped_ {0};
#endif
    std::unordered_map<std::uint32_t, SetupRoute>
        setup_routes_;
    std::weak_ptr<HandshakeInbox> listener_inbox_;
    std::shared_ptr<RuntimeScheduler> scheduler_;
    std::shared_ptr<SocketReadiness> socket_readiness_;
    SocketReadiness::Token socket_watch_ {};
    bool readiness_parked_ = false;
    std::atomic_bool readiness_available_ = false;
    bool force_timer_polling_for_testing_ = false;
    std::shared_ptr<ScheduledWorkContext> scheduled_work_context_;
    RuntimeScheduler::TimerToken scheduled_timer_ {};
    std::chrono::steady_clock::time_point scheduled_deadline_ {};
    bool scheduled_coarse_timer_probe_ = false;
    std::chrono::steady_clock::time_point next_coarse_timer_probe_ {};
    CoarseTimerProbeSpacing coarse_timer_probe_spacing_ {};
    std::atomic<std::uint64_t> coarse_timer_probe_wakes_ {0};
    // Sub-millisecond deadlines are timer waits unless the host's timer
    // wake-ups have proven too coarse for the pacer's schedule credit.
    TimerWakeMonitor timer_wake_monitor_ {};
    std::atomic_bool coarse_timer_mode_ {false};
    std::uint64_t affinity_ = 0;
    std::chrono::milliseconds idle_wait_ {2};
    std::thread::id active_thread_ {};
    std::size_t stop_waiters_ = 0;
    bool task_active_ = false;
    bool received_valid_datagram_in_slice_ = false;
    std::array<std::shared_ptr<DatagramChannel>, 8> pending_ingress_wakes_ {};
    std::size_t pending_ingress_wake_count_ = 0;
    bool send_work_notification_pending_ = false;
    bool receive_release_pending_ = false;
    std::atomic_bool running_ = false;
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
    // Diagnostics only: set by the first start attempt and never cleared.
    // lks::channel_stop_boundary grants some locks only while it is false.
    std::atomic_bool ag1_start_attempted_ = false;
#endif
};

class ConnectionRuntime {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    friend class hybrid::CoordinatorBridge;
    friend class hybrid::MembershipRecovery;
    friend class hybrid::StartupSession;
    friend struct HybridBridgeTestAccess;
    friend struct HybridAutomaticTestAccess;
    friend std::shared_ptr<hybrid::NativeService> hybrid::attach_native_control(
        const std::shared_ptr<ConnectionRuntime>&,
        hybrid::NativeOptions) noexcept;
#endif
public:
    [[nodiscard]] const std::shared_ptr<ReadinessSource>&
    readiness_source() const noexcept
    {
        return readiness_source_;
    }
    using Clock = std::chrono::steady_clock;
    using NowFunction = std::uint64_t (*)(void*) noexcept;
    using ReceivePopHook = void (*)(void*) noexcept;
    using CloseRetryHook = void (*)(void*) noexcept;
    // Returns false to reject source or reconstructed DATA after FEC.
    using FecPacketHook = bool (*)(
        void*, SequenceNumber, bool reconstructed) noexcept;

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    struct LiveAg1 {
        std::shared_ptr<ag1::PreparedMember> member {};
        KeyMaterialBuffer initial_request {};
        Clock::time_point km_expiry {};
        std::shared_ptr<ReadinessSource> receive_readiness {};
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        std::shared_ptr<ag1::ReceiveObservations> observations {};
#endif
        // Shared with the socket record; see compat/ag1_key_lifetime.hpp.
        std::shared_ptr<ag1::LiveEndState> end {};
    };
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    struct ReceiptProbe {
        using Before = void (*)(void*) noexcept;
        using After = void (*)(void*, std::int32_t, std::uint32_t,
            std::uint32_t, Clock::time_point, Clock::time_point, bool) noexcept;
        Before before = nullptr;
        After after = nullptr;
        std::shared_ptr<void> context;
    };
    void set_ag1_receipt_probe(
        std::shared_ptr<const ReceiptProbe> probe) noexcept
    {
        std::lock_guard lock(ag1_receipt_probe_mutex_);
        ag1_receipt_probe_ = std::move(probe);
    }
    [[nodiscard]] std::shared_ptr<const ReceiptProbe>
    ag1_receipt_probe() const noexcept
    {
        std::lock_guard lock(ag1_receipt_probe_mutex_);
        return ag1_receipt_probe_;
    }
    void disable_ag1_resends_for_testing() noexcept
    {
        ag1_never_resend_.store(true, std::memory_order_release);
    }
    void retain_ag1_data_for_testing() noexcept
    {
        ag1_retain_precommit_.store(true, std::memory_order_release);
    }
    [[nodiscard]] bool release_ag1_retained_for_testing() noexcept;
    // Receiver playout deadline this runtime assigns to a DATA timestamp.
    [[nodiscard]] std::optional<Clock::time_point>
    ag1_playout_deadline_for_testing(PacketTimestamp timestamp) noexcept;
    // Receive sequence the runtime was configured with, and the caller's own.
    struct AppliedReceiveAlignment {
        std::uint32_t applied = 0;
        std::uint32_t wire = 0;
    };
    [[nodiscard]] AppliedReceiveAlignment
    ag1_receive_alignment_for_testing() const noexcept
    {
        return ag1_receive_alignment_;
    }
    // Offers a shared Group transmit schedule to this runtime's own session.
    [[nodiscard]] Error attach_shared_schedule_for_testing(
        std::shared_ptr<SharedTransmitKeySchedule> schedule) noexcept;
#endif
#endif
    struct Configuration {
        std::weak_ptr<DatagramChannel> channel;
        std::shared_ptr<GroupRecord> group;
        IpEndpoint peer{};
        std::uint32_t local_socket_id = 0;
        std::uint32_t peer_socket_id = 0;
        SequenceNumber initial_sequence{};
        SequenceNumber peer_initial_sequence{};
        bool has_distinct_peer_initial_sequence = false;
        // Preserve the negotiated inbound ISN before a group delivery rebase.
        std::optional<SequenceNumber> peer_wire_initial_sequence;
        // SRTO_FC is the local receive window. The peer's advertised window
        // independently limits new outbound DATA. Zero keeps direct/internal
        // construction backward compatible by falling back to the local
        // value.
        std::uint32_t flow_window_packets = 25'600;
        std::uint32_t peer_flow_window_packets = 0;
        StandbyRttIdentity standby_rtt_identity {};
        bool standby_rtt_caller = true;
        bool npd_enabled = false;
        std::shared_ptr<StandbyRttService> standby_rtt_service_for_testing {};
        SocketOptions options{};
        NegotiatedLiveOptions negotiated_options{};
        bool efficient_retransmission = true;
        Clock::time_point origin{};
        std::uint64_t handshake_arrival_microseconds = 0;
        PacketTimestamp peer_handshake_timestamp{};
        std::uint32_t peer_idle_timeout_milliseconds = 5'000;
        HandshakeAction handshake_replay_response{};
        bool handshake_replay_enabled = false;
        std::uint32_t handshake_replay_peer_cookie = 0;
        Acp1CallerTranscript acp1_caller_transcript {};
        std::shared_ptr<CryptoSession> crypto;
        // Receive-direction key-material state recorded during setup when no
        // local session exists, e.g. NOSECRET after answering the peer's KMREQ
        // without a passphrase under optional encryption.
        CryptoState receiver_key_state = CryptoState::unsecured;
        bool data_sender = false;
        NowFunction now_function = nullptr;
        void* now_context = nullptr;
        // Bounded Live pacing coalescing in microseconds; zero disables it.
        // The build sets it only with mobile timer pacing, as an experiment
        // (issue 353). Never set by the public API.
        std::uint64_t pacing_coalesce_microseconds =
            ROBOTWEAX_SRT_PACING_COALESCE_MICROSECONDS;
        // Internal deterministic-test seam, invoked after a successful pop
        // under this runtime's lock. Never installed by the public API.
        ReceivePopHook receive_pop_hook_for_testing = nullptr;
        void* receive_pop_context_for_testing = nullptr;
        // Internal deterministic-test seam before a close retry pause.
        // Never installed by the public API.
        CloseRetryHook close_retry_hook_for_testing = nullptr;
        void* close_retry_context_for_testing = nullptr;
        FecPacketHook fec_packet_hook_for_testing = nullptr;
        void* fec_packet_context_for_testing = nullptr;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        std::optional<LiveAg1> live_ag1 {};
#endif
        bool group_bound_peer_auth = false;
        bool group_bound_caller = false;
        std::int32_t group_commit_timeout_milliseconds = 30'000;
        SRTSOCKET group_member_id = SRT_INVALID_SOCK;
        std::uint64_t group_member_generation = 0;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        std::shared_ptr<PreparedGroupMember> prepared_group_member {};
        KeyMaterialBuffer initial_peer_key_request {};
#endif
    };

    explicit ConnectionRuntime(Configuration configuration);
    ~ConnectionRuntime();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    [[nodiscard]] bool publish_hybrid_conclusions(
        std::shared_ptr<const hybrid::Conclusions>, bool caller) noexcept;
    [[nodiscard]] std::shared_ptr<const hybrid::Conclusions>
    hybrid_conclusions() const noexcept;
    [[nodiscard]] std::optional<hybrid::ReceiveDataProgress>
    hybrid_receive_progress(const hybrid::NativeService*,
        std::uint64_t absolute_origin) const noexcept;
    [[nodiscard]] bool hybrid_multicast_fence(
        const hybrid::NativeService*, std::uint64_t epoch) const noexcept;
    [[nodiscard]] std::optional<hybrid::MulticastCoverage>
    hybrid_multicast_coverage(const hybrid::NativeService*, std::uint64_t begin,
        std::uint64_t through, std::uint64_t origin,
        std::uint64_t revision) const noexcept;
    void hybrid_arm_multicast_coverage(const hybrid::NativeService*,
        std::uint64_t begin, std::uint64_t origin,
        std::uint64_t revision) noexcept;
#endif

    [[nodiscard]] MessageIoResult queue_message(
        std::span<const std::byte> message,
        std::int64_t source_time_microseconds,
        bool in_order,
        bool blocking,
        std::int32_t timeout_milliseconds,
        std::int32_t ttl_milliseconds = -1) noexcept;
    [[nodiscard]] MessageIoResult queue_group_message(
        std::span<const std::byte> message,
        SequenceNumber first_sequence,
        std::uint32_t message_number,
        std::int64_t source_time_microseconds,
        bool in_order,
        std::int32_t ttl_milliseconds = -1) noexcept;
    [[nodiscard]] MessageIoResult skip_group_sequences(
        SequenceNumber next_sequence) noexcept;
    [[nodiscard]] MessageIoResult retire_group_prefix(
        SequenceNumber confirmed_sequence) noexcept;
    void sync_backup_standby(SequenceNumber confirmed_sequence) noexcept;
    [[nodiscard]] std::int64_t timestamp_origin_microseconds() const noexcept
    {
        return origin_epoch_microseconds_;
    }

    // Where this member's original DATA packets go. A multicast dispatch
    // sender queues every payload into each member session so ACK, NAK and
    // unicast retransmission keep their per-receiver semantics, but only one
    // member (`redirect`) transmits the original, once, to the multicast
    // group with the dispatch group ID as destination; the others
    // (`suppress`) record the packet as submitted without a datagram.
    // Retransmissions always use the member's own unicast path. `normal`
    // is the bonding behaviour. `external_originals` reserves this member for
    // canonical recovery history; a group-owned emitter submits originals and
    // reports their exact completion through the admission binding.
    struct GroupDataEgress {
        enum class Mode : std::uint8_t {
            normal,
            suppress,
            redirect,
            external_originals
        };
        Mode mode = Mode::normal;
        IpEndpoint destination {};
        std::uint32_t destination_socket_id = 0;
        // Shared by every member of one dispatch sender: the repeat tally
        // and the multicast-path counters. Null for bonding members.
        std::shared_ptr<DispatchTransmitState> transmit;
        // Null retains legacy emission from the member's control channel.
        std::shared_ptr<DatagramChannel> transmit_channel;
        // Distinct receivers that must repeat one sequence before it is
        // repeated once on the multicast path instead; 0 keeps every
        // repeat unicast.
        std::uint32_t repeat_threshold = 0;
        std::int32_t member_id = -1;
    };
    void set_group_data_egress(const GroupDataEgress& egress) noexcept;
    [[nodiscard]] GroupDataEgress group_data_egress() const noexcept;
    // Complete source endpoint rejections: the established unicast peer or
    // the currently bound multicast source. Stale route identities are
    // counted in rejected_multicast_packets(). Dispatch receivers fold both
    // into their filter count.
    [[nodiscard]] std::uint64_t foreign_peer_packets() const noexcept
    {
        return foreign_peer_packets_.load(std::memory_order_relaxed);
    }
    // Multicast datagrams routed to this member and rejected before any
    // decoding: a stale or replaced route identity, a kind other than DATA,
    // an oversize payload, or arrival after this runtime closed or broke.
    [[nodiscard]] std::uint64_t rejected_multicast_packets() const noexcept
    {
        return rejected_multicast_packets_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] MessageIoResult queue_stream(
        std::span<const std::byte> bytes,
        bool blocking,
        std::int32_t timeout_milliseconds) noexcept;
    [[nodiscard]] MessageIoResult receive_message(
        std::span<std::byte> destination, bool blocking,
        std::int32_t timeout_milliseconds,
        ShortMessageBuffer short_buffer =
            ShortMessageBuffer::retain_message) noexcept;
    [[nodiscard]] std::optional<SequenceNumber>
    next_readable_message_sequence() noexcept;
    [[nodiscard]] bool discard_received_before(
        SequenceNumber next_sequence) noexcept;
    // Oldest sequence the receive buffer can still hold or deliver. Any
    // earlier sequence has been consumed, discarded, or dropped and can no
    // longer arrive through this connection.
    [[nodiscard]] SequenceNumber receive_floor_sequence() noexcept;
    [[nodiscard]] bool has_complete_buffered_message_at(
        SequenceNumber sequence) noexcept;
    [[nodiscard]] bool has_buffered_receive_data() noexcept;
    [[nodiscard]] RuntimeReceiveSnapshot receive_snapshot(
        SequenceNumber expected, bool retire_consumed_prefix) noexcept;
    [[nodiscard]] RetainedGroupReceiveBatch
    copy_group_receive_prefix() noexcept;
    [[nodiscard]] SocketReadinessSnapshot readiness_snapshot(
        bool socket_broken) noexcept;
    [[nodiscard]] MessageIoResult receive_stream(
        std::span<std::byte> destination,
        bool blocking,
        std::int32_t timeout_milliseconds) noexcept;
    void process_packet(const PacketView& packet, IpEndpoint peer,
        std::optional<Clock::time_point> ingress = std::nullopt,
        PacketIngress provenance = PacketIngress::unicast_session,
        const std::shared_ptr<const MulticastIngressBinding>&
            multicast_binding = {},
        bool* recheck_gap = nullptr,
        DatagramChannel* active_channel = nullptr) noexcept;
    [[nodiscard]] bool process_handshake(
        const HandshakeMessage& message,
        IpEndpoint peer) noexcept;
    [[nodiscard]] RuntimePollResult poll() noexcept;
    [[nodiscard]] RuntimePollResult poll(std::size_t& remaining_send_attempts,
        DatagramChannel* active_channel = nullptr) noexcept;
    void apply_options(const SocketOptions& options) noexcept;
    void arm_break_callback(
        std::shared_ptr<ConnectionBreakCallback> callback) noexcept;
    void replace_break_callback(
        std::shared_ptr<ConnectionBreakCallback> callback) noexcept;
    void mark_broken(int system_error) noexcept;
    // Break an established connection from this side and tell the peer once
    // with SHUTDOWN, as the idle expiry does: no retry, no queued DATA. The
    // peer observes a lost connection. No effect on a terminal or closed
    // runtime. Callers hold no group, socket or coordinator lock.
    void disconnect_peer() noexcept;
    [[nodiscard]] bool report_peer_error(
        std::int32_t error_code) noexcept;
    void close() noexcept;

    [[nodiscard]] bool closed() const noexcept;
    [[nodiscard]] bool broken() const noexcept;
    [[nodiscard]] bool peer_closed() const noexcept;
    [[nodiscard]] bool terminal() const noexcept;
    // Fixed at local idle failure, never renewed by late traffic. Only the
    // automatic failed-member close uses this passive UDP retirement budget.
    [[nodiscard]] std::optional<Clock::time_point>
    idle_retirement_deadline() const noexcept;
    [[nodiscard]] bool has_received_data() const noexcept;
    [[nodiscard]] ROBOTWEAX_SRT_NPD_STATS_V1 npd_statistics() const noexcept;
    [[nodiscard]] ROBOTWEAX_SRT_PMTU_STATS_V1 pmtu_statistics() const noexcept;
    [[nodiscard]] bool readable() noexcept;
    [[nodiscard]] std::optional<Clock::time_point>
    next_readable_deadline() noexcept;
    [[nodiscard]] bool writable() const noexcept;
    [[nodiscard]] std::size_t retained_payload_capacity() const noexcept;
    [[nodiscard]] bool wait_for_send_drain(
        std::chrono::milliseconds timeout) noexcept;
    [[nodiscard]] bool wait_for_linger_drain(
        std::chrono::milliseconds timeout) noexcept;
    [[nodiscard]] bool linger_drain_ready(Clock::time_point now) const noexcept;
    [[nodiscard]] CryptoState sender_crypto_state() const noexcept;
    [[nodiscard]] CryptoState receiver_crypto_state() const noexcept;
    [[nodiscard]] std::size_t crypto_key_length() const noexcept;
#ifdef ENABLE_AEAD_API_PREVIEW
    [[nodiscard]] CryptoMode crypto_mode() const noexcept;
#endif
    [[nodiscard]] RuntimeStatisticsSnapshot statistics(
        bool clear_interval, bool instantaneous) noexcept;
    [[nodiscard]] RuntimeResponseHealth response_health() const noexcept;
    [[nodiscard]] GroupAckTrackingSnapshot group_ack_tracking() const noexcept;
    void prune_group_ack_tracking_before(std::uint64_t local_position) noexcept;
    void configure_group_bound_backup_member(
        const std::shared_ptr<GroupRecord>& group, SRTSOCKET member_id,
        std::uint64_t member_generation, bool caller_committed) noexcept;
    [[nodiscard]] bool caller_committed() const noexcept;
    [[nodiscard]] std::size_t effective_maximum_payload_size() const noexcept
    {
        return effective_application_payload_size_;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    void notify_group_bound_committed(SequenceNumber committed_floor) noexcept;
    [[nodiscard]] bool commit_ack_pending() const noexcept;
#endif
    [[nodiscard]] ROBOTWEAX_SRT_RTTDATA_V1 rtt_data() const noexcept;
    [[nodiscard]] ROBOTWEAX_SRT_STANDBY_RTTDATA_V1
    standby_rtt_data() const noexcept;
    [[nodiscard]] SenderBufferStatus sender_buffer_status() noexcept;
    [[nodiscard]] RuntimeBufferPacketCounts
    buffer_packet_counts() const noexcept;
    [[nodiscard]] std::optional<HandshakeRouteKey>
        handshake_replay_key() const noexcept;

private:
    friend class DatagramChannel;
    friend struct ConnectionRuntimeTestAccess;
    friend struct KeyRotationTestAccess;
    friend struct PeerAuthenticationRuntimeTestAccess;
    friend struct M2Gate1RuntimeTestAccess;
    friend struct MulticastIngressTestAccess;
    friend class GroupRuntimeAdmission;
    friend struct GroupRuntimeAdmissionTestAccess;
    // Binding operations follow routes_mutex_ -> mutex_ and never acquire
    // channel locks or perform socket I/O while holding the runtime mutex.
    // `replaced` receives the identity this activation superseded, if any,
    // so its publisher can retire the stale route.
    [[nodiscard]] bool activate_multicast_ingress(
        const std::shared_ptr<MulticastIngressBinding>& binding,
        const std::shared_ptr<const void>& membership,
        std::shared_ptr<const MulticastIngressBinding>& replaced) noexcept;
    [[nodiscard]] bool lose_multicast_ingress(
        const std::shared_ptr<const MulticastIngressBinding>&) noexcept;
    void revoke_multicast_ingress(
        const std::shared_ptr<const MulticastIngressBinding>& binding) noexcept;
    friend void close_connection_runtime(
        const std::shared_ptr<ConnectionRuntime>& runtime,
        std::shared_ptr<RuntimeWorkExecutor> executor,
        RetiredGroupMemberStatistics retirement) noexcept;
    [[nodiscard]] bool begin_close() noexcept;
    void finish_close() noexcept;
    // The group this member belongs to, if any: notified alongside the
    // member's own source so group watches need no process-wide rescans.
    std::shared_ptr<ReadinessSource> group_readiness_source_;
    std::shared_ptr<ReadinessSource> readiness_source_ =
        std::make_shared<ReadinessSource>();
    void note_not_ready(int events) noexcept;
    void notify_readiness() noexcept;
    struct FecReceiveBatch {
        Error error = Error::none;
        bool consume_control_packet = false;
        std::span<const PacketView>
            reconstructed_packets{};
        std::span<const SequenceRange>
            irrecoverable_losses{};

        [[nodiscard]] explicit operator bool() const noexcept
        {
            return error == Error::none;
        }
    };

    enum class DatagramKind : std::uint8_t {
        other,
        data,
        filter,
        control,
        key_request,
        experimental_filter,
    };

    struct DatagramCompletion {
        DatagramKind kind = DatagramKind::other;
        DataHeader data {};
        ControlType control = ControlType::keepalive;
        std::size_t payload_size = 0;
        std::shared_ptr<const GroupSendBinding> group_binding {};
        std::uint64_t group_position = 0;
        // Only unicast repairs carry this state, including native retries.
        std::shared_ptr<DispatchTransmitState> unicast_repeat_state {};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
        // Set when staging already counted this packet against its key.
        bool key_use_counted = false;
#endif
    };

    struct PendingDatagram {
        // Leave payload bytes uninitialized; callers always copy [0, size).
        PendingDatagram() noexcept { }
        std::array<std::byte, DatagramEnvelope::maximum_size> bytes;
        std::size_t size = 0;
        DatagramCompletion completion {};
        std::unique_ptr<PendingDatagram> next;
    };

    struct ChannelPin {
        std::shared_ptr<DatagramChannel> owned {};
        DatagramChannel* raw = nullptr;
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return raw != nullptr;
        }
        [[nodiscard]] DatagramChannel& operator*() const noexcept
        {
            return *raw;
        }
        [[nodiscard]] DatagramChannel* operator->() const noexcept
        {
            return raw;
        }
    };
    [[nodiscard]] ChannelPin pin_channel_locked() const noexcept
    {
        if (active_channel_ != nullptr && active_channel_ == channel_raw_
            && !channel_.expired()) {
            return {.owned = {}, .raw = active_channel_};
        }
        auto owned = channel_.lock();
        DatagramChannel* const raw = owned.get();
        return {.owned = std::move(owned), .raw = raw};
    }

    // Lazily allocated on the first AES-GCM FEC recovery so reconstructed
    // packets validated inside receive_fec_packet() are not decrypted twice.
    struct FecAuthenticatedEntry {
        FecAuthenticatedEntry() noexcept { }
        SequenceNumber sequence {};
        EncryptionKey key = EncryptionKey::none;
        std::uint16_t size = 0;
        bool valid = false;
        CryptoSession::PendingReceivePosition position {};
        std::array<std::byte, maximum_data_payload_size> plaintext;
    };
    struct FecAuthenticatedCache {
        static constexpr std::size_t capacity = 4;
        std::array<FecAuthenticatedEntry, capacity> entries;
        std::size_t count = 0;
    };

    // DATA/FEC preparation stops on the first deferred send. Incoming control
    // responses may still queue while it waits; overflow fails explicitly.
    static constexpr std::size_t pending_datagram_capacity = 128;
    [[nodiscard]] std::span<const std::byte> queued_control_payload(
        std::span<const std::byte> bytes) const noexcept;
    std::optional<std::uint64_t> last_acp1_handshake_replay_;
    [[nodiscard]] bool submit_datagram(std::span<const std::byte> bytes,
        DatagramCompletion completion, std::uint64_t now,
        bool writer_may_enter = false) noexcept;
    [[nodiscard]] bool complete_datagram(std::span<const std::byte> bytes,
        const DatagramCompletion& completion, std::uint64_t now) noexcept;
    [[nodiscard]] bool flush_pending_datagrams(std::uint64_t now) noexcept;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
    // DATA that one poll found due is staged here and submitted with one
    // batch call. Nothing a staged datagram's completion would change has
    // advanced yet, with two exceptions. The pacer is advanced at staging so
    // that only datagrams that are due share a batch, and each entry keeps
    // the pacer as it stood before it, to restore if UDP does not accept the
    // entry. An encrypted original is counted against its key at staging,
    // when its ciphertext exists: the next packet's key preparation needs
    // that count, and a position counts whether or not UDP takes the packet.
    struct StagedDatagram {
        std::size_t size = 0;
        std::uint64_t now = 0;
        DatagramCompletion completion {};
        PacketPacer pacer_before {1, 1};
    };
    struct SendStage {
        static constexpr std::size_t capacity = 64;
        std::array<StagedDatagram, capacity> entries {};
        std::size_t size = 0;
        std::unique_ptr<std::byte[]> bytes;
    };
    [[nodiscard]] bool stageable_datagram(
        const DatagramCompletion& completion) const noexcept;
    [[nodiscard]] bool stage_datagram(std::span<const std::byte> bytes,
        const DatagramCompletion& completion, std::uint64_t now) noexcept;
    [[nodiscard]] bool flush_send_stage() noexcept;
    [[nodiscard]] bool send_budget_beyond_stage() const noexcept;
    std::unique_ptr<SendStage> send_stage_;
    // True only inside the DATA loop of poll_locked(), while mutex_ is held.
    bool send_stage_open_ = false;
    // True while a staged datagram completes: its pacing is already counted.
    bool completing_staged_datagram_ = false;
#endif
    [[nodiscard]] UdpIoResult send_budgeted_datagram(DatagramChannel&,
        std::span<const std::byte>, const DatagramCompletion&,
        bool& budget_wait, bool writer_may_enter = false) noexcept;
    [[nodiscard]] bool current_group_datagram(
        const DatagramCompletion&) const noexcept;
    [[nodiscard]] bool hold_group_budget_datagram(
        std::span<const std::byte>, const DatagramCompletion&) noexcept;
    [[nodiscard]] bool flush_group_budget_datagram(std::uint64_t now) noexcept;
    [[nodiscard]] std::optional<std::chrono::microseconds> quiet_receive_wait(
        std::uint64_t now) noexcept;
    [[nodiscard]] RuntimePollResult group_budget_poll_result(
        std::uint64_t now) noexcept;
    [[nodiscard]] bool defer_send_error(
        const UdpIoResult& failure, std::uint64_t now) noexcept;
    [[nodiscard]] RuntimePollResult pending_send_poll_result(
        std::uint64_t now) const noexcept;

    // Single message attempt while mutex_ is held: no condition-variable wait,
    // retained caller span, or channel wake. The calling wrapper owns waiting
    // and success notification after unlocking, preserving the wait predicate.
    // Send arguments have already passed the control-profile validation.
    [[nodiscard]] MessageIoResult try_queue_message_locked(
        std::span<const std::byte> message,
        std::int64_t source_time_microseconds, bool in_order,
        std::int32_t ttl_milliseconds) noexcept;
    [[nodiscard]] std::size_t live_input_framing_per_packet() const noexcept;
    [[nodiscard]] MessageIoResult try_receive_message_locked(
        std::span<std::byte> destination, std::uint64_t now, bool& wake_channel,
        bool& became_not_ready, ShortMessageBuffer short_buffer) noexcept;
    [[nodiscard]] bool writable_locked() const noexcept;
    [[nodiscard]] RuntimePollResult poll_locked() noexcept;
    [[nodiscard]] std::uint64_t now_microseconds() const noexcept;
    [[nodiscard]] std::uint64_t peer_idle_expiry_microseconds() const noexcept;
    [[nodiscard]] std::uint64_t peer_idle_budget_microseconds() const noexcept;
    [[nodiscard]] PacketTimestamp packet_timestamp(
        std::int64_t source_time_microseconds,
        std::uint64_t now_microseconds) const noexcept;
    void sample_sender_buffer_statistics(
        std::uint64_t now_microseconds) noexcept;
    void sample_receiver_buffer_statistics(
        std::uint64_t now_microseconds) noexcept;
    void notify_channel_send_work() noexcept;
    void notify_channel_receive_release() noexcept;
    [[nodiscard]] bool send_actions(
        const ReliabilityActions& actions,
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool send_data(
        const OutboundPacket& packet,
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool send_filter_control(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool fec_encoder_active() const noexcept;
    [[nodiscard]] Error feed_fec_source(
        const PacketView& wire_packet) noexcept;
    [[nodiscard]] bool fec_control_ready() const noexcept;
    [[nodiscard]] std::optional<OutboundPacket>
    fec_control_packet() const noexcept;
    void consume_fec_control() noexcept;
    [[nodiscard]] bool fec_decoder_active() const noexcept;
    [[nodiscard]] bool authenticate_fec_recovery(
        const PacketView& packet) noexcept;
    [[nodiscard]] FecReceiveBatch receive_fec_packet(
        const PacketView& wire_packet) noexcept;
    void flush_receive_loss_report() noexcept;
    struct PreauthenticatedData {
        std::span<const std::byte> plaintext;
        CryptoSession::PendingReceivePosition position;
    };
    [[nodiscard]] bool data_sequence_within_epoch_locked(
        SequenceNumber sequence) const noexcept;
    [[nodiscard]] bool process_reliability_packet_locked(
        const PacketView& packet, std::uint64_t now_microseconds,
        ReliabilityReceiveContext context = {}, bool wire_received = true,
        PreauthenticatedData preauthenticated = {},
        std::optional<hybrid::DataPath> observation_path = std::nullopt,
        std::uint64_t observation_arrival_us = 0) noexcept;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    void process_experimental_filter_locked(
        const PacketView& packet, std::uint64_t now) noexcept;
#endif
    [[nodiscard]] std::size_t
    maximum_loss_ranges_for_segment_size() const noexcept;
    [[nodiscard]] bool report_filter_losses_locked(
        std::span<const SequenceRange> losses,
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool send_key_material(
        std::uint16_t subtype,
        std::span<const std::byte> key_material,
        std::uint64_t now_microseconds) noexcept;
    void send_key_material_error_locked(
        CryptoState state, std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool discard_received_before_locked(
        SequenceNumber next_sequence) noexcept;
    [[nodiscard]] bool service_key_rotation(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool effective_session_authentication() const noexcept;
    [[nodiscard]] bool acp1_controls_active() const noexcept;
    [[nodiscard]] bool key_exchange_deferred_locked() const noexcept;
    [[nodiscard]] bool service_receiver_tlpktdrop_locked(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] std::optional<Clock::time_point>
    next_receive_wakeup_locked(
        std::uint64_t now_microseconds) noexcept;
    [[nodiscard]] bool send_drain_complete_locked() const noexcept;
    [[nodiscard]] bool linger_drain_ready_locked(
        Clock::time_point now) const noexcept;
    [[nodiscard]] bool send_peer_error_locked(
        std::int32_t error_code,
        std::uint64_t now_microseconds) noexcept;
    void break_locked(int system_error) noexcept;
    void notify_idle_expiry_locked(std::uint64_t now_microseconds) noexcept;

    struct StandbyRttState {
        StandbyRttMeasurement measurement;
        std::shared_ptr<StandbyRttService> service;
        std::weak_ptr<GroupRecord> group;
        StandbyRttService::Lease lease;
        std::optional<std::uint64_t> last_data;
        std::uint32_t local_socket_id = 0;
        bool live = true;
        ~StandbyRttState()
        {
            if (service)
                service->release(lease);
        }
    };
    static_assert(sizeof(StandbyRttState) <= 256);
    std::unique_ptr<StandbyRttState> standby_rtt_;
    bool standby_rtt_negotiated_ = false;
    [[nodiscard]] bool standby_rtt_eligible(std::uint64_t now) noexcept;
    void terminate_standby_rtt() noexcept;
    void service_standby_rtt(std::uint64_t now) noexcept;
    void receive_standby_rtt(const PacketView&, std::uint64_t ingress) noexcept;
    [[nodiscard]] bool send_standby_rtt(const StandbyRttMessage&) noexcept;
    // Protocol operations remain ordered across an in-flight DATA submission.
    // The application writer and send-buffer status need only the state lock.
    struct ConnectionMutex {
        std::mutex protocol;
        lks::Mutex<lks::Kind::runtime> state;
#ifdef ROBOTWEAX_SRT_PROTOCOL_LOCK_TEST_HOOK
        void (*contention_hook)(void*) noexcept = nullptr;
        void* contention_context = nullptr;
#endif
        void lock()
        {
#ifdef ROBOTWEAX_SRT_PROTOCOL_LOCK_TEST_HOOK
            if (contention_hook != nullptr) {
                if (!protocol.try_lock()) {
                    contention_hook(contention_context);
                    protocol.lock();
                }
                state.lock();
                return;
            }
#endif
            protocol.lock();
            state.lock();
        }
        void unlock()
        {
            state.unlock();
            protocol.unlock();
        }
        bool try_lock()
        {
            if (!protocol.try_lock())
                return false;
            if (state.try_lock())
                return true;
            protocol.unlock();
            return false;
        }
    };
#ifdef ROBOTWEAX_SRT_PROTOCOL_LOCK_TEST_HOOK
    friend struct ProtocolLockTestAccess;
#endif
    mutable ConnectionMutex mutex_;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::shared_ptr<const hybrid::Conclusions> hybrid_conclusions_;
    std::uint32_t hybrid_local_socket_id_ = 0;
    bool hybrid_caller_ = false, hybrid_attempted_ = false;
    std::shared_ptr<hybrid::NativeService> hybrid_service_;
    std::unique_ptr<hybrid::ReceiveProgress> hybrid_receive_;
    std::uint64_t hybrid_receive_route_ = 0;
    std::shared_ptr<const void> hybrid_membership_;
    bool hybrid_membership_claimed_ = false, hybrid_membership_live_ = false,
         hybrid_membership_recoverable_ = false,
         hybrid_membership_loss_ = false;
    std::uint64_t hybrid_membership_loss_at_ = 0;
    [[nodiscard]] bool hybrid_observation_current() const noexcept;
#endif
    std::condition_variable_any receive_ready_;
    std::condition_variable_any send_ready_;
    std::weak_ptr<DatagramChannel> channel_;
    DatagramChannel* const channel_raw_ = nullptr;
    DatagramChannel* active_channel_ = nullptr;
    GroupDataEgress group_data_egress_ {};
    // Allocated only on explicit internal external-original binding. Ownership
    // remains latched after revocation: ordinary member send cannot become an
    // accidental alternate producer for this stream incarnation.
    std::unique_ptr<GroupRuntimeSendState> group_send_state_;
    // One active multicast route per member. Never wrap/reuse generations;
    // exhaustion rejects registration without disturbing the current binding.
    std::uint64_t multicast_ingress_generation_ = 0;
    std::shared_ptr<const MulticastIngressBinding> multicast_ingress_binding_;
    std::uint64_t last_key_material_revision_sent_ = 0;
    std::atomic<std::uint64_t> foreign_peer_packets_ {0};
    std::atomic<std::uint64_t> rejected_multicast_packets_ {0};
    mutable std::mutex pmtu_mutex_;
    ROBOTWEAX_SRT_PMTU_STATS_V1 pmtu_stats_ {
        .abi_version = ROBOTWEAX_SRT_PMTU_STATS_VERSION,
        .dontfrag_active = 0,
        .oversize_send_drops = 0,
        .last_refused_bytes = 0,
        .last_system_error = 0};
    void record_oversize_send_drop(
        std::size_t bytes, int system_error) noexcept;
    IpEndpoint peer_{};
    std::uint32_t peer_socket_id_ = 0;
    bool npd_enabled_ = false;
    std::uint64_t npd_restored_units_ = 0;
    std::uint64_t npd_malformed_payloads_ = 0;
    ReliabilitySession session_;
    PacketPacer pacer_;
    std::uint64_t pacing_coalesce_microseconds_ = 0;
    SocketOptions options_;
#ifdef ENABLE_MAXREXMITBW
    RetransmissionBudget retransmission_budget_;

#endif
    // Remember the smallest refused repair for the next credit wakeup.
    // A queue revision bounds scanning across polls without making rotations
    // look like new NAKs or blocking unclassified multicast/skip repairs.
    std::optional<std::pair<SequenceNumber, std::size_t>> unicast_repeat_wait_;
    std::optional<std::uint64_t> unicast_repeat_scan_revision_;
    std::size_t unicast_repeat_scan_remaining_ = 0;
    [[nodiscard]] bool retransmission_ready(std::uint64_t now) noexcept;
    // Protected by mutex_; accepted payload DATA, independent of app reads
    // and of statistics interval resets. Control/undecryptable traffic cannot
    // turn an otherwise unused receive path into a running group member.
    bool received_data_ = false;
    RuntimeStatisticsState statistics_;
    Clock::time_point origin_{};
    std::int64_t origin_epoch_microseconds_ = 0;
    std::uint64_t peer_idle_timeout_microseconds_ = 5'000'000;
    std::uint64_t last_peer_activity_microseconds_ = 0;
    bool last_authenticated_peer_control_known_ = false;
    std::uint64_t last_authenticated_peer_control_us_ = 0;
    std::weak_ptr<GroupRecord> backup_group_;
    SRTSOCKET backup_member_id_ = SRT_INVALID_SOCK;
    std::uint64_t backup_member_generation_ = 0;
    bool group_bound_peer_auth_ = false;
    bool caller_committed_ = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    std::shared_ptr<PreparedGroupMember> prepared_group_member_;
    KeyMaterialBuffer initial_peer_key_request_ {};
    std::atomic<bool> group_end_pending_ {false};
    std::atomic<std::int32_t> group_end_reason_ {0};
    bool group_bound_caller_ = false;
    bool listener_committed_ = false;
    SequenceNumber listener_committed_floor_ {};
    bool commit_ack_pending_ = false;
    std::uint32_t commit_ack_first_number_ = 0;
    std::uint32_t commit_ack_last_number_ = 0;
    std::uint64_t commit_ack_next_retry_us_ = 0;
    std::uint64_t group_commit_deadline_us_ = 0;
    std::uint64_t group_precommit_next_keepalive_us_ = 0;
    struct GroupEndFlush {
        ConnectionRuntime& runtime;
        ~GroupEndFlush()
        {
            runtime.flush_group_prepared_end();
        }
    };
    void note_group_prepared_end_locked(std::int32_t reason) noexcept;
    void flush_group_prepared_end() noexcept;
    void apply_group_bound_commit_locked(
        SequenceNumber committed_floor, std::uint64_t now) noexcept;
#endif
    [[nodiscard]] RuntimeResponseHealth response_health_locked() const noexcept;
    HandshakeAction handshake_replay_response_{};
    const SequenceNumber handshake_replay_peer_isn_;
    std::uint32_t handshake_replay_peer_cookie_ = 0;
    std::unique_ptr<Acp1CallerTranscript> acp1_caller_transcript_;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    const std::optional<LiveAg1> live_ag1_;
    // Key lifetime of a live AG1 member (compat/ag1_key_lifetime.hpp). All
    // but the pending flag are guarded by mutex_.
    std::uint32_t ag1_send_base_ = 0;
    std::uint32_t ag1_receive_base_ = 0;
    std::uint64_t ag1_sent_position_ = 0;
    std::uint64_t ag1_highest_position_ = 0;
    bool ag1_send_ended_ = false;
    bool ag1_limit_exceeded_ = false;
    std::optional<std::uint64_t> ag1_drain_deadline_microseconds_;
    // Receiver: set when the member is to end (position E stored in, or
    // already released from, the receive window, or the peer's SHUTDOWN
    // arrived with data still buffered). The member then ends once its
    // receive buffer is empty.
    std::optional<std::uint64_t> ag1_receive_end_since_microseconds_;
    std::uint64_t ag1_receive_wait_base_microseconds_ = 0;
    std::uint64_t ag1_receive_cap_base_microseconds_ = 0;
    std::size_t ag1_receive_last_occupied_ = 0;
    bool ag1_peer_shutdown_seen_ = false;
    std::uint64_t ag1_precommit_next_keepalive_us_ = 0;
    // Set by the first poll that sees the member committed. Peer activity
    // before the commit is ignored, so the idle clock restarts there.
    bool ag1_commit_observed_ = false;
    std::atomic<bool> ag1_end_pending_ {false};
    // Declare one before any lock of an entry function: the member's
    // "ended" event is then queued after mutex_ is released.
    struct Ag1EndFlush {
        ConnectionRuntime& runtime;
        ~Ag1EndFlush()
        {
            runtime.flush_ag1_end();
        }
    };
    // First terminal transition: fixes the end reason, once.
    // False when the position is beyond the limit; the member is then
    // broken and the packet must not be delivered.
    [[nodiscard]] bool note_ag1_authenticated_position_locked(
        SequenceNumber sequence) noexcept;
    void note_ag1_terminal_locked(bool by_peer_shutdown) noexcept;
    [[nodiscard]] bool ag1_enforces_send_limit() const noexcept;
    [[nodiscard]] bool note_ag1_sender_position_locked(
        SequenceNumber sequence, std::uint64_t now) noexcept;
    void begin_ag1_send_end_locked(std::uint64_t now) noexcept;
    void begin_ag1_receive_end_locked(std::uint64_t now) noexcept;
    // Starts the receive end once DATA at the last position was taken by
    // the receive window (or was already behind it), not on authentication.
    void note_ag1_received_position_locked(SequenceNumber sequence,
        bool within_window, std::uint64_t now) noexcept;
    // True while a receiving member keeps the old timer rule (mutants only).
    [[nodiscard]] bool ag1_receive_timer_mutant() const noexcept;
    void service_ag1_key_lifetime_locked(RuntimePollResult& result) noexcept;
    void flush_ag1_end() noexcept;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    mutable std::mutex ag1_receipt_probe_mutex_;
    std::shared_ptr<const ReceiptProbe> ag1_receipt_probe_;
    AppliedReceiveAlignment ag1_receive_alignment_ {};
    std::atomic<bool> ag1_never_resend_ {false};
    std::atomic<bool> ag1_retain_precommit_ {false};
    // One marked DATA packet is sufficient for the black-box mutant.
    std::optional<DatagramEnvelope> ag1_retained_for_testing_;
#endif
#endif
    std::shared_ptr<CryptoSession> crypto_;
    CryptoState receiver_key_state_ = CryptoState::unsecured;
    bool outbound_data_requested_ = false;
    std::optional<Clock::time_point> linger_playout_deadline_;
    // Non-null only during poll(), while mutex_ is held. Counts actual UDP
    // attempts; yielding for the channel budget is not UDP backpressure.
    std::size_t* poll_send_budget_ = nullptr;
    std::unique_ptr<PendingDatagram> pending_datagram_head_;
    // Exactly one prepared canonical DATA can wait for the aggregate quota,
    // outside the native-error FIFO so periodic controls/KM remain runnable.
    std::unique_ptr<PendingDatagram> group_budget_pending_;
    PendingDatagram* pending_datagram_tail_ = nullptr;
    std::size_t pending_datagram_size_ = 0;
    std::uint64_t next_datagram_retry_microseconds_ = 0;
    std::optional<std::uint64_t> transient_send_failure_since_;
    int transient_send_system_error_ = 0;
    std::unique_ptr<RowFecEncoder> row_fec_encoder_;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    std::unique_ptr<extensions::MemberFilterRuntime> experimental_filter_;
#endif
    std::unique_ptr<RowFecDecoder> row_fec_decoder_;
    std::unique_ptr<ColumnFecEncoder> column_fec_encoder_;
    std::unique_ptr<ColumnFecDecoder> column_fec_decoder_;
    std::unique_ptr<MatrixFecEncoder> matrix_fec_encoder_;
    std::unique_ptr<MatrixFecDecoder> matrix_fec_decoder_;
    std::array<PacketView, 1>
        single_fec_reconstructed_packet_{};
    std::unique_ptr<FecAuthenticatedCache> fec_auth_cache_;
    std::optional<std::uint64_t> last_key_material_send_microseconds_;
    void observe_key_sequence_position(
        std::uint64_t position, std::uint64_t now) noexcept;
    std::optional<std::uint64_t> key_rate_sample_microseconds_;
    std::uint64_t key_rate_sample_position_ = 0;
    std::uint64_t key_peak_sequence_rate_ = 0;
    bool key_floor_cache_valid_ = false;
    bool cached_key_rtt_has_sample_ = false;
    std::uint32_t cached_key_rtt_smoothed_ = 0;
    std::uint32_t cached_key_rtt_variation_ = 0;
    std::uint64_t cached_key_peak_rate_ = 0;
    std::uint64_t cached_key_retry_interval_ = 0;
    std::optional<std::uint64_t> last_key_material_error_microseconds_;
    // Admission of KMREQs that need a PBKDF2 derivation (fresh salt). The
    // derivation is the expensive, unauthenticated work a flood can target.
    // A token bucket bounds first-seen salts; a salt seen again (a peer
    // retrying its request) uses a separate lane. A rotating Bloom filter
    // retains recent candidates without packet-count-based eviction. False
    // positives and saturation can still create retry-lane contention.
    struct FreshSaltAdmission {
        static constexpr std::uint64_t refill_interval_microseconds = 100'000;
        static constexpr std::uint32_t bucket_capacity = 4;
        static constexpr std::size_t salt_window_count = 3;
        static constexpr std::size_t salt_window_bits = 32'768;
        std::uint32_t tokens = bucket_capacity;
        std::optional<std::uint64_t> last_refill_microseconds;
        std::optional<std::uint64_t> last_repeat_derivation_microseconds;
        std::array<std::array<std::uint64_t, salt_window_bits / 64U>,
            salt_window_count>
            salt_windows {};
        std::optional<std::uint64_t> salt_epoch;
    };
    std::unique_ptr<FreshSaltAdmission> fresh_salt_admission_;
    [[nodiscard]] bool admit_fresh_salt_key_request(
        std::span<const std::byte> payload, std::uint64_t now) noexcept;
    NowFunction now_function_ = nullptr;
    void* now_context_ = nullptr;
    ReceivePopHook receive_pop_hook_for_testing_ = nullptr;
    void* receive_pop_context_for_testing_ = nullptr;
    CloseRetryHook close_retry_hook_for_testing_ = nullptr;
    void* close_retry_context_for_testing_ = nullptr;
    FecPacketHook fec_packet_hook_for_testing_ = nullptr;
    void* fec_packet_context_for_testing_ = nullptr;
    const std::size_t peer_flow_window_ceiling_;
    const std::size_t effective_application_payload_size_;
    std::size_t flow_window_packets_ = 1;
    int system_error_ = 0;
    bool locally_closed_ = false;
    bool close_completed_ = false;
    RetiredGroupMemberStatistics retired_group_statistics_;
    bool peer_closed_ = false;
    bool peer_error_pending_ = false;
    std::shared_ptr<ConnectionBreakCallback> break_callback_;
    bool broken_ = false;
    std::optional<Clock::time_point> idle_retirement_deadline_;
    bool last_readable_state_ = false;
};

// Owning close boundary used by compatibility call sites. Affinity workers
// hand the final bounded drain to the fixed work executor after quiescing the
// runtime. Queue/resource failure preserves the synchronous bounded cleanup.
// An explicit executor permits deterministic capacity/lifetime tests.
void close_connection_runtime(const std::shared_ptr<ConnectionRuntime>& runtime,
    std::shared_ptr<RuntimeWorkExecutor> executor = {},
    RetiredGroupMemberStatistics retirement = {}) noexcept;

} // namespace robotweax::srt::compat
