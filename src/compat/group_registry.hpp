#include "compat/ag1_lock_diagnostics.hpp"
#pragma once

#include "compat/closed_handle_history.hpp"
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#include "compat/ag1_live_prepared.hpp"
#endif
#include "compat/dispatch_transmit_state.hpp"
#include "compat/public_socket_options.hpp"

#include "compat/group_replay_buffer.hpp"
#include "compat/readiness.hpp"
#include "compat/statistics.hpp"
#include "robotweax/srt/socket_options.hpp"
#include "robotweax/srt/connection_group.hpp"
#include "robotweax/srt/crypto.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "robotweax/srt/udp.hpp"
#include "srt/srt.h"

#include <cstdint>
#include <chrono>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace robotweax::srt {
struct TsbpdClockState;
}
namespace robotweax::srt::compat {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
namespace hybrid {
struct StartupOptions;
}
#endif

template <typename T> class ProcessOwned;
class ConnectionRuntime;
class DatagramChannel;
class GroupReceiveRetention;
class GroupSendCoordinator;

// Numeric identities plus generations deliberately replace reciprocal owning
// pointers between sockets and groups.  The coordinator introduced by the
// data-plane slice will be the only writer of these snapshots.
struct GroupMemberSnapshot {
    SRT_SOCKGROUPDATA public_data{};
    std::uint64_t generation = 0;
    // Receive activity survives send-path idling and logical deduplication.
    bool received_data = false;
    std::uint64_t coordinator_member = 0;
    bool coordinator_detached = false;
    std::uint64_t coordinator_status_revision = 0;
    // Member retransmissions already folded into the group counters.
    PacketByteCounter retransmitted_folded;
    // This caller member accepted GroupRecord::peer_group during its own
    // handshake. A live holder keeps the pin from being replaced.
    bool holds_peer_group = false;
    // Unwrapped 64-bit group position corresponding to this member's initial
    // send sequence (0 at GroupRecord::initial_sequence). Set once on first
    // Backup snapshot or explicit attachment so coordinates stay exact across
    // 31-bit sequence rollovers.
    std::optional<std::uint64_t> backup_join_group_position;
    // Hidden from public group snapshots until deferred listener admission
    // commits this GROUP_BOUND member.
    bool deferred_pending = false;
    ROBOTWEAX_SRT_GROUP_PATHDATA_V1 path_data {};
};

[[nodiscard]] std::uint64_t group_statistics_now_microseconds() noexcept;

// Group-level counters for srt_bstats on a group handle. Like libsrt they
// count messages sent and received through the group once (not once per
// member) and gaps the group receiver skipped. In addition, a group row
// reports the retransmissions of its members, including members that have
// since left. Protected by GroupRecord::mutex. Bytes are payload sizes; the
// trace conversion adds the IPv4 wire header like the socket-level
// statistics do.
struct GroupStatistics {
    bool activated = false;
    std::uint64_t start_microseconds = 0;
    std::uint64_t interval_start_microseconds = 0;
    StatisticsCounters total;
    StatisticsCounters interval;
    // Smoothed received payload size, used to size skipped gaps.
    std::uint64_t average_received_payload_bytes = 0;
    bool received_payload_sample = false;
};

// Bonding groups (Broadcast, Backup) send one signal between two endpoints
// over several links and pin exactly one peer group. A dispatch group
// (multicast) has one Listener-side sender and any number of Caller
// receivers that never see each other; payload travels once on a multicast
// socket and only control traffic uses the member connections. The category
// decides which registry rules apply; it never changes after creation.
enum class GroupCategory : std::uint8_t {
    bonding,
    dispatch,
};

[[nodiscard]] constexpr GroupCategory group_category_of(
    SRT_GROUP_TYPE type) noexcept
{
    return type == ROBOTWEAX_SRT_GTYPE_MULTICAST ? GroupCategory::dispatch
                                                 : GroupCategory::bonding;
}

// Whether `type` names a group this build can create. Balancing (3) and
// every undefined value stay rejected; they are never downgraded.
[[nodiscard]] constexpr bool creatable_group_type(SRT_GROUP_TYPE type) noexcept
{
    return type == SRT_GTYPE_BROADCAST || type == SRT_GTYPE_BACKUP
        || type == ROBOTWEAX_SRT_GTYPE_MULTICAST;
}

// Dispatch-group state that bonding records never use. Kept in one block so
// the bonding fields of GroupRecord stay untouched.
struct DispatchGroupState {
    // Listener side: the admission key the listen callback set through
    // SRTO_ROBOTWEAX_MULTICAST. One dispatch group per (bond, key, domain).
    std::string admission_key;
    // Multicast group the sender transmits to and receivers join.
    IpEndpoint multicast_group {};
    // Local interface selector: IPv4 address or IPv6 scope_id; unspecified
    // lets the operating system choose.
    IpEndpoint multicast_interface {};
    std::int32_t multicast_time_to_live = 1;
    // Whether this record is the sending (Listener) side. The Caller side
    // has exactly one member and a multicast receive channel. The sender
    // uses the Listener's control channel in the legacy profile; the fixed-
    // source profile retains a dedicated send-only channel below.
    bool sender = false;
    // Independent source profile: shared Listener transmitter, group-owned
    // reference. No receive watch, runtime routes or permanent transport thread.
    std::shared_ptr<DatagramChannel> transmit_channel;
    // Caller side only: the channel over the socket joined to the group,
    // routing datagrams addressed to `ingress_group_id` (the Listener's
    // dispatch group handle) into the member session.
    std::shared_ptr<DatagramChannel> receive_channel;
    // Caller side only: the control link's channel, which also routes the
    // dispatch group ID so unicast retransmissions reach the member.
    std::weak_ptr<DatagramChannel> control_channel;
    std::weak_ptr<ConnectionRuntime> owner_runtime;
    std::uint32_t ingress_group_id = 0;
    bool joined = false;
    // Listener side only, when the listener encrypts: the one traffic-key
    // schedule every member session of this sender draws from.
    std::shared_ptr<SharedTransmitKeySchedule> key_schedule;
    std::shared_ptr<GroupSendCoordinator> coordinator;
    // Listener side only: repeat tally and multicast-path counters.
    std::shared_ptr<DispatchTransmitState> transmit;
    // SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD; 0 keeps every repeat unicast.
    std::uint32_t repeat_threshold = 0;
};

namespace ag1 {
struct CallerConfiguration;
}
struct GroupRecord {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Protected by option_mutex then mutex when replaced; mutex for reads.
    // Public-value configuration plus weak references, never credential custody.
    std::shared_ptr<const ag1::CallerConfiguration> ag1_configuration;
    std::uint64_t ag1_configuration_generation = 0;
#endif
    mutable ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::group>
        mutex;
    GroupCategory category = GroupCategory::bonding;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    struct LiveSlot {
        std::shared_ptr<ag1::PreparedMember> member;
        SRT_SOCKGROUPDATA row {};
    };
    // The registry and readers protect slot ownership with mutex. A slot is
    // visible only through its exact member's atomic publication.
    bool live_ag1_receive = false;
    std::uint32_t live_ag1_receive_capacity_packets = 0;
    std::array<LiveSlot, 2> live_ag1_slots {};
    [[nodiscard]] std::array<std::uint64_t, 2>
    live_generations_locked() const noexcept
    {
        std::array<std::uint64_t, 2> generations {};
        for (std::size_t index = 0; index < live_ag1_slots.size(); ++index)
            if (const auto& member = live_ag1_slots[index].member)
                generations[index] = member->published_generation();
        return generations;
    }
#endif
    // Present exactly when category == dispatch; a bonding record never
    // allocates it.
    std::unique_ptr<DispatchGroupState> dispatch;
    GroupStatistics statistics;
    // Bound by epoll watches on the group handle; members notify it with
    // their own readiness, membership changes notify it from the registry.
    std::shared_ptr<ReadinessSource> readiness_source =
        std::make_shared<ReadinessSource>();
    // Protected by mutex during connection setup; the shared receive clock
    // serializes its own short timestamp/drift operations, never socket I/O.
    std::optional<std::chrono::steady_clock::time_point> timestamp_origin;
    // First connected transport's open time, shared by later member sends.
    std::int64_t open_time_microseconds = 0;
    std::shared_ptr<TsbpdClockState> receive_clock;
    // Group I/O is serialized independently from membership mutation. No
    // potentially blocking member operation may hold `mutex`.
    // Serialize option updates without holding metadata across member I/O.
    mutable ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::group_option>
        option_mutex;
    mutable ::robotweax::srt::compat::lks::Mutex<> send_mutex;
    mutable ::robotweax::srt::compat::lks::Mutex<> receive_mutex;
    // At most one bounded payload-copy staging batch per group during close.
    mutable ::robotweax::srt::compat::lks::Mutex<> receive_retirement_mutex;
    SRTSOCKET handle = SRT_INVALID_SOCK;
    SRT_GROUP_TYPE type = SRT_GTYPE_UNDEFINED;
    std::uint64_t generation = 0;
    std::uint64_t snapshot_version = 0;
    std::uint64_t update_version = 0;
    std::uint64_t next_member_generation = 1;
    // Generations increase in insertion order until wrap. Protected by mutex;
    // a wrapped live membership retains the original exact linear lookup.
    bool member_generations_ordered = true;
    std::uint32_t initial_sequence = 0;
    std::uint32_t next_send_sequence = 0;
    std::atomic<std::uint32_t> atomic_next_send_sequence {0};
    std::uint64_t next_send_position = 0;
    std::uint32_t next_send_message = 1;
    // Replay history is accessed only while `send_mutex` is held. The ACK
    // point is the oldest group sequence that may still be needed by a
    // replacement member; `replay_first_sequence` mirrors
    // `replay_history.first_sequence()` under `mutex` so `describe_connect()`
    // can choose a replayable Backup ISN without acquiring `send_mutex`.
    std::uint32_t replay_acknowledged_sequence = 0;
    // Unwrapped 64-bit group coordinates (0 at initial_sequence) separating
    // receiver-confirmed prefix from maintainer-authorized abandoned prefix.
    std::uint64_t replay_confirmed_position = 0;
    std::uint64_t replay_abandoned_position = 0;
    // Sender-side discard telemetry ("replay copies discarded, delivery
    // unknown"). Never conflated with authoritative receiver-side loss.
    std::uint64_t replay_copies_discarded_packets = 0;
    std::uint64_t replay_copies_discarded_ranges = 0;
    std::uint64_t last_discarded_range_start = 0;
    std::uint64_t last_discarded_range_end = 0;
    bool group_bound_peer_auth = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool peer_auth_key_id_bound = false;
    std::array<std::byte, 32> peer_auth_key_id {};
    bool peer_auth_peer_known = false;
    std::array<std::byte, 64> peer_auth_peer {};
#endif
    // End of a prefix lost from replay storage before peer confirmation.
    // This remains separate until an actual ACK advances beyond it.
    std::optional<SequenceNumber> replay_abandoned_before;
    [[nodiscard]] SequenceNumber backup_replay_boundary() const noexcept
    {
        if (group_bound_peer_auth) {
            const std::uint64_t effective =
                std::max(replay_confirmed_position, replay_abandoned_position);
            return SequenceNumber {initial_sequence}.advanced(
                static_cast<std::uint32_t>(effective));
        }
        return replay_abandoned_before.value_or(
            SequenceNumber {replay_acknowledged_sequence});
    }
    [[nodiscard]] bool backup_zero_loss_failover_covered() const noexcept
    {
        return replay_abandoned_position <= replay_confirmed_position;
    }
    void note_backup_replay_abandonment(SequenceNumber boundary,
        std::size_t messages, std::size_t bytes) noexcept
    {
        replay_abandoned_before = boundary;
        statistics.total.sender_loss.add(messages, bytes);
        statistics.interval.sender_loss.add(messages, bytes);
    }
    // Authorized abandonment for GROUP_BOUND Backup groups: advances the
    // separate abandonment frontier without touching replay_confirmed_* and
    // records sender discard telemetry ("replay copies discarded, delivery
    // unknown") exactly once per discarded range.
    [[nodiscard]] bool note_group_bound_replay_abandonment(
        std::uint64_t abandoned_end_position) noexcept
    {
        const std::uint64_t effective_floor =
            std::max(replay_confirmed_position, replay_abandoned_position);
        if (abandoned_end_position <= effective_floor) {
            return false;
        }
        const std::uint64_t discarded =
            abandoned_end_position - effective_floor;
        replay_abandoned_position = abandoned_end_position;
        replay_abandoned_before = SequenceNumber {initial_sequence}.advanced(
            static_cast<std::uint32_t>(abandoned_end_position));
        replay_copies_discarded_packets += discarded;
        ++replay_copies_discarded_ranges;
        last_discarded_range_start = effective_floor;
        last_discarded_range_end = abandoned_end_position;
        return true;
    }
    std::optional<std::uint32_t> replay_first_sequence;
    GroupReplayBuffer replay_history;
    // Receive-only ownership detached from explicitly closed members.
    std::shared_ptr<GroupReceiveRetention> retained_receive;
    std::uint32_t next_receive_sequence = 0;
    // The first completed caller handshake establishes the reverse sequence
    // space. Later members use the group's receive cursor independently of
    // the caller-to-listener wire ISN.
    bool receive_sequence_initialized = false;
    SRTSOCKET peer_group = SRT_INVALID_SOCK;
    // Set once a member that holds the pin has an attached runtime. Before
    // that, a pin whose holders all failed may be replaced by a new peer
    // group; afterwards the peer group is fixed for the group's lifetime.
    bool peer_group_confirmed = false;
    SRTSOCKET mirror_listener = SRT_INVALID_SOCK;
    // Snapshot of the listener bond that owned this mirror at admission.
    std::uint64_t mirror_bond_scope = 0;
    std::uint64_t admission_domain = 0;
    srt_connect_callback_fn* connect_callback = nullptr;
    void* connect_callback_opaque = nullptr;
    bool opened = false;
    bool closed = false;
    bool send_synchronous = true;
    bool receive_synchronous = true;
    std::int32_t send_timeout_milliseconds = -1;
    std::int32_t receive_timeout_milliseconds = -1;
    std::int32_t minimum_stability_timeout_milliseconds = 60;
    std::int32_t ip_time_to_live = 64;
    std::int32_t ip_type_of_service = 0xB8;
    bool ip_type_of_service_explicit = false;
    bool drift_tracer = true;
    std::int64_t minimum_input_bandwidth_bytes_per_second = 0;
    std::int32_t minimum_peer_srt_version = 0x0001'0000;
    std::int32_t peer_idle_timeout_milliseconds = 5'000;
    // Fixed-schema socket configuration: every supported option shares the
    // normal socket validation and normalization, without an unbounded map.
    SocketOptions member_native_options;
    PublicSocketOptions member_public_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::shared_ptr<const hybrid::StartupOptions> hybrid_startup_options;
#endif
    // Observation bookkeeping uses the process monotonic clock, independently
    // of the injectable coordinator clock. Protected by mutex, no policy use.
    std::uint64_t send_authority_revision = 0;
    std::uint64_t active_send_observed_since_microseconds = 0;
    std::uint64_t probe_send_observed_since_microseconds = 0;
    SRTSOCKET active_send_member = SRT_INVALID_SOCK;
    std::uint64_t active_send_generation = 0;
    std::uint64_t active_send_since_microseconds = 0;
    SRTSOCKET probe_send_member = SRT_INVALID_SOCK;
    std::uint64_t probe_send_generation = 0;
    std::uint64_t probe_send_since_microseconds = 0;
    std::uint32_t probe_send_start_sequence = 0;
    std::uint64_t probe_send_start_position = 0;
    bool probe_clean_ack_observed = false;
    void clear_backup_probe() noexcept
    {
        probe_send_observed_since_microseconds = 0;
        probe_send_member = SRT_INVALID_SOCK;
        probe_send_generation = 0;
        probe_send_since_microseconds = 0;
        probe_send_start_sequence = 0;
        probe_send_start_position = 0;
        probe_clean_ack_observed = false;
    }
    // Protected by mutex. At most one Backup response re-check is pending on
    // the process scheduler per slot; strictly earlier deadlines supersede and
    // increment the slot token so superseded callbacks never clobber live ones.
    bool backup_recheck_scheduled = false;
    std::chrono::steady_clock::time_point backup_recheck_deadline {};
    std::uint64_t backup_recheck_token = 0;
    bool backup_probe_recheck_scheduled = false;
    std::chrono::steady_clock::time_point backup_probe_recheck_deadline {};
    std::uint64_t backup_probe_recheck_token = 0;
    // Admission has its own slot so an old response deadline cannot delay it.
    bool backup_join_recheck_scheduled = false;
    std::vector<GroupMemberSnapshot> members;
};

// Callers hold GroupRecord::mutex. Explicit now permits deterministic age tests.
[[nodiscard]] ROBOTWEAX_SRT_GROUP_SEND_STATE_V1 group_send_state_snapshot(
    const GroupRecord& group, std::uint64_t now_microseconds) noexcept;
[[nodiscard]] std::uint64_t group_statistics_now_microseconds() noexcept;

class GroupRegistry {
public:
    struct ConnectDescription {
        SRT_GROUP_TYPE type = SRT_GTYPE_UNDEFINED;
        std::uint64_t generation = 0;
        std::uint32_t initial_sequence = 0;
        std::uint64_t initial_group_position = 0;
        bool starts_backup_replay = false;
        srt_connect_callback_fn* connect_callback = nullptr;
        void* connect_callback_opaque = nullptr;
        bool block_until_connected = false;
        std::int32_t ip_time_to_live = 64;
        std::int32_t ip_type_of_service = 0xB8;
        bool ip_type_of_service_explicit = false;
        bool drift_tracer = true;
        std::int64_t minimum_input_bandwidth_bytes_per_second = 0;
        std::int32_t minimum_peer_srt_version = 0x0001'0000;
        std::int32_t peer_idle_timeout_milliseconds = 5'000;
        SocketOptions member_native_options;
        PublicSocketOptions member_public_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        std::shared_ptr<const hybrid::StartupOptions> hybrid_startup_options;
#endif
    };

    struct MirrorDescription {
        SRTSOCKET group = SRT_INVALID_SOCK;
        std::uint64_t generation = 0;
        bool created = false;
#ifdef ENABLE_MAXREXMITBW
        std::int64_t maximum_retransmission_bandwidth_bytes_per_second = -1;
#endif
        bool drift_tracer = true;
        std::int64_t minimum_input_bandwidth_bytes_per_second = 0;
        std::int32_t minimum_peer_srt_version = 0x0001'0000;
    };

    [[nodiscard]] static GroupRegistry& instance() noexcept;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    struct LiveGroupView {
        std::array<SRT_SOCKGROUPDATA, 2> members {};
        std::size_t size = 0;
        std::uint32_t send_sequence = 0;
        std::uint32_t receive_sequence = 0;
    };
    [[nodiscard]] int32_t reserve_live_member(SRTSOCKET listener,
        ag1::PreparedMember::Snapshot snapshot, const SRT_SOCKGROUPDATA& row,
        std::uint32_t initial_sequence, std::uint32_t receive_capacity_packets,
        const PublicSocketOptions& options,
        ag1::PreparedMember::Clock::time_point expiry,
        ag1::PreparedMember::RetireSocket retire,
        std::shared_ptr<ag1::PreparedMember>& member) noexcept;
    [[nodiscard]] std::optional<LiveGroupView> live_group_view(
        SRTSOCKET group) noexcept;
    void remove_live_member(
        const ag1::PreparedMember::Snapshot& snapshot) noexcept;
    [[nodiscard]] std::shared_ptr<ReadinessSource> staged_live_readiness(
        const ag1::PreparedMember::Snapshot& snapshot) noexcept;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    // MG-E1A-2 only. Applies the released non-admitted alignment branch to
    // the reserved Group record and returns the sequence for the child.
    [[nodiscard]] bool align_pending_live_member_for_testing(
        const ag1::PreparedMember::Snapshot& snapshot,
        std::uint32_t wire_sequence, std::uint32_t& applied_sequence,
        bool& seeded) noexcept;
#endif
#endif

    [[nodiscard]] SRTSOCKET create(SRT_GROUP_TYPE type) noexcept;
    [[nodiscard]] std::shared_ptr<GroupRecord> find(
        SRTSOCKET group) noexcept;
    [[nodiscard]] SRT_SOCKSTATUS state(SRTSOCKET group) noexcept;
    // Only receive, receive readiness and receive-side observations can
    // resolve an authenticated listener Group.
    [[nodiscard]] std::shared_ptr<GroupRecord> find_receive_group(
        SRTSOCKET group) noexcept;
    [[nodiscard]] int data(
        SRTSOCKET group, SRT_SOCKGROUPDATA* output,
        std::size_t* inout_size) noexcept;
    [[nodiscard]] int path_data(SRTSOCKET group,
        ROBOTWEAX_SRT_GROUP_PATHDATA_V1* output,
        std::size_t* inout_size) noexcept;
    // srt_bistats for a group handle: SRT_EINVSOCK when the group does not
    // exist or is closed. Only the group-level counters are non-zero.
    [[nodiscard]] int trace_statistics(
        SRTSOCKET group, SRT_TRACEBSTATS& output, bool clear_interval) noexcept;
    static void note_group_sent(
        GroupRecord& group, std::uint64_t payload_bytes) noexcept;
    static void note_group_received(GroupRecord& group, std::uint64_t packets,
        std::uint64_t payload_bytes) noexcept;
    static void note_group_dropped(
        GroupRecord& group, std::uint64_t packets) noexcept;
    [[nodiscard]] bool describe_connect(
        SRTSOCKET group, ConnectDescription& output) noexcept;
    [[nodiscard]] int set_connect_callback(
        SRTSOCKET group, srt_connect_callback_fn* callback,
        void* opaque) noexcept;
    [[nodiscard]] int get_io_option(
        SRTSOCKET group, SRT_SOCKOPT option,
        void* value, int* value_size) noexcept;
    [[nodiscard]] int set_io_option(
        SRTSOCKET group, SRT_SOCKOPT option,
        const void* value, int value_size) noexcept;
    bool note_receive_activity(SRTSOCKET group, std::uint64_t group_generation,
        SRTSOCKET socket, std::uint64_t member_generation) noexcept;
    void note_io_result(
        SRTSOCKET group, std::uint64_t group_generation,
        SRTSOCKET socket, std::uint64_t member_generation,
        SRT_MEMBERSTATUS state, int result) noexcept;
    static void note_io_result(GroupRecord& record,
        std::uint64_t group_generation, SRTSOCKET socket,
        std::uint64_t member_generation, SRT_MEMBERSTATUS state,
        int result) noexcept;
    // Bilateral extensions negotiated for the member being admitted. Every
    // member of one mirror carries the same setting, so a listener with an
    // IF_OFFERED policy never mixes labeled and unlabeled members.
    struct MirrorExtensions {
        bool path_identifier = false;
        bool standby_rtt = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        bool peer_auth_group_bound = false;
        std::array<std::byte, 32> peer_auth_key_id {};
#endif
    };
    // Finds or creates the dispatch sender group a Listener admits a
    // multicast Caller into. One record exists per (listener or bond,
    // admission key, admission domain); the key never crosses a domain.
    // `announcement` is filled for the conclusion handshake: the record's
    // handle as group ID, its multicast endpoint, and its current send
    // sequence. The transmit side uses the Listener's own channel socket,
    // so payload datagrams carry the Listener's address as their source.
    struct DispatchDescription {
        SRTSOCKET group = SRT_INVALID_SOCK;
        std::uint64_t generation = 0;
        bool created = false;
        MulticastDispatch announcement {};
        bool drift_tracer = true;
        std::int64_t minimum_input_bandwidth_bytes_per_second = 0;
        std::int32_t minimum_peer_srt_version = 0x0001'0000;
        // Null when the listener does not encrypt.
        std::shared_ptr<SharedTransmitKeySchedule> key_schedule;
    };
    [[nodiscard]] bool prepare_dispatch(SRTSOCKET listener,
        std::string_view admission_key, std::uint64_t admission_domain,
        std::uint32_t initial_sequence, DispatchDescription& output) noexcept;
    [[nodiscard]] bool activate_coordinated_member(SRTSOCKET group,
        std::uint64_t generation, SRTSOCKET socket,
        std::uint64_t member_generation,
        const std::shared_ptr<ConnectionRuntime>&) noexcept;
    static void refresh_coordinated_members(
        const std::shared_ptr<GroupRecord>&) noexcept;
    // Non-authorizing, allocation-free preflight for a full listener. Only
    // existing live bonding mirrors in this listener/bond qualify; callback
    // domain and extension checks still apply during prepare_mirror.
    [[nodiscard]] bool has_existing_mirror(
        SRTSOCKET listener, SRTSOCKET peer_group, SRT_GROUP_TYPE type) noexcept;
    [[nodiscard]] bool prepare_mirror(SRTSOCKET listener, SRTSOCKET peer_group,
        SRT_GROUP_TYPE type, std::uint32_t initial_sequence,
        MirrorDescription& output, std::uint64_t admission_domain = 0,
        std::optional<MirrorExtensions> extensions = std::nullopt) noexcept;
    void release_empty_mirror(
        SRTSOCKET group, std::uint64_t generation) noexcept;
    // Records the accept bond `scope` for `listeners` and moves mirrors those
    // listeners admitted before they were bonded into the bond, so a member
    // that arrives on another bonded listener finds the existing mirror.
    // Mirror admission reads the bond under the same lock, so a member is
    // either admitted before the bond and moved, or admitted into it.
    [[nodiscard]] bool bond_listeners(
        const std::vector<SRTSOCKET>& listeners, std::uint64_t scope) noexcept;
    void forget_listener(SRTSOCKET listener) noexcept;
    [[nodiscard]] bool add_member(SRTSOCKET group, SRTSOCKET socket,
        const sockaddr_storage& peer, std::uint16_t weight, int token,
        std::uint64_t& group_generation, std::uint64_t& member_generation,
        bool* first_member = nullptr, const PathIdentifier& identifier = {},
        bool local_offer = false,
        std::optional<std::uint64_t> backup_join_group_position = std::nullopt,
        bool deferred_pending = false) noexcept;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Under GroupRecord::mutex: re-verify same-principal verified_key_id,
    // compute committed_receive_floor per Gate 1 r5f §5.2.1 (failing cleanly
    // when group_frontier - member_isn > 2^29), mark member committed/visible,
    // and record the authenticated 64-byte peer public key.
    [[nodiscard]] bool commit_group_bound_member(SRTSOCKET group,
        std::uint64_t group_generation, SRTSOCKET member_socket,
        std::uint64_t member_generation, std::uint32_t member_isn,
        std::span<const std::byte, 32> verified_key_id,
        std::span<const std::byte, 64> verified_peer_public_key,
        std::uint32_t& committed_receive_floor) noexcept;
    void record_caller_group_peer_key(SRTSOCKET group,
        std::uint64_t group_generation,
        std::span<const std::byte, 64> verified_peer_public_key) noexcept;
#endif
    void mark_opened(SRTSOCKET group, std::uint64_t group_generation) noexcept;
    void update_member(SRTSOCKET group, std::uint64_t group_generation,
        SRTSOCKET socket, std::uint64_t member_generation, SRT_SOCKSTATUS state,
        int result, bool broken_connection = false,
        std::int64_t open_time_microseconds = 0) noexcept;
    void retain_member_receive(SRTSOCKET group, std::uint64_t group_generation,
        SRTSOCKET socket, std::uint64_t member_generation,
        const std::shared_ptr<ConnectionRuntime>& runtime,
        std::size_t maximum_payload_size) noexcept;
    void remove_member(SRTSOCKET group, std::uint64_t group_generation,
        SRTSOCKET socket, std::uint64_t member_generation,
        RetiredGroupMemberStatistics* retirement = nullptr) noexcept;
    // Final accounting after the runtime's linger and close drain have ended.
    // Consumes the transferred baseline; stale group generations are ignored.
    void note_retired_member_retransmitted(
        RetiredGroupMemberStatistics& retirement,
        const PacketByteCounter& total) noexcept;
    // Folds a member's cumulative retransmissions into the group counters.
    // Values older than what was already folded are ignored.
    void note_member_retransmitted(SRTSOCKET group,
        std::uint64_t group_generation, SRTSOCKET socket,
        std::uint64_t member_generation,
        const PacketByteCounter& total) noexcept;
    // Claims `peer_group` for one caller member. Fails when another peer
    // group is confirmed or still held by a live member.
    [[nodiscard]] bool set_peer_group(SRTSOCKET group,
        std::uint64_t group_generation, SRTSOCKET socket,
        std::uint64_t member_generation, SRTSOCKET peer_group) noexcept;
    // Marks the claimed peer group as established once the member's
    // runtime is attached.
    void confirm_peer_group(SRTSOCKET group, std::uint64_t group_generation,
        SRTSOCKET socket, std::uint64_t member_generation) noexcept;
    void release_dispatch_owner(SRTSOCKET group,
        const std::shared_ptr<ConnectionRuntime>& runtime) noexcept;
    void close(SRTSOCKET group) noexcept;
    void clear() noexcept;

private:
    friend class ProcessOwned<GroupRegistry>;

    GroupRegistry() = default;
    ~GroupRegistry() = default;
    void retire_at_exit() noexcept
    {
        clear();
    }

    ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::group_registry>
        mutex_;
    std::unordered_map<SRTSOCKET, std::shared_ptr<GroupRecord>> groups_;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    friend struct Ag1MemberRemovalTestAccess;
    inline static thread_local void (*before_join_cancel_for_testing_)(
        void*) noexcept = nullptr;
    inline static thread_local void* before_join_cancel_context_ = nullptr;
#endif
    // Private binding and lifetime stay separate from ordinary Group lookup.
    struct LiveGroup {
        SRTSOCKET listener = SRT_INVALID_SOCK;
        std::shared_ptr<GroupRecord> receive;
        ag1::PreparedMember::Snapshot binding {};
        bool closing = false;
        std::optional<std::uint8_t> retiring_incumbent_slot {};
        bool was_published = false;
    };
    std::unordered_map<SRTSOCKET, LiveGroup> live_groups_;
    [[nodiscard]] bool close_live_group(SRTSOCKET group) noexcept;
    [[nodiscard]] std::shared_ptr<GroupRecord> find_live_receive_group(
        SRTSOCKET group) noexcept;
#endif
    // One entry per bonded open listener; removed when the listener closes.
    std::unordered_map<SRTSOCKET, std::uint64_t> listener_bond_scopes_;
    ClosedHandleHistory closed_handles_;
    // Allocation position in the group handle permutation; never reset.
    std::uint32_t next_group_index_ = 0;
    std::uint64_t next_generation_ = 1;
    bool clearing_ = false;
};

[[nodiscard]] bool is_group_handle(SRTSOCKET handle) noexcept;
// Whether a caller group may bind `peer_group`. Requires `group.mutex`.
[[nodiscard]] bool peer_group_admits(
    const GroupRecord& group, SRTSOCKET peer_group) noexcept;

} // namespace robotweax::srt::compat
