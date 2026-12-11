#include "compat/ag1_lock_diagnostics.hpp"
#pragma once

#include "compat/ag1_child_profile.hpp"
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#include "robotweax/srt/private/ag1_live_member_v1.h"
#include "compat/ag1_key_lifetime.hpp"
#include "peer_authentication.hpp"
#endif
#include "compat/closed_handle_history.hpp"
#include "compat/peer_setup_observation.hpp"
#include "compat/public_socket_options.hpp"
#include "robotweax/srt/implementation_identity.hpp"

#include "robotweax/srt/socket_options.hpp"
#include "robotweax/srt/handshake_extensions.hpp"
#include "compat/transport_runtime.hpp"
#include "srt/srt.h"

#include <atomic>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>

namespace robotweax::srt::compat {

template <typename T> class ProcessOwned;

namespace ag1 {
class ListenerObserver;
struct ListenerConfiguration;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
class PreparedWatch;
class PreparedMember;
#endif
}
class ListenerRuntime;
class ConnectHandshakeOperation;
class GroupAdmissionWatch;
class PreparedGroupMember;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
namespace hybrid {
struct StartupOptions;
class StartupSession;
}
#endif

struct SocketRecord {
    enum class Purpose { transport, option_template };
    explicit SocketRecord(Purpose purpose = Purpose::transport);

    // Serialize option validation, mutation and runtime publication.
    // Acquire before mutex; never hold mutex while applying runtime options.
    mutable ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::socket_option>
        option_mutex;
    mutable ::robotweax::srt::compat::lks::Mutex<
        ::robotweax::srt::compat::lks::Kind::socket>
        mutex;
    // A repeated listen waits for any in-progress listener startup.
    std::mutex listen_mutex;
    SRT_SOCKSTATUS state = SRTS_INIT;
    PublicSocketOptions public_options;
    SocketOptions native_options;
    std::shared_ptr<DatagramChannel> channel;
    // Send-only, independently bound multicast socket; dispatch groups retain it.
    std::shared_ptr<DatagramChannel> multicast_transmit_channel;
    IpEndpoint multicast_transmit_source {};
    std::shared_ptr<ConnectionRuntime> runtime;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::shared_ptr<const hybrid::StartupOptions> hybrid_startup_options;
    std::shared_ptr<hybrid::StartupSession> hybrid_startup_session;
#endif
    std::shared_ptr<CryptoSession> crypto;
    // Receive-direction key-material state from connection setup when no
    // local session exists (optional encryption without a usable secret).
    CryptoState receiver_key_state = CryptoState::unsecured;
    std::shared_ptr<HandshakeInbox> listener_inbox;
    std::shared_ptr<ListenerRuntime> listener_runtime;
    std::shared_ptr<ConnectHandshakeOperation> connect_handshake_operation;
    std::shared_ptr<ConnectionBreakCallback> break_callback;
    // A replaced terminal invocation can still be executing user code.
    std::shared_ptr<ConnectionBreakCallback> retiring_break_callback;
    std::thread connect_worker;
    IpEndpoint local_endpoint{};
    IpEndpoint peer_endpoint{};
    // Connection-local route snapshot; never used for binding or packet I/O.
    IpEndpoint connected_local_endpoint {};
    NegotiatedLiveOptions negotiated_live_options{};
    std::uint32_t protocol_socket_id = 0;
    std::uint32_t peer_protocol_socket_id = 0;
    std::uint32_t peer_flow_window_packets = 0;
    std::uint32_t connection_initial_sequence = 0;
    std::uint32_t peer_connection_initial_sequence = 0;
    std::uint32_t peer_srt_version = 0;
    // Generated from the cryptographic provider when this socket becomes a
    // listener. An all-zero value means no stateless cookie service is active.
    std::array<std::byte, 16> listener_cookie_secret{};
    std::int64_t open_time_microseconds = 0;
    std::int32_t effective_ipv6_only = -1;
    int listen_backlog = 0;
    int connect_error = SRT_SUCCESS;
    int connect_system_error = 0;
    int rejection_reason = SRT_REJ_UNKNOWN;
    // Shared by all remote setup attempts on this listener.
    std::chrono::steady_clock::time_point next_handshake_warning {};
    srt_listen_callback_fn* listen_callback = nullptr;
    void* listen_callback_opaque = nullptr;
    srt_connect_callback_fn* connect_callback = nullptr;
    void* connect_callback_opaque = nullptr;
    int connect_callback_token = -1;
    std::atomic_size_t pending_accepts = 0;
    // Bound by epoll watches on a listening socket: accept-queue changes
    // notify it instead of every observer in the process.
    std::shared_ptr<ReadinessSource> readiness_source;
    std::uint64_t group_update_version = 0;
    // Zero keeps mirror identity local to this listener. A nonzero value is
    // assigned by srt_accept_bond and shared by its explicit listener set.
    std::uint64_t accept_bond_scope = 0;
    bool has_local_endpoint = false;
    bool has_connected_local_endpoint = false;
    bool has_peer_endpoint = false;
    bool listen_callback_active = false;
    bool callback_retire_deferred = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Explicit private AG1 registration only; ordinary children reserve no slots.
    std::shared_ptr<ag1::ListenerObserver> ag1_observer;
    // Immutable public view + weak references, protected by this socket's X.
    std::shared_ptr<const ag1::ListenerConfiguration> ag1_configuration;
    std::uint64_t ag1_configuration_generation = 0;
    std::shared_ptr<PeerSetupObservation> peer_setup_fixture;
    bool private_profile_callback = false;
    std::optional<Ag1ChildProfile> selected_child_profile;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    struct LiveAg1CallerSelection {
        peer_authentication::Ag1Binding binding;
        bool create = false;
        std::optional<std::uint32_t> initial_sequence;
    };
    std::optional<LiveAg1CallerSelection> live_ag1_caller;
    std::optional<peer_authentication::Ag1CreateIds> live_ag1_caller_ids;
    std::shared_ptr<ag1::PreparedWatch> live_ag1_listener_watch;
    std::weak_ptr<ag1::PreparedWatch> live_ag1_setup_watch;
    std::optional<robotweax_srt_private_ag1_selection_v1> live_ag1_selection;
    std::shared_ptr<ag1::PreparedMember> live_ag1_prepared;
    std::shared_ptr<ag1::LiveEndState> live_ag1_end;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    // Listener children only. Set once before the setup route is registered.
    std::shared_ptr<ag1::ReceiveObservations> ag1_receive_observations;
#endif
    // Caller holds mutex. Publication itself is the token's leaf transition.
    void observe_live_ag1_publication() noexcept;
#endif
    // Claimed identifier only; availability is restricted to the callback.
    bool has_authenticated_peer = false;
    std::array<std::byte, 64> authenticated_peer {};
    bool has_incoming_peer_authentication = false;
    std::array<std::byte, 32> incoming_peer_authentication {};
    std::uint32_t incoming_peer_authentication_flags = 0;
    std::shared_ptr<GroupAdmissionWatch> group_admission_watch;
    std::weak_ptr<GroupAdmissionWatch> group_admission_setup_watch;
    std::optional<ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1>
        group_admission_selection;
    std::shared_ptr<PreparedGroupMember> group_prepared_member;
#endif
    // Raw HSREQ admission observation; never inherited from listener options.
    ROBOTWEAX_SRT_PEER_HANDSHAKE_V1 incoming_peer_handshake {};
    ImplementationIdentity incoming_peer_identity {};
    ImplementationIdentity peer_identity {};
    // Valid only while the listener callback is running. This is deliberately
    // separate from group_type, which describes committed membership.
    SRT_GROUP_TYPE incoming_group_type = SRT_GTYPE_UNDEFINED;
    SRTSOCKET incoming_peer_group = SRT_INVALID_SOCK;
    std::uint64_t incoming_group_domain = 0;
    // Dispatch admission key set by the callback; empty rejects a join.
    std::array<char, 512> incoming_multicast_key {};
    std::size_t incoming_multicast_key_size = 0;
    // Non-owning, generation-checked membership identity.  Group records do
    // not own SocketRecord pointers, and sockets do not own group records.
    SRTSOCKET group_id = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    bool coordinated_member = false;
    std::uint64_t member_generation = 0;
    std::atomic<std::uint64_t> receive_activity_reported_generation {0};
    SRT_GROUP_TYPE group_type = SRT_GTYPE_UNDEFINED;
    std::uint16_t group_weight = 0;
    // A joining Backup member can skip a prefix evicted before replay starts.
    std::optional<SequenceNumber> backup_replay_join_sequence {};
    std::optional<std::uint64_t> backup_join_group_position {};
    // Endpoint-only Backup override; zero inherits the group's minimum.
    std::int32_t group_minimum_stability_timeout_milliseconds = 0;
    bool group_accept_result = false;
};

class SocketRegistry {
public:
    [[nodiscard]] static SocketRegistry& instance() noexcept;

    [[nodiscard]] SRTSOCKET create() noexcept;
    [[nodiscard]] std::shared_ptr<SocketRecord> find(SRTSOCKET socket) noexcept;
    [[nodiscard]] SRT_SOCKSTATUS state(SRTSOCKET socket) noexcept;
    // Refresh terminal state and publish group changes for an already held
    // record. The caller retains responsibility for membership validation.
    [[nodiscard]] SRT_SOCKSTATUS refresh_state(
        const std::shared_ptr<SocketRecord>& record) noexcept;
    // Number of registered sockets, for leak and allocation checks.
    [[nodiscard]] std::size_t size() noexcept;
    void close(SRTSOCKET socket) noexcept;
    // Preserve the unexpected-failure cause while tearing down a member so
    // its group can publish a partial-path UPDATE. Public/application close
    // continues through close() and must not create that edge.
    void close_failed(SRTSOCKET socket) noexcept;
    // Called only after terminal state publication. In-flight shared owners
    // keep the object alive without retaining it in the public registry.
    void retire_closed(const std::shared_ptr<SocketRecord>& record) noexcept;
    void clear(bool drain_live_linger = false) noexcept;
    void complete_deferred_callback_retire(SRTSOCKET socket) noexcept;

private:
    friend class ProcessOwned<SocketRegistry>;

    SocketRegistry();
    ~SocketRegistry() = default;
    void retire_at_exit() noexcept;

    static constexpr std::size_t shard_count = 32;
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4324)
#endif
    struct alignas(64) Shard {
        ::robotweax::srt::compat::lks::Mutex<
            ::robotweax::srt::compat::lks::Kind::socket_registry>
            mutex;
        std::unordered_map<SRTSOCKET, std::shared_ptr<SocketRecord>> sockets;
        bool clearing = false;
    };
#if defined(_MSC_VER)
#pragma warning(pop)
#endif
    [[nodiscard]] Shard& shard_for(SRTSOCKET socket) noexcept
    {
        const auto mixed = static_cast<std::uint32_t>(socket) * 2654435761U;
        return shards_[mixed >> 27U];
    }

    std::array<Shard, shard_count> shards_;
    std::atomic<std::size_t> active_count_ {0};
    std::atomic_bool clearing_ {false};
    std::atomic<std::uint64_t> clear_epoch_ {0};
    ::robotweax::srt::compat::lks::Mutex<> handle_mutex_;
    // Allocation position in the handle permutation; never reset, so no
    // handle is issued twice during the loaded runtime's lifetime.
    std::uint32_t next_socket_index_ = 0;
    ::robotweax::srt::compat::lks::Mutex<> closed_mutex_;
    std::uint64_t closed_epoch_ = 0;
    ClosedHandleHistory closed_handles_;
};

// Marks application callbacks that may be awaited by final cleanup. If they
// reenter startup/creation during that cleanup, fail promptly instead of
// waiting on themselves through the cleanup barrier.
class RuntimeCallbackScope {
public:
    RuntimeCallbackScope() noexcept;
    ~RuntimeCallbackScope();
    RuntimeCallbackScope(const RuntimeCallbackScope&) = delete;
    RuntimeCallbackScope& operator=(const RuntimeCallbackScope&) = delete;
};

// Mark a worker that final cleanup can join. The marker lasts through thread
// local destruction after its run function returns.
void mark_runtime_cleanup_worker_thread() noexcept;

[[nodiscard]] bool runtime_start() noexcept;
// Consumes the calling thread's last creation rejection, so the public API
// can report EINVOP even if cleanup finishes before it maps the error.
[[nodiscard]] bool runtime_creation_blocked_by_cleanup() noexcept;
[[nodiscard]] SRTSOCKET runtime_create_socket() noexcept;
[[nodiscard]] SRTSOCKET runtime_create_group(
    SRT_GROUP_TYPE type) noexcept;
[[nodiscard]] int runtime_create_epoll() noexcept;
[[nodiscard]] bool runtime_cleanup() noexcept;

[[nodiscard]] std::size_t service_deferred_closes(
    std::chrono::steady_clock::time_point now) noexcept;

[[nodiscard]] std::size_t retired_datagram_channels_for_testing() noexcept;
[[nodiscard]] bool set_deferred_close_limits_for_testing(
    std::size_t count, std::size_t bytes) noexcept;
[[nodiscard]] std::array<std::size_t, 2>
deferred_close_usage_for_testing() noexcept;

[[nodiscard]] int get_socket_option(
    SRTSOCKET handle, SocketRecord& socket, SRT_SOCKOPT option,
    void* value, int* value_size) noexcept;
[[nodiscard]] int set_socket_option(
    SocketRecord& socket, SRT_SOCKOPT option,
    const void* value, int value_size) noexcept;

} // namespace robotweax::srt::compat
