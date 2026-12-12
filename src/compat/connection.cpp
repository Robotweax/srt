#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/connection.hpp"
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
#include "compat/ag1_live_member_api.hpp"
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "compat/group_prepared_admission.hpp"
#include "compat/handshake_flight_assembler.hpp"
#include "compat/peer_credentials.hpp"
#include "peer_authentication.hpp"
#endif
#include "compat/hybrid/hybrid_setup.hpp"
#include "compat/acp1_group_context.hpp"
#include "compat/random_identity.hpp"
#include "local_endpoint_probe.hpp"

#include "robotweax/srt/codec.hpp"
#include "robotweax/srt/handshake.hpp"
#include "robotweax/srt/handshake_datagram.hpp"
#include "robotweax/srt/rendezvous.hpp"
#include "compat/caller_handshake_events.hpp"
#include "compat/caller_handshake_sources.hpp"
#include "compat/connect_handshake_operation.hpp"
#include "compat/connect_callback_executor.hpp"
#include "compat/caller_rejection_completion.hpp"
#include "compat/error_state.hpp"
#include "compat/buffer_size.hpp"
#include "compat/group_registry.hpp"
#include "compat/listener_connection_setup.hpp"
#include "compat/listener_connection_setup_sources.hpp"
#include "compat/listener_handshake_router.hpp"
#include "compat/listener_handshake_sources.hpp"
#include "compat/readiness.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "compat/socket_io.hpp"
#include "compat/logging.hpp"
#include "robotweax/srt/crypto_provider.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>

namespace robotweax::srt::compat {
namespace {

using Clock = std::chrono::steady_clock;

// AES-GCM can only be configured in AEAD preview builds.
[[nodiscard]] bool configured_aes_gcm(
    [[maybe_unused]] const SocketOptions& native) noexcept
{
#ifdef ENABLE_AEAD_API_PREVIEW
    return native.get(SocketOption::crypto_mode).value
        == static_cast<std::int64_t>(CryptoMode::aes_gcm);
#else
    return false;
#endif
}

void log_listener_rejection(SocketRecord& listener, IpEndpoint peer,
    std::uint32_t peer_socket_id, int reason) noexcept
{
    std::uint32_t socket_id = 0;
    {
        std::lock_guard lock(listener.mutex);
        if (listener.state != SRTS_LISTENING
            || !admit_handshake_warning(
                listener.next_handshake_warning, Clock::now())) {
            return;
        }
        socket_id = listener.protocol_socket_id;
    }
    emit_handshake_rejection(true, socket_id, peer_socket_id, peer, reason);
}

[[nodiscard]] Clock::time_point group_timestamp_origin(
    const std::shared_ptr<GroupRecord>& group, Clock::time_point fallback)
{
    if (!group) {
        return fallback;
    }
    std::lock_guard lock(group->mutex);
    if (!group->timestamp_origin) {
        group->timestamp_origin = fallback;
    }
    return *group->timestamp_origin;
}

[[nodiscard]] Clock::time_point socket_timestamp_origin(
    SocketRecord& socket, Clock::time_point fallback)
{
    SRTSOCKET group_id;
    {
        std::lock_guard lock(socket.mutex);
        group_id = socket.group_id;
    }
    return group_timestamp_origin(
        GroupRegistry::instance().find(group_id), fallback);
}

constexpr std::uint32_t retry_interval_milliseconds = 250U;
constexpr int close_poll_interval_milliseconds = 50;
constexpr auto listener_cookie_window = std::chrono::seconds{60};
// A connected Rendezvous peer may release a complete initial DATA/FEC flight
// immediately behind AGREEMENT. Keep this temporary queue large enough for
// that handoff burst while retaining a strict per-setup memory bound.
constexpr std::size_t setup_inbox_capacity = 256U;

::robotweax::srt::compat::lks::Mutex<> accept_bond_scope_mutex;
std::uint64_t next_accept_bond_scope = 1U;

[[nodiscard]] std::uint64_t allocate_accept_bond_scope() noexcept
{
    const std::uint64_t result = next_accept_bond_scope++;
    if (next_accept_bond_scope == 0U) {
        next_accept_bond_scope = 1U;
    }
    return result;
}

[[nodiscard]] constexpr int socket_address_size(
    IpAddressFamily family) noexcept
{
    return family == IpAddressFamily::ipv4
        ? static_cast<int>(sizeof(sockaddr_in))
        : static_cast<int>(sizeof(sockaddr_in6));
}

enum class ActionOutcome : std::uint8_t {
    running,
    connected,
    rejected,
    failed,
    io_error,
};

struct ActionResult {
    ActionOutcome outcome = ActionOutcome::running;
    int system_error = 0;
    HandshakeAction last_sent{};
    bool has_last_sent = false;
    int rejection_reason = SRT_REJ_UNKNOWN;
};

[[nodiscard]] std::uint32_t advertised_flow_window(
    const SocketOptions& native, const PublicSocketOptions& options) noexcept
{
    return static_cast<std::uint32_t>(std::min(native.receive_buffer_packets(),
        static_cast<std::size_t>(options.flow_window_packets)));
}

[[nodiscard]] int crypto_rejection_reason(
    const CryptoSession& crypto, int fallback) noexcept
{
#ifdef ENABLE_AEAD_API_PREVIEW
    if (crypto.sender_state() == CryptoState::bad_crypto_mode
        || crypto.receiver_state() == CryptoState::bad_crypto_mode) {
        return SRT_REJ_CRYPTO;
    }
#else
    (void)crypto;
#endif
    return fallback;
}

struct ApprovedCookieContext {
    std::uint32_t cookie = 0;
};

void publish_group_member_state(SocketRecord& socket) noexcept;

void publish_listener_group_update(SRTSOCKET listener) noexcept
{
    const auto record =
        SocketRegistry::instance().find(listener);
    if (record == nullptr) {
        return;
    }
    {
        std::lock_guard lock(record->mutex);
        ++record->group_update_version;
        if (record->group_update_version == 0U) {
            record->group_update_version = 1U;
        }
    }
    ReadinessSignal::notify();
}

[[nodiscard]] constexpr SRT_GROUP_TYPE compatible_group_type(
    GroupType type) noexcept
{
    switch (type) {
    case GroupType::broadcast:
        return SRT_GTYPE_BROADCAST;
    case GroupType::backup:
        return SRT_GTYPE_BACKUP;
    case GroupType::multicast:
        return ROBOTWEAX_SRT_GTYPE_MULTICAST;
    default:
        return SRT_GTYPE_UNDEFINED;
    }
}

// A group request is reserved while the listener handshake can still reject
// it. Only the allocation-free socket-state publication happens after the
// transport runtime has attached. The destructor rolls back every uncommitted
// reservation, including a newly created empty mirror.
struct ListenerGroupAdmission {
    SRTSOCKET listener = SRT_INVALID_SOCK;
    std::uint32_t initial_sequence = 0;
    ListenerAcceptQueue::Reservation accept_reservation;
    SRT_ERRNO accept_error = SRT_SUCCESS;
    // Bonding admission (SRTO_GROUPCONNECT).
    bool enabled = false;
    // Dispatch admission (SRTO_ROBOTWEAX_MCAST_GROUP set on the listener);
    // the callback must still supply the key per join.
    bool dispatch_enabled = false;
    // The listener selected SRTO_ROBOTWEAX_MCAST_COORDINATED. Only then does
    // an admitted member join a group send coordinator.
    bool coordinated = false;
    std::string admission_key;
    MulticastDispatch announcement {};
    bool has_announcement = false;
    // This admission's crypto session (null when unencrypted); a dispatch
    // member draws its transmit keys from the group's shared schedule.
    std::shared_ptr<CryptoSession> crypto;
    std::uint64_t admission_domain = 0;
    SRTSOCKET member_handle = SRT_INVALID_SOCK;
    std::shared_ptr<SocketRecord> member;
    IpEndpoint endpoint{};
    GroupRegistry::MirrorDescription mirror{};
    GroupMembership peer{};
    PathIdentifier path_identifier {};
    // This connection's negotiated extensions; a mirror carries one setting.
    bool path_identifier_required = false;
    bool standby_rtt_required = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool peer_auth_group_bound = false;
    std::array<std::byte, 32> peer_auth_key_id {};
    bool deferred = false;
#endif
    std::uint64_t member_generation = 0;
    bool first_member = false;
    bool committed = false;

    ~ListenerGroupAdmission()
    {
        rollback();
    }

    [[nodiscard]] bool prepare(
        const GroupMembership& proposed,
        GroupMembership& response) noexcept
    {
        constexpr std::uint16_t maximum_weight = 32'767U;
        const SRT_GROUP_TYPE type =
            compatible_group_type(proposed.type);
        const bool dispatch = type == ROBOTWEAX_SRT_GTYPE_MULTICAST;
        if (type == SRT_GTYPE_UNDEFINED || proposed.flags != 0U
            || proposed.weight > maximum_weight
            || (dispatch ? (!dispatch_enabled || proposed.weight != 0U
                               || admission_key.empty())
                         : !enabled)) {
            return false;
        }
        if (mirror.group != SRT_INVALID_SOCK) {
            if (proposed.group_id != peer.group_id
                || proposed.type != peer.type
                || proposed.flags != peer.flags
                || proposed.weight != peer.weight) {
                return false;
            }
        } else if (dispatch) {
            GroupRegistry::DispatchDescription description;
            if (!GroupRegistry::instance().prepare_dispatch(listener,
                    admission_key, admission_domain, initial_sequence,
                    description)) {
                return false;
            }
            // The rest of admission (member enrolment, activation, commit
            // and rollback) is shared with mirrors through this view.
            mirror.group = description.group;
            mirror.generation = description.generation;
            mirror.created = description.created;
            mirror.drift_tracer = description.drift_tracer;
            mirror.minimum_input_bandwidth_bytes_per_second =
                description.minimum_input_bandwidth_bytes_per_second;
            mirror.minimum_peer_srt_version =
                description.minimum_peer_srt_version;
            // Encryption is all-or-nothing per dispatch group: a member
            // without the group key could neither read the shared copy nor
            // repeat it, and a keyed member in a clear group would encrypt
            // what the others send in the clear.
            const bool keyed_group = description.key_schedule != nullptr;
            const bool keyed_member = crypto != nullptr && crypto->enabled();
            if (keyed_group != keyed_member
                || (keyed_group
                    && crypto->attach_shared_transmit_schedule(
                           description.key_schedule)
                        != Error::none)) {
                if (description.created) {
                    GroupRegistry::instance().release_empty_mirror(
                        description.group, description.generation);
                }
                mirror = {};
                return false;
            }
            announcement = description.announcement;
            has_announcement = true;
            peer = proposed;
        } else if (!GroupRegistry::instance().prepare_mirror(listener,
                       static_cast<SRTSOCKET>(proposed.group_id), type,
                       initial_sequence, mirror, admission_domain,
                       GroupRegistry::MirrorExtensions {
                           .path_identifier = path_identifier_required,
                           .standby_rtt = standby_rtt_required,
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                           .peer_auth_group_bound = peer_auth_group_bound,
                           .peer_auth_key_id = peer_auth_key_id,
#endif
                       })) {
            return false;
        } else {
            peer = proposed;
        }
        if (member_generation == 0U) {
            sockaddr_storage peer_address{};
            int peer_address_size =
                static_cast<int>(sizeof(peer_address));
            // A group handle is never reused, so the record that accepts
            // the row is the one the mirror describes and reports the
            // mirror's generation. A refused row leaves nothing to remove.
            std::uint64_t group_generation = 0;
            const bool deferred_member =
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                deferred;
#else
                false;
#endif
            if (write_ip_endpoint(endpoint,
                    reinterpret_cast<sockaddr*>(&peer_address),
                    &peer_address_size)
                    == SRT_ERROR
                || !GroupRegistry::instance().add_member(mirror.group,
                    member_handle, peer_address, peer.weight, -1,
                    group_generation, member_generation, &first_member,
                    path_identifier, false, std::nullopt, deferred_member)) {
                return false;
            }
        }
        // Only a first member publishes an application accept. Additional
        // members can join a full listener, subject to its overflow budget.
        // Deferred GROUP_BOUND members publish via GroupAdmissionWatch instead.
        const bool publish_via_accept = first_member
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            && !deferred
#endif
            ;
        if (publish_via_accept) {
            const auto status = accept_reservation.acquire();
            if (status != ListenerAcceptReserveStatus::reserved) {
                accept_error = status == ListenerAcceptReserveStatus::closed
                    ? SRT_ESCLOSED
                    : SRT_ENOBUF;
                return false;
            }
        } else {
            accept_reservation.release();
        }
        response = {
            .group_id = static_cast<std::uint32_t>(mirror.group),
            .type = proposed.type,
            .flags = proposed.flags,
            .weight = proposed.weight,
        };
        return true;
    }

    [[nodiscard]] bool activate(bool deferred_stage = false) noexcept
    {
        if (mirror.group == SRT_INVALID_SOCK
            || member == nullptr || member_generation == 0U) {
            return false;
        }
        {
            std::lock_guard lock(member->mutex);
            if (member->state == SRTS_CLOSING
                || member->state == SRTS_CLOSED) {
                return false;
            }
            member->group_id = mirror.group;
            member->group_generation = mirror.generation;
            member->member_generation = member_generation;
            member->group_type =
                compatible_group_type(peer.type);
            member->group_weight = peer.weight;
            member->group_accept_result = first_member && !deferred_stage;
        }
#ifdef ENABLE_MAXREXMITBW
        const auto maximum_retransmission =
            mirror.maximum_retransmission_bandwidth_bytes_per_second;
        if (set_socket_option(*member, SRTO_MAXREXMITBW,
                &maximum_retransmission,
                static_cast<int>(sizeof(maximum_retransmission)))
            == SRT_ERROR)
            return false;
#endif
        const bool drift_tracer = mirror.drift_tracer;
        const std::int64_t minimum_input =
            mirror.minimum_input_bandwidth_bytes_per_second;
        if (set_socket_option(*member, SRTO_DRIFTTRACER,
                &drift_tracer,
                static_cast<int>(sizeof(drift_tracer))) == SRT_ERROR
            || set_socket_option(*member, SRTO_MININPUTBW,
                &minimum_input,
                static_cast<int>(sizeof(minimum_input))) == SRT_ERROR) {
            return false;
        }
        if (!deferred_stage) {
            publish_group_member_state(*member);
            if (!first_member) {
                publish_listener_group_update(listener);
            }
        }
        return true;
    }

    void detach_for_deferred() noexcept
    {
        committed = true;
    }

    void commit() noexcept
    {
        if (mirror.group != SRT_INVALID_SOCK) {
            GroupRegistry::instance().mark_opened(
                mirror.group, mirror.generation);
        }
        committed = true;
    }

    void rollback() noexcept
    {
        if (committed) {
            return;
        }
        if (member != nullptr && member_generation != 0U) {
            {
                std::lock_guard lock(member->mutex);
                if (member->group_id == mirror.group
                    && member->group_generation
                        == mirror.generation
                    && member->member_generation
                        == member_generation) {
                    member->group_id = SRT_INVALID_SOCK;
                    member->group_generation = 0U;
                    member->member_generation = 0U;
                    member->group_type = SRT_GTYPE_UNDEFINED;
                    member->group_weight = 0U;
                    member->group_accept_result = false;
                }
            }
            GroupRegistry::instance().remove_member(
                mirror.group, mirror.generation,
                member_handle, member_generation);
            member.reset();
            member_generation = 0U;
        }
        if (mirror.created) {
            GroupRegistry::instance().release_empty_mirror(
                mirror.group, mirror.generation);
            mirror = {};
        }
    }
};

void resolve_offered_extensions(
    PublicSocketOptions& options, const HandshakeMessage& conclusion) noexcept
{
    if (options.npd_policy == ROBOTWEAX_SRT_EXTENSION_IF_OFFERED)
        options.npd_policy = conclusion.has_npd
            ? ROBOTWEAX_SRT_EXTENSION_REQUIRED
            : ROBOTWEAX_SRT_EXTENSION_OFF;
    if (options.path_identifier_if_offered) {
        options.path_identifier_required = conclusion.has_path_identifier;
        options.path_identifier_if_offered = false;
    }
    if (options.standby_rtt_if_offered) {
        options.standby_rtt_required = conclusion.has_standby_rtt;
        options.standby_rtt_if_offered = false;
    }
}

[[nodiscard]] bool negotiate_listener_group(
    const GroupMembership& peer, GroupMembership& local,
    void* context) noexcept
{
    return context != nullptr
        && static_cast<ListenerGroupAdmission*>(context)
            ->prepare(peer, local);
}

[[nodiscard]] bool provide_listener_dispatch(
    MulticastDispatch& dispatch, void* context) noexcept
{
    if (context == nullptr) {
        return false;
    }
    const auto& admission = *static_cast<ListenerGroupAdmission*>(context);
    if (!admission.has_announcement) {
        return false;
    }
    dispatch = admission.announcement;
    return true;
}

[[nodiscard]] int fail(SRT_ERRNO error, int system_error = 0) noexcept
{
    set_last_error(error, system_error);
    return SRT_ERROR;
}

[[nodiscard]] SRTSOCKET fail_accept(
    SRT_ERRNO error, int system_error = 0) noexcept
{
    set_last_error(error, system_error);
    return SRT_INVALID_SOCK;
}

[[nodiscard]] std::uint32_t approved_connection_cookie(
    const Handshake&, void* opaque_context) noexcept
{
    const auto& context =
        *static_cast<const ApprovedCookieContext*>(opaque_context);
    return context.cookie;
}

[[nodiscard]] bool generate_listener_cookie_secret(
    std::array<std::byte, 16>& secret) noexcept
{
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (default_crypto_provider().random_bytes(secret)
            != Error::none) {
            return false;
        }
        if (std::any_of(secret.begin(), secret.end(),
                [](std::byte value) {
                    return value != std::byte{0};
                })) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] std::uint64_t listener_cookie_time_window() noexcept
{
    const auto elapsed = std::chrono::duration_cast<
        std::chrono::seconds>(Clock::now().time_since_epoch());
    return static_cast<std::uint64_t>(
        elapsed.count() / listener_cookie_window.count());
}

[[nodiscard]] std::uint64_t listener_cookie_time_window_for_actor(
    void*) noexcept
{
    return listener_cookie_time_window();
}

[[nodiscard]] IpEndpoint ipv4_mapped_endpoint(
    IpEndpoint ipv4) noexcept
{
    IpEndpoint endpoint = IpEndpoint::ipv6_any(ipv4.port);
    endpoint.address[10] = 0xffU;
    endpoint.address[11] = 0xffU;
    std::copy_n(ipv4.address.begin(), 4U,
        endpoint.address.begin() + 12);
    return endpoint;
}

[[nodiscard]] std::optional<std::uint32_t> make_rendezvous_cookie(
    std::uint32_t socket_id, IpEndpoint local, IpEndpoint peer) noexcept
{
    std::array<std::byte, 16> secret {};
    if (!generate_listener_cookie_secret(secret)) {
        default_crypto_provider().secure_erase(secret);
        return std::nullopt;
    }
    const std::uint32_t cookie = detail::rendezvous_cookie_siphash24(
        socket_id, local, peer, listener_cookie_time_window(), secret);
    default_crypto_provider().secure_erase(secret);
    return cookie;
}

[[nodiscard]] PacketTimestamp timestamp_since(
    Clock::time_point origin) noexcept
{
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        Clock::now() - origin).count();
    return PacketTimestamp{static_cast<std::uint32_t>(elapsed)};
}

[[nodiscard]] std::uint64_t microseconds_since(
    Clock::time_point origin) noexcept
{
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        Clock::now() - origin).count();
    return elapsed <= 0 ? 0U : static_cast<std::uint64_t>(elapsed);
}

[[nodiscard]] bool same_endpoint(
    IpEndpoint left, IpEndpoint right) noexcept
{
    return left == right;
}

[[nodiscard]] std::array<std::uint32_t, 4>
handshake_peer_address(IpEndpoint endpoint) noexcept
{
    std::array<std::uint32_t, 4> result{};
    const std::size_t word_count =
        endpoint.is_ipv4() ? 1U : result.size();
    for (std::size_t index = 0; index < word_count; ++index) {
        std::memcpy(&result[index],
            endpoint.address.data() + index * sizeof(std::uint32_t),
            sizeof(std::uint32_t));
    }
    return result;
}

enum class SendActionStatus : std::uint8_t {
    sent,
    suppressed,
    failed,
    io_error,
};

struct SendActionResult {
    SendActionStatus status = SendActionStatus::sent;
    int system_error = 0;
};

[[nodiscard]] SendActionResult send_action(
    DatagramChannel& channel, IpEndpoint peer, const HandshakeAction& action,
    std::uint32_t destination_socket_id, Clock::time_point origin
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    ,
    hybrid::ConclusionCapture* conclusions = nullptr
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    ,
    bool (*allow_send)(std::size_t, void*) noexcept = nullptr,
    void* allow_send_context = nullptr
#endif
    ) noexcept
{
    std::array<std::byte, 1500> datagram{};
    HandshakeAction wire_action = action;
    wire_action.packet.peer_address =
        handshake_peer_address(peer);
    const auto encoded = encode_handshake_datagram(
        wire_action, timestamp_since(origin),
        destination_socket_id, datagram);
    if (!encoded) {
        return {.status = SendActionStatus::failed};
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (allow_send != nullptr
        && !allow_send(encoded.bytes_written, allow_send_context)) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (conclusions)
            conclusions->invalidate();
#endif
        return {.status = SendActionStatus::suppressed};
    }
#endif
    const auto sent = channel.send_datagram(
        std::span{datagram}.first(encoded.bytes_written), peer);
    if (!sent) {
        return {
            .status = SendActionStatus::io_error,
            .system_error = sent.system_error,
        };
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (conclusions) {
        if (sent.bytes_transferred == encoded.bytes_written)
            (void)conclusions->observe(
                std::span {datagram}.first(encoded.bytes_written));
        else
            conclusions->invalidate();
    }
#endif
    return {.status = SendActionStatus::sent};
}

// A listener that answered CONCLUSION has already admitted this caller. When
// the caller then abandons setup, one SHUTDOWN lets that listener retire the
// connection at once instead of holding it until its peer-idle timeout. Best
// effort: a lost packet leaves the listener on that timeout, as before.
void send_setup_shutdown(DatagramChannel& channel, IpEndpoint peer,
    std::uint32_t destination_socket_id, Clock::time_point origin) noexcept
{
    std::array<std::byte, packet_header_size + 4U> datagram {};
    const auto encoded =
        encode_reliability_action({.kind = ReliabilityActionKind::shutdown},
            timestamp_since(origin), destination_socket_id, datagram);
    if (encoded)
        (void)channel.send_datagram(
            std::span {datagram}.first(encoded.bytes_written), peer);
}

struct CallerHandshakeSendContext {
    DatagramChannel* channel = nullptr;
    IpEndpoint peer {};
    Clock::time_point origin {};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    hybrid::ConclusionCapture* conclusions = nullptr;
#endif
};

[[nodiscard]] CallerHandshakeSendResult send_caller_handshake_action(
    void* opaque_context, const HandshakeAction& action,
    std::uint32_t destination_socket_id) noexcept
{
    if (opaque_context == nullptr) {
        return {.status = CallerHandshakeSendStatus::failed};
    }
    auto& context = *static_cast<CallerHandshakeSendContext*>(opaque_context);
    if (context.channel == nullptr) {
        return {.status = CallerHandshakeSendStatus::failed};
    }
    const SendActionResult sent = send_action(*context.channel, context.peer,
        action, destination_socket_id, context.origin
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        ,
        context.conclusions
#endif
    );
    switch (sent.status) {
    case SendActionStatus::sent:
        return {};
    case SendActionStatus::io_error:
        return {
            .status = CallerHandshakeSendStatus::io_error,
            .system_error = sent.system_error,
        };
    case SendActionStatus::suppressed:
    case SendActionStatus::failed:
        return {.status = CallerHandshakeSendStatus::failed};
    }
    return {.status = CallerHandshakeSendStatus::failed};
}

[[nodiscard]] ActionResult apply_actions(
    DatagramChannel& channel, IpEndpoint peer,
    std::uint32_t destination_socket_id, const HandshakeActions& actions,
    Clock::time_point origin, Clock::time_point& retry_deadline
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    ,
    hybrid::ConclusionCapture* conclusions = nullptr
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    ,
    bool (*allow_send)(std::size_t, void*) noexcept = nullptr,
    void* allow_send_context = nullptr
#endif
    ) noexcept
{
    ActionResult result;
    for (std::size_t index = 0; index < actions.size; ++index) {
        const HandshakeAction& action = actions.values[index];
        switch (action.kind) {
        case HandshakeActionKind::send: {
            const SendActionResult sent =
                send_action(channel, peer, action, destination_socket_id, origin
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
                    ,
                    conclusions
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                    ,
                    allow_send, allow_send_context
#endif
                );
            switch (sent.status) {
            case SendActionStatus::sent:
                result.last_sent = action;
                result.last_sent.packet.peer_address =
                    handshake_peer_address(peer);
                result.has_last_sent = true;
                break;
            case SendActionStatus::suppressed:
                break;
            case SendActionStatus::io_error:
                return {
                    .outcome = ActionOutcome::io_error,
                    .system_error = sent.system_error,
                };
            case SendActionStatus::failed:
                return {.outcome = ActionOutcome::failed};
            }
            break;
        }
        case HandshakeActionKind::connected:
            result.outcome = ActionOutcome::connected;
            return result;
        case HandshakeActionKind::rejected:
            result.outcome = ActionOutcome::rejected;
            result.rejection_reason = action.rejection_reason;
            return result;
        case HandshakeActionKind::failed:
            result.outcome = ActionOutcome::failed;
            return result;
        case HandshakeActionKind::arm_timer:
            retry_deadline = Clock::now()
                + std::chrono::milliseconds{action.timeout_milliseconds};
            break;
        case HandshakeActionKind::none:
            break;
        }
    }
    return result;
}

[[nodiscard]] std::uint32_t retry_budget(
    std::int32_t connection_timeout_milliseconds) noexcept
{
    const auto timeout =
        static_cast<std::uint32_t>(connection_timeout_milliseconds);
    return std::max(1U, timeout / retry_interval_milliseconds + 1U);
}

[[nodiscard]] int wait_duration(
    Clock::time_point retry_deadline,
    Clock::time_point overall_deadline) noexcept
{
    const Clock::time_point now = Clock::now();
    const Clock::time_point next =
        std::min(retry_deadline, overall_deadline);
    if (next <= now) {
        return 0;
    }
    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
        next - now).count();
    return static_cast<int>(std::clamp<std::int64_t>(
        remaining, 1, close_poll_interval_milliseconds));
}

[[nodiscard]] bool socket_was_closed(
    const SocketRecord& socket) noexcept
{
    std::lock_guard lock(socket.mutex);
    return socket.state == SRTS_CLOSING
        || socket.state == SRTS_CLOSED;
}

void publish_group_member_state(SocketRecord& socket) noexcept
{
    SRTSOCKET group = SRT_INVALID_SOCK;
    SRTSOCKET handle = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    std::uint64_t member_generation = 0;
    SRT_SOCKSTATUS state = SRTS_NONEXIST;
    int result = SRT_SUCCESS;
    std::int64_t open_time = 0;
    {
        std::lock_guard lock(socket.mutex);
        group = socket.group_id;
        group_generation = socket.group_generation;
        member_generation = socket.member_generation;
        handle = static_cast<SRTSOCKET>(socket.protocol_socket_id);
        state = socket.state;
        open_time = socket.open_time_microseconds;
        result = state == SRTS_CONNECTED
            ? SRT_SUCCESS : socket.connect_error;
    }
    if (group == SRT_INVALID_SOCK
        || member_generation == 0U) {
        return;
    }
    GroupRegistry::instance().update_member(group, group_generation, handle,
        member_generation, state, result, false, open_time);
}

// Caller side of a multicast dispatch group, after the runtime is attached:
// join the announced group on a dedicated socket and route datagrams that
// carry the Listener's dispatch group ID into this member's session. The
// control link stays on the connection's own channel. Any failure here
// fails the connect: a receiver that cannot hear the group is not usable.
[[nodiscard]] int attach_dispatch_receiver(
    SocketRecord& socket, const HandshakeMachine& protocol) noexcept
{
    if (!protocol.has_peer_multicast_dispatch()) {
        return 0;
    }
    const MulticastDispatch& dispatch = protocol.peer_multicast_dispatch();
    SRTSOCKET group = SRT_INVALID_SOCK;
    std::shared_ptr<ConnectionRuntime> runtime;
    PublicSocketOptions options;
    {
        std::lock_guard lock(socket.mutex);
        group = socket.group_id;
        runtime = socket.runtime;
        options = socket.public_options;
    }
    const auto record = GroupRegistry::instance().find(group);
    if (record == nullptr || runtime == nullptr) {
        return fail(SRT_ECONNSETUP);
    }
    for (;;) {
        std::shared_ptr<ConnectionRuntime> existing_owner;
        {
            std::lock_guard lock(record->mutex);
            if (record->closed || record->dispatch == nullptr) {
                return fail(SRT_ESCLOSED);
            }
            if (record->dispatch->sender) {
                return fail(SRT_ECONNSETUP);
            }
            existing_owner = record->dispatch->owner_runtime.lock();
            if (existing_owner == nullptr || existing_owner == runtime) {
                break;
            }
        }
        if (!existing_owner->closed() && !existing_owner->terminal()) {
            return fail(SRT_ECONNSETUP);
        }
        GroupRegistry::instance().release_dispatch_owner(group, existing_owner);
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::shared_ptr<const hybrid::StartupOptions> startup;
    std::shared_ptr<DatagramChannel> staged_control;
    {
        std::lock_guard lock(socket.mutex);
        startup = socket.hybrid_startup_options;
        staged_control = socket.channel;
    }
    if (startup) {
        if (!protocol.has_peer_multicast_source() || !staged_control
            || !staged_control->register_ingress_route(
                dispatch.group_id, runtime, PacketIngress::unicast_session))
            return fail(SRT_ECONNSETUP);
        for (;;) {
            std::shared_ptr<ConnectionRuntime> existing_owner;
            bool closed = false;
            bool invalid = false;
            {
                std::lock_guard lock(record->mutex);
                if (record->closed || !record->dispatch) {
                    closed = true;
                } else if (record->dispatch->sender) {
                    invalid = true;
                } else {
                    existing_owner = record->dispatch->owner_runtime.lock();
                    if (existing_owner == nullptr
                        || existing_owner == runtime) {
                        record->dispatch->control_channel = staged_control;
                        record->dispatch->owner_runtime = runtime;
                        record->dispatch->ingress_group_id = dispatch.group_id;
                        record->dispatch->multicast_group =
                            dispatch.multicast_group;
                        record->dispatch->multicast_interface =
                            startup->membership.interface;
                        record->dispatch->joined = false;
                        return 0;
                    }
                }
            }
            if (closed || invalid
                || (!existing_owner->closed() && !existing_owner->terminal())) {
                staged_control->unregister_connection(
                    dispatch.group_id, runtime.get());
                return fail(closed ? SRT_ESCLOSED : SRT_ECONNSETUP);
            }
            GroupRegistry::instance().release_dispatch_owner(
                group, existing_owner);
        }
    }
#endif
    const IpAddressFamily family = dispatch.multicast_group.family;
    UdpSocket receive(family);
    if (!receive.valid()) {
        return fail(SRT_ESOCKFAIL, receive.open_system_error());
    }
    // The receiver's own interface choice wins over the Listener's hint.
    IpEndpoint interface = IpEndpoint {.family = family};
    if (options.multicast_interface_set
        && options.multicast_interface.family == family) {
        interface = options.multicast_interface;
    } else if (dispatch.has_interface_hint
        && !protocol.has_peer_multicast_source()) {
        interface = dispatch.interface_hint;
    }
    std::optional<MulticastIngressConfiguration> multicast_source;
    if (protocol.has_peer_multicast_source()) {
        const auto& source = protocol.peer_multicast_source();
        if (!valid_multicast_source(source)
            || source.kind != MulticastSourceKind::announcement
            || source.endpoint.family != family
            || source.group_id != dispatch.group_id)
            return fail(SRT_ECONNSETUP);
        multicast_source = MulticastIngressConfiguration {.source = source};
        // Scope IDs name receiver-local interfaces. Never use the sender's
        // interface hint as a local index for the independently sourced profile.
        if (source.endpoint.is_ipv6() && source.endpoint.address[0] == 0xfeU
            && (source.endpoint.address[1] & 0xc0U) == 0x80U) {
            if (interface.scope_id == 0U)
                return fail(SRT_ECONNSETUP);
            multicast_source->interface_scope_id = interface.scope_id;
        }
    }
    const IpEndpoint local = family == IpAddressFamily::ipv4
        ? IpEndpoint::any(dispatch.multicast_group.port)
        : IpEndpoint::ipv6_any(dispatch.multicast_group.port);
    if (receive.set_reuse_address(true) != Error::none
        || receive.bind(local) != Error::none
        || receive.join_multicast(dispatch.multicast_group, interface)
            != Error::none) {
        return fail(SRT_ESOCKFAIL, receive.last_system_error());
    }
    // Best effort: payload arrives here, not on the control socket.
    (void)receive.set_receive_buffer_size(options.udp_receive_buffer_bytes);
    std::shared_ptr<DatagramChannel> channel;
    try {
        channel = std::make_shared<DatagramChannel>(std::move(receive));
    } catch (...) {
        return fail(SRT_ENOBUF);
    }
    // Unicast retransmissions carry the dispatch group ID as well, so the
    // control link's channel routes it into the same session.
    std::shared_ptr<DatagramChannel> control;
    {
        std::lock_guard lock(socket.mutex);
        control = socket.channel;
    }
    if (control == nullptr
        || !control->register_ingress_route(
            dispatch.group_id, runtime, PacketIngress::unicast_session)) {
        return fail(SRT_ECONNSETUP);
    }
    if (!channel->register_ingress_route(dispatch.group_id, runtime,
            PacketIngress::multicast_data, multicast_source)) {
        control->unregister_connection(dispatch.group_id, runtime.get());
        return fail(SRT_ECONNSETUP);
    }
    if (!channel->start()) {
        channel->unregister_connection(dispatch.group_id, runtime.get());
        control->unregister_connection(dispatch.group_id, runtime.get());
        return fail(SRT_ETHREAD);
    }
    for (;;) {
        std::shared_ptr<ConnectionRuntime> existing_owner;
        bool closed = false;
        bool invalid = false;
        {
            std::lock_guard lock(record->mutex);
            if (record->closed || record->dispatch == nullptr) {
                closed = true;
            } else if (record->dispatch->sender) {
                invalid = true;
            } else {
                existing_owner = record->dispatch->owner_runtime.lock();
                if (existing_owner == nullptr || existing_owner == runtime) {
                    record->dispatch->receive_channel = channel;
                    record->dispatch->control_channel = control;
                    record->dispatch->owner_runtime = runtime;
                    record->dispatch->ingress_group_id = dispatch.group_id;
                    record->dispatch->multicast_group =
                        dispatch.multicast_group;
                    record->dispatch->multicast_interface = interface;
                    record->dispatch->joined = true;
                    return 0;
                }
            }
        }
        if (closed || invalid
            || (!existing_owner->closed() && !existing_owner->terminal())) {
            channel->unregister_connection(dispatch.group_id, runtime.get());
            control->unregister_connection(dispatch.group_id, runtime.get());
            return fail(closed ? SRT_ESCLOSED : SRT_ECONNSETUP);
        }
        GroupRegistry::instance().release_dispatch_owner(group, existing_owner);
    }
}

void confirm_peer_group(SocketRecord& socket) noexcept
{
    SRTSOCKET group = SRT_INVALID_SOCK;
    SRTSOCKET handle = SRT_INVALID_SOCK;
    std::uint64_t group_generation = 0;
    std::uint64_t member_generation = 0;
    {
        std::lock_guard lock(socket.mutex);
        group = socket.group_id;
        group_generation = socket.group_generation;
        member_generation = socket.member_generation;
        handle = static_cast<SRTSOCKET>(socket.protocol_socket_id);
    }
    if (group == SRT_INVALID_SOCK || member_generation == 0U)
        return;
    GroupRegistry::instance().confirm_peer_group(
        group, group_generation, handle, member_generation);
}

[[nodiscard]] ImplementationIdentity local_implementation_identity(
    std::int32_t policy) noexcept
{
    if (policy == ROBOTWEAX_SRT_IDENTITY_OFF)
        return {};
    return make_implementation_identity("Robotweax SRT",
        policy == ROBOTWEAX_SRT_IDENTITY_NAME_AND_RELEASE
            ? ROBOTWEAX_SRT_VERSION_STRING
            : "");
}

struct ConnectedNegotiation {
    std::uint32_t peer_srt_version = 0;
    NegotiatedLiveOptions live_options{};
    PacketFilterConfiguration packet_filter{};
    StreamId peer_stream_id{};
    bool has_peer_stream_id = false;
    SequenceNumber initial_sequence{};
    std::uint32_t peer_flow_window = 0;
    bool has_transport_parameters = false;
    ImplementationIdentity peer_identity {};
};

[[nodiscard]] bool stage_connected_transport(
    SocketRecord& socket,
    IpEndpoint peer,
    std::uint32_t peer_socket_id,
    std::uint32_t peer_maximum_segment_size,
    const ConnectedNegotiation& negotiation) noexcept
{
    std::lock_guard lock(socket.mutex);
    if (socket.state == SRTS_CLOSING || socket.state == SRTS_CLOSED
        || negotiation.peer_flow_window == 0U) {
        return false;
    }
    const std::int32_t effective_maximum_segment_size =
        static_cast<std::int32_t>(std::min<std::uint32_t>(
            static_cast<std::uint32_t>(
                socket.public_options.maximum_segment_size),
            peer_maximum_segment_size));
    if (socket.native_options.experimental_acp1()
        && effective_maximum_segment_size < 256)
        return false;
    const auto send_bytes =
        checked_srt_buffer_bytes(socket.native_options.send_buffer_packets(),
            effective_maximum_segment_size);
    const auto receive_bytes =
        checked_srt_buffer_bytes(socket.native_options.receive_buffer_packets(),
            effective_maximum_segment_size);
    if (!send_bytes || !receive_bytes
        || socket.native_options.set(SocketOption::maximum_segment_size,
               effective_maximum_segment_size)
            != Error::none)
        return false;
    if (negotiation.has_transport_parameters) {
        socket.connection_initial_sequence =
            negotiation.initial_sequence.value();
        socket.peer_connection_initial_sequence =
            negotiation.initial_sequence.value();
    }
    socket.native_options.constrain_to_address_family(peer.wire_family());
    socket.public_options.maximum_segment_size = effective_maximum_segment_size;
    socket.public_options.send_buffer_bytes = *send_bytes;
    socket.public_options.receive_buffer_bytes = *receive_bytes;
    socket.peer_endpoint = peer;
    socket.has_peer_endpoint = true;
    // Preserve the wildcard binding shared by other logical sockets. Resolve
    // once per admitted connection, using its family and routing options.
    if (socket.has_local_endpoint && socket.local_endpoint.is_wildcard()) {
        const auto local = ::robotweax::srt::detail::probe_local_endpoint(peer,
            socket.effective_ipv6_only,
            socket.public_options.ip_type_of_service,
            std::string_view {socket.public_options.bound_device.data(),
                socket.public_options.bound_device_size});
        if (local && local.endpoint.family == socket.local_endpoint.family
            && !local.endpoint.is_wildcard()) {
            socket.connected_local_endpoint = local.endpoint;
            socket.connected_local_endpoint.port = socket.local_endpoint.port;
            socket.has_connected_local_endpoint = true;
        }
    }
    socket.peer_protocol_socket_id = peer_socket_id;
    socket.peer_flow_window_packets = negotiation.peer_flow_window;
    socket.peer_srt_version = negotiation.peer_srt_version;
    socket.peer_identity = negotiation.peer_identity;
    socket.negotiated_live_options = negotiation.live_options;
    socket.native_options.set_effective_packet_filter(
        negotiation.packet_filter);
    if (negotiation.has_peer_stream_id) {
        socket.public_options.stream_id =
            negotiation.peer_stream_id;
    }
    socket.public_options.maximum_payload_size =
        static_cast<std::int32_t>(
            socket.native_options.maximum_payload_size());
    return true;
}

void publish_connected_state(
    SocketRecord& socket,
    SRT_SOCKSTATUS state) noexcept
{
    {
        std::lock_guard lock(socket.mutex);
        if (socket.state == SRTS_CLOSING
            || socket.state == SRTS_CLOSED) {
            return;
        }
        socket.state = state;
        if (state == SRTS_CONNECTED && socket.runtime && socket.break_callback)
            socket.runtime->arm_break_callback(socket.break_callback);
        socket.connect_error = SRT_SUCCESS;
        socket.connect_system_error = 0;
        socket.rejection_reason = SRT_REJ_UNKNOWN;
    }
    publish_group_member_state(socket);
    ReadinessSignal::notify();
}

template <typename Machine>
bool finish_connect(SocketRecord& socket, SRT_SOCKSTATUS state, IpEndpoint peer,
    std::uint32_t peer_socket_id, std::uint32_t peer_maximum_segment_size,
    const Machine& machine) noexcept
{
    ConnectedNegotiation negotiation;
    if (machine.has_peer_extension_parameters()) {
        HandshakeExtensionParameters local_parameters;
        {
            std::lock_guard lock(socket.mutex);
            local_parameters =
                socket.native_options.handshake_parameters();
        }
        negotiation.peer_srt_version =
            machine.peer_extension_parameters().srt_version;
        negotiation.live_options = negotiate_live_options(
            local_parameters,
            machine.peer_extension_parameters());
    }
    negotiation.packet_filter =
        machine.negotiated_packet_filter();
    if (machine.has_peer_stream_id()) {
        negotiation.peer_stream_id = machine.peer_stream_id();
        negotiation.has_peer_stream_id = true;
    }
    negotiation.peer_flow_window = machine.peer_flow_window();
    negotiation.peer_identity = machine.peer_identity();
    if (stage_connected_transport(socket, peer,
            peer_socket_id, peer_maximum_segment_size,
            negotiation)) {
        publish_connected_state(socket, state);
        return true;
    }
    return false;
}

struct ConnectCallbackArguments {
    srt_connect_callback_fn* callback;
    void* opaque;
    SRTSOCKET handle;
    int token;
    IpEndpoint peer;

    void invoke(int error_code) const noexcept
    {
        sockaddr_storage peer_address {};
        int peer_address_size = socket_address_size(peer.family);
        const sockaddr* callback_peer = nullptr;
        if (write_ip_endpoint(peer, reinterpret_cast<sockaddr*>(&peer_address),
                &peer_address_size)
            == 0) {
            callback_peer = reinterpret_cast<const sockaddr*>(&peer_address);
        }

        try {
            RuntimeCallbackScope callback_scope;
            callback(opaque, handle, error_code, callback_peer, token);
        } catch (...) {
            // A user callback must never terminate the connection worker or
            // escape across the public C ABI boundary.
        }
    }
};

ConnectCallbackArguments callback_arguments(
    const SocketRecord& socket, IpEndpoint peer) noexcept
{
    return {socket.connect_callback, socket.connect_callback_opaque,
        static_cast<SRTSOCKET>(socket.protocol_socket_id),
        socket.connect_callback_token, peer};
}

void invoke_connect_callback(const std::shared_ptr<SocketRecord>& socket,
    IpEndpoint peer, int error_code) noexcept
{
    if (error_code == SRT_SUCCESS || error_code == SRT_ESCLOSED)
        return;
    ConnectCallbackArguments args;
    {
        std::lock_guard lock(socket->mutex);
        args = callback_arguments(*socket, peer);
    }
    if (args.callback)
        args.invoke(error_code);
}

void complete_callback_retirement(std::uint32_t handle) noexcept
{
    SocketRegistry::instance().complete_deferred_callback_retire(
        static_cast<SRTSOCKET>(handle));
}

std::shared_ptr<ConnectionBreakCallback> make_break_callback(
    ConnectCallbackArguments arguments)
{
    auto args = std::make_shared<ConnectCallbackArguments>(arguments);
    return std::make_shared<ConnectionBreakCallback>(
        ConnectCallbackExecutor::Task {
            [](void* context, int error) noexcept {
                static_cast<ConnectCallbackArguments*>(context)->invoke(error);
            },
            std::move(args), SRT_ECONNLOST},
        complete_callback_retirement,
        static_cast<std::uint32_t>(arguments.handle));
}

// Replace an unusable KMREQ with the four-byte state the reference
// implementation answers with; the handshake echoes it as the KMRSP.
void set_key_material_state_response(
    HandshakeMessage& message, CryptoState state) noexcept
{
    const auto encoded = encode_key_material_state(state);
    std::copy(
        encoded.begin(), encoded.end(), message.key_material.bytes.begin());
    message.key_material.size = encoded.size();
    message.has_key_material_extension = true;
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
[[nodiscard]] bool verify_peer_publication_policy(const SocketOptions& options,
    std::span<const std::byte> peer_key,
    std::optional<std::uint8_t> agreed_flags, bool listener_provisional_child,
    bool ag1, bool group_bound = false) noexcept
{
    if (!options.peer_authentication_required() || peer_key.size() != 64U
        || !agreed_flags.has_value()
        || !peer_authentication::valid_flags(*agreed_flags))
        return false;
    const auto expected_flags = ag1
        ? std::optional<std::uint8_t> {std::uint8_t {0}}
        : options.peer_authentication_wire_flags(group_bound);
    if (!expected_flags || *agreed_flags != *expected_flags)
        return false;
    const auto trusted = options.peer_authentication_trusted();
    if (trusted.empty() || trusted.size() % 64U != 0U)
        return false;
    const bool non_default_listener_child = listener_provisional_child && !ag1
        && (options.peer_authentication_passwordless()
            || options.peer_authentication_compat_no_acp1());
    if (non_default_listener_child) {
        return trusted.size() == 64U
            && std::equal(peer_key.begin(), peer_key.end(), trusted.begin());
    }
    for (std::size_t offset = 0; offset < trusted.size(); offset += 64U) {
        if (std::equal(peer_key.begin(), peer_key.end(),
                trusted.begin() + static_cast<std::ptrdiff_t>(offset)))
            return true;
    }
    return false;
}
#endif

struct GroupBoundRuntimeConfig {
    bool enabled = false;
    bool caller = false;
    std::int32_t commit_timeout_milliseconds = 30'000;
    SRTSOCKET member_id = SRT_INVALID_SOCK;
    std::uint64_t member_generation = 0;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    std::shared_ptr<PreparedGroupMember> prepared_member {};
    KeyMaterialBuffer initial_peer_key_request {};
#endif
};

[[nodiscard]] int attach_runtime(
    SocketRecord& socket, const std::shared_ptr<DatagramChannel>& channel,
    Clock::time_point origin, std::uint64_t handshake_arrival_microseconds,
    PacketTimestamp peer_handshake_timestamp,
    const HandshakeAction* handshake_replay_response = nullptr,
    std::uint32_t handshake_replay_peer_cookie = 0U,
    const std::shared_ptr<DatagramInbox>& setup_inbox = {},
    const std::shared_ptr<GroupRecord>& admitted_group = {},
    StandbyRttIdentity standby_rtt_identity = {},
    bool standby_rtt_caller = true,
    const Acp1CallerTranscript* acp1_caller_transcript = nullptr,
    GroupBoundRuntimeConfig group_bound = {}
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    ,
    std::optional<ConnectionRuntime::LiveAg1> live_ag1 = std::nullopt
#endif
    ) noexcept
{
    std::shared_ptr<ConnectionRuntime> runtime;
    std::optional<ConnectionRuntime::Configuration> configuration;
    try {
        std::lock_guard lock(socket.mutex);
        if (socket.connect_callback) {
            socket.break_callback = make_break_callback(
                callback_arguments(socket, socket.peer_endpoint));
        }
        SocketOptions runtime_options = socket.native_options;
        runtime_options.constrain_to_address_family(
            socket.peer_endpoint.wire_family());
        if (runtime_options.experimental_acp1()
            && (socket.crypto == nullptr
                || !socket.crypto->authenticated_data_enabled()
                || socket.crypto->session_authentication() == nullptr
                || !socket.crypto->session_authentication()->ready())) {
            return fail(SRT_ESECFAIL);
        }
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH)                               \
    && defined(ROBOTWEAX_SRT_EXPERIMENTAL_ACP1)
        const bool is_live_ag1_runtime =
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            live_ag1.has_value();
#else
            false;
#endif
        if (runtime_options.peer_authentication_acp1_controls()
            && !is_live_ag1_runtime
            && (socket.crypto == nullptr
                || !socket.crypto->authenticated_data_enabled()
                || socket.crypto->session_authentication() == nullptr
                || !socket.crypto->session_authentication()
                    ->acp1_controls_active())) {
            return fail(SRT_ESECFAIL);
        }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (live_ag1
            && runtime_options.set(SocketOption::session_authentication, 1)
                != Error::none)
            return fail(SRT_ESECFAIL);
#endif
        const SequenceNumber peer_wire_initial_sequence {
            socket.peer_connection_initial_sequence};
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (live_ag1 && live_ag1->member
            && ag1::align_pending_member_for_testing.load(
                std::memory_order_acquire)) {
            const auto& member = *live_ag1->member;
            ag1::AlignmentEvent event {
                .child = socket.protocol_socket_id,
                .group = member.reservation().listener_group_socket,
                .wire_sequence = socket.peer_connection_initial_sequence,
            };
            if (GroupRegistry::instance().align_pending_live_member_for_testing(
                    member.reservation(), event.wire_sequence,
                    event.applied_sequence, event.seeded_group_cursor)) {
                socket.peer_connection_initial_sequence =
                    event.applied_sequence;
                event.member_published = member.published_generation() != 0;
                ag1::alignment_events_for_testing.record(event);
            }
        }
#endif
        const auto group = admitted_group
            ? admitted_group
            : GroupRegistry::instance().find(socket.group_id);
        if (group != nullptr) {
            std::lock_guard group_lock(group->mutex);
            if (!group->closed) {
                if (admitted_group != nullptr) {
                    // The caller wire ISN describes the inbound direction.
                    // A mirror's outbound direction has its own group cursor.
                    socket.connection_initial_sequence =
                        group->next_send_sequence;
                    if (group->dispatch && group->dispatch->coordinator) {
                        if (!handshake_replay_response
                            || !handshake_replay_response
                                ->has_multicast_dispatch)
                            return fail(SRT_ECONNSETUP);
                        // Bind later against the authoritative actor cursor.
                        // A stale advertised ISN is rejected, never rebased.
                        socket.connection_initial_sequence =
                            handshake_replay_response->multicast_dispatch
                                .initial_sequence;
                    }
                } else {
                    if (!group->receive_sequence_initialized) {
                        group->next_receive_sequence =
                            socket.peer_connection_initial_sequence;
                        group->receive_sequence_initialized = true;
                    }
                    socket.peer_connection_initial_sequence =
                        group->next_receive_sequence;
                }
            }
        }
        configuration.emplace(ConnectionRuntime::Configuration {
            .channel = channel,
            .group = group,
            .peer = socket.peer_endpoint,
            .local_socket_id = socket.protocol_socket_id,
            .peer_socket_id = socket.peer_protocol_socket_id,
            .initial_sequence =
                SequenceNumber {socket.connection_initial_sequence},
            .peer_initial_sequence =
                SequenceNumber {socket.peer_connection_initial_sequence},
            .has_distinct_peer_initial_sequence =
                socket.peer_connection_initial_sequence
                != socket.connection_initial_sequence,
            .peer_wire_initial_sequence = peer_wire_initial_sequence,
            .flow_window_packets = static_cast<std::uint32_t>(
                socket.public_options.flow_window_packets),
            .peer_flow_window_packets = socket.peer_flow_window_packets,
            .standby_rtt_identity = standby_rtt_identity,
            .standby_rtt_caller = standby_rtt_caller,
            .npd_enabled = socket.public_options.npd_policy
                == ROBOTWEAX_SRT_EXTENSION_REQUIRED,
            .options = runtime_options,
            .negotiated_options = socket.negotiated_live_options,
            .efficient_retransmission =
                socket.public_options.retransmission_algorithm == 1,
            .origin = origin,
            .handshake_arrival_microseconds = handshake_arrival_microseconds,
            .peer_handshake_timestamp = peer_handshake_timestamp,
            .peer_idle_timeout_milliseconds = static_cast<std::uint32_t>(
                socket.public_options.peer_idle_timeout_milliseconds),
            .handshake_replay_response = handshake_replay_response == nullptr
                ? HandshakeAction {}
                : *handshake_replay_response,
            .handshake_replay_enabled = handshake_replay_response != nullptr,
            .handshake_replay_peer_cookie = handshake_replay_peer_cookie,
            .acp1_caller_transcript = acp1_caller_transcript == nullptr
                ? Acp1CallerTranscript {}
                : *acp1_caller_transcript,
            .crypto = socket.crypto,
            .receiver_key_state = socket.receiver_key_state,
            .data_sender = socket.public_options.data_sender,
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            .live_ag1 = std::move(live_ag1),
#endif
            .group_bound_peer_auth = group_bound.enabled,
            .group_bound_caller = group_bound.caller,
            .group_commit_timeout_milliseconds =
                group_bound.commit_timeout_milliseconds,
            .group_member_id = group_bound.member_id,
            .group_member_generation = group_bound.member_generation,
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            .prepared_group_member = std::move(group_bound.prepared_member),
            .initial_peer_key_request = group_bound.initial_peer_key_request,
#endif
        });
    } catch (const std::bad_alloc&) {
        return fail(SRT_ENOBUF);
    } catch (...) {
        return fail(SRT_ESYSOBJ);
    }

    try {
        if (setup_inbox != nullptr) {
            runtime = channel->promote_setup_connection(
                socket.protocol_socket_id, setup_inbox,
                [](void* context) {
                    return std::make_shared<ConnectionRuntime>(std::move(
                        *static_cast<ConnectionRuntime::Configuration*>(
                            context)));
                },
                &*configuration);
            if (runtime == nullptr)
                return fail(SRT_ENOBUF);
        } else {
            runtime =
                std::make_shared<ConnectionRuntime>(std::move(*configuration));
            if (!channel->register_connection(
                    socket.protocol_socket_id, runtime))
                return fail(SRT_ENOBUF);
        }
    } catch (const std::bad_alloc&) {
        return fail(SRT_ENOBUF);
    } catch (...) {
        return fail(SRT_ESYSOBJ);
    }
    if (!channel->start()) {
        channel->unregister_connection(socket.protocol_socket_id);
        close_connection_runtime(runtime);
        return fail(SRT_ETHREAD);
    }
    if (runtime->broken() || runtime->peer_closed()) {
        channel->unregister_connection(socket.protocol_socket_id);
        close_connection_runtime(runtime);
        return fail(SRT_ECONNSETUP);
    }
    {
        std::lock_guard lock(socket.mutex);
        if (socket.state == SRTS_CLOSING
            || socket.state == SRTS_CLOSED) {
            channel->unregister_connection(socket.protocol_socket_id);
            close_connection_runtime(runtime);
            return fail(SRT_ESCLOSED);
        }
        socket.runtime = std::move(runtime);
    }
    ReadinessSignal::notify();
    return 0;
}

[[nodiscard]] int fail_connect(
    SocketRecord& socket,
    SRT_ERRNO error,
    int system_error = 0,
    int rejection_reason = -1) noexcept
{
    if (rejection_reason < 0) {
        switch (error) {
        case SRT_ESOCKFAIL:
        case SRT_ETHREAD:
        case SRT_ENOBUF:
        case SRT_ESYSOBJ:
            rejection_reason = SRT_REJ_SYSTEM;
            break;
        case SRT_ENOSERVER:
            rejection_reason = SRT_REJ_TIMEOUT;
            break;
        case SRT_ECONNSETUP:
            rejection_reason = SRT_REJ_ROGUE;
            break;
        case SRT_ECONNREJ:
            rejection_reason = SRT_REJ_PEER;
            break;
        default:
            rejection_reason = SRT_REJ_UNKNOWN;
            break;
        }
    }
    IpEndpoint peer;
    std::uint32_t socket_id = 0;
    std::uint32_t peer_socket_id = 0;
    {
        std::lock_guard lock(socket.mutex);
        if (socket.state == SRTS_CLOSING
            || socket.state == SRTS_CLOSED) {
            return fail(SRT_ESCLOSED);
        }
        socket.state = SRTS_BROKEN;
        socket.connect_error = error;
        socket.connect_system_error = system_error;
        socket.rejection_reason = rejection_reason;
        peer = socket.peer_endpoint;
        socket_id = socket.protocol_socket_id;
        peer_socket_id = socket.peer_protocol_socket_id;
    }
    publish_group_member_state(socket);
    ReadinessSignal::notify();
    if (error != SRT_ESCLOSED) {
        emit_handshake_rejection(
            false, socket_id, peer_socket_id, peer, rejection_reason);
    }
    return fail(error, system_error);
}

[[nodiscard]] bool listener_is_open(
    const SocketRecord& listener) noexcept
{
    std::lock_guard lock(listener.mutex);
    return listener.state == SRTS_LISTENING;
}

// Option rules of the multicast transmitter profile. No syscall and no lock:
// listen_socket applies them to the snapshot before the native setup and
// again to the live options when it commits, because several of these
// options stay settable on a bound socket until it listens.
[[nodiscard]] int validate_multicast_transmit_profile(
    const PublicSocketOptions& options, const SocketOptions& native) noexcept
{
    // ACP1 v5 does not bind the dispatch group, source or sequence that the
    // conclusion response announces (#190 CRYPTO-06).
    if (options.multicast_group_set && native.experimental_acp1())
        return fail(SRT_EINVPARAM);
    if (options.multicast_coordinated
        && (!options.multicast_independent
            || options.maximum_bandwidth_bytes_per_second <= 0
            || native.experimental_acp1() || native.session_authentication()))
        return fail(SRT_EINVPARAM);
    if (!options.multicast_independent)
        return options.multicast_source_set ? fail(SRT_EINVPARAM) : 0;
    if (!options.multicast_group_set || !options.multicast_source_set
        || !options.message_api || !options.tsbpd_mode
        || options.transmission_type != SRTT_LIVE
        || native.congestion_controller() != CongestionController::live
        || native.packet_filter_configuration().enabled)
        return fail(SRT_EINVPARAM);
    return 0;
}

// Called without any lock, from a snapshot of the bound socket's options and
// control endpoint: the native socket setup (socket, setsockopt, bind,
// getsockname) must not run under the record mutex. No registry/group lock is
// involved either. The result is send-only: no watch, route or scheduler task
// is installed on it.
[[nodiscard]] int prepare_multicast_transmitter(
    const PublicSocketOptions& options, const SocketOptions& native,
    const IpEndpoint& control, std::shared_ptr<DatagramChannel>& channel,
    IpEndpoint& bound) noexcept
{
    if (validate_multicast_transmit_profile(options, native) == SRT_ERROR)
        return SRT_ERROR;
    if (!options.multicast_independent)
        return 0;
    // Independent IPv6/mixed-family paths retain a separate qualification gate.
    if (!options.multicast_source.is_ipv4()
        || !options.multicast_group.is_ipv4() || !control.is_ipv4())
        return fail(SRT_EINVOP);
    if (options.multicast_interface_set
        && !options.multicast_interface.is_ipv4())
        return fail(SRT_EINVPARAM);
    // The source must be a UDP endpoint of its own. The control socket's
    // own address and port, or its port next to a wildcard control bind,
    // would make the kernel hand control datagrams to this send-only socket.
    if (options.multicast_source.port != 0
        && options.multicast_source.port == control.port
        && (control.is_wildcard()
            || control.address == options.multicast_source.address))
        return fail(SRT_EINVPARAM);
    UdpSocket transmit {IpAddressFamily::ipv4};
    if (!transmit.valid())
        return fail(SRT_ESOCKFAIL, transmit.open_system_error());
    auto interface = options.multicast_interface_set
        ? options.multicast_interface
        : options.multicast_source;
    interface.port = 0;
    if (transmit.set_send_buffer_size(options.udp_send_buffer_bytes)
            != Error::none
        || transmit.set_multicast_time_to_live(options.multicast_time_to_live)
            != Error::none
        || transmit.set_multicast_loopback(true) != Error::none
        || transmit.set_multicast_interface(interface) != Error::none
        || transmit.bind(options.multicast_source) != Error::none)
        return fail(SRT_ESOCKFAIL, transmit.last_system_error());
    const auto tos =
        transmit.set_ip_type_of_service(options.ip_type_of_service);
    if (tos != Error::none
        && (tos != Error::unsupported || options.ip_type_of_service_explicit))
        return fail(tos == Error::unsupported ? SRT_EINVOP : SRT_ESOCKFAIL,
            transmit.last_system_error());
    if (options.ip_dont_fragment) {
        const auto df = transmit.set_dont_fragment(true);
        if (df != Error::none)
            return fail(df == Error::unsupported ? SRT_EINVOP : SRT_ESOCKFAIL,
                transmit.last_system_error());
    }
    const auto local = transmit.local_endpoint();
    if (!local)
        return fail(SRT_ESOCKFAIL, local.system_error);
    try {
        channel = std::make_shared<DatagramChannel>(std::move(transmit));
    } catch (...) {
        return fail(SRT_ENOBUF);
    }
    bound = local.endpoint;
    return 0;
}

} // namespace

int listen_socket(std::shared_ptr<SocketRecord> socket, int backlog,
    void (*before_commit)(void*) noexcept, void* context) noexcept
{
    if (backlog <= 0) {
        return fail(SRT_EINVPARAM);
    }
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }
    // The listener's profile was checked when it started listening.
    const auto update_backlog_locked = [&]() -> int {
        if (socket->listener_runtime == nullptr)
            return fail(SRT_ESCLOSED);
        if (!socket->listener_runtime->set_accept_capacity(
                std::min<std::size_t>(
                    static_cast<std::size_t>(backlog), 4'096U)))
            return fail(SRT_ENOBUF);
        socket->listen_backlog = backlog;
        return 0;
    };

    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<DatagramChannel> multicast_transmitter;
    IpEndpoint multicast_source;
    std::shared_ptr<HandshakeInbox> inbox;
    std::shared_ptr<ListenerRuntime> listener_runtime;
    // Profile checks and the bound-socket requirement, under the record mutex.
    // They run twice: before the native transmitter setup, which must not hold
    // the mutex, and again before the commit, since a post option or the state
    // may have changed meanwhile.
    const auto validate_locked = [&]() -> int {
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (socket->live_ag1_caller
            || (socket->live_ag1_listener_watch && !socket->listen_callback))
            return fail(SRT_EINVOP);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket->group_admission_watch
            && (!socket->listen_callback
                || !socket->public_options.group_connect))
            return fail(SRT_EINVOP);
        if (socket->native_options.peer_authentication_required()
            && (socket->native_options.peer_authentication_compat_no_acp1()
                || socket->native_options.validate_peer_authentication_setup(
                       false)
                    != Error::none))
            return fail(SRT_ESECFAIL);
#endif
        if (socket->native_options.experimental_acp1()
            && (!socket->native_options.session_authentication()
                || !socket->native_options.encryption_enabled()
                || !socket->native_options.enforced_encryption()
                || !configured_aes_gcm(socket->native_options)
                || socket->public_options.rendezvous
                || socket->public_options.multicast_independent
                || socket->public_options.multicast_source_set
                || socket->public_options.multicast_coordinated
                || socket->native_options.maximum_segment_size() < 256U))
            return fail(SRT_ESECFAIL);
        // IF_OFFERED admits labeled or standby-RTT peers as a group member,
        // so it needs the same listener profile as REQUIRED.
        if (standby_rtt_enabled(socket->public_options)
            && (!socket->public_options.group_connect
                || socket->public_options.rendezvous
                || socket->public_options.transmission_type != SRTT_LIVE
                || !socket->public_options.message_api
                || !socket->public_options.tsbpd_mode))
            return fail(SRT_EINVPARAM);
        if (socket->public_options.path_identifier.size != 0U
            || (path_identifier_enabled(socket->public_options)
                && (!socket->public_options.group_connect
                    || socket->public_options.transmission_type != SRTT_LIVE)))
            return fail(SRT_EINVPARAM);
        // The shared handshake key is defined for one caller/listener
        // connection; group members share a transmit schedule instead.
        if (socket->public_options.shared_handshake_key
            && (socket->public_options.group_connect
                || socket->public_options.multicast_group_set
                || socket->native_options.session_authentication()
                || socket->native_options.experimental_acp1()
                || configured_aes_gcm(socket->native_options)))
            return fail(SRT_EINVPARAM);
        if (socket->public_options.rendezvous) {
            return fail(SRT_ERDVNOSERV);
        }
        switch (socket->state) {
        case SRTS_INIT:
            return fail(SRT_EUNBOUNDSOCK);
        case SRTS_OPENED:
            if (socket->channel == nullptr || !socket->has_local_endpoint) {
                return fail(SRT_EUNBOUNDSOCK);
            }
            return 0;
        case SRTS_CONNECTING:
        case SRTS_CONNECTED:
            return fail(SRT_ECONNSOCK);
        case SRTS_BROKEN:
        case SRTS_CLOSING:
        case SRTS_CLOSED:
        case SRTS_NONEXIST:
            return fail(SRT_ESCLOSED);
        default:
            return fail(SRT_EINVOP);
        }
    };
    PublicSocketOptions public_options;
    SocketOptions native_options;
    IpEndpoint control_endpoint;
    std::unique_lock listen_lock(socket->listen_mutex);
    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_LISTENING
            && !socket->public_options.rendezvous)
            return update_backlog_locked();
        if (validate_locked() == SRT_ERROR)
            return SRT_ERROR;
        public_options = socket->public_options;
        native_options = socket->native_options;
        control_endpoint = socket->local_endpoint;
    }
    listen_lock.unlock();
    // Native socket setup from the snapshot, without the record mutex. The
    // source, independent and coordinated options are frozen once the socket
    // is bound. The remaining profile inputs (message API, TSBPD, congestion
    // control, packet filter, session authentication, SRTO_MAXBW) stay
    // settable until the socket listens, so the commit below applies the
    // profile rules again to the live options.
    if (prepare_multicast_transmitter(public_options, native_options,
            control_endpoint, multicast_transmitter, multicast_source)
        == SRT_ERROR)
        return SRT_ERROR;
    if (before_commit != nullptr)
        before_commit(context);
    listen_lock.lock();
    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_LISTENING
            && !socket->public_options.rendezvous)
            return update_backlog_locked();
        if (validate_locked() == SRT_ERROR)
            return SRT_ERROR;
        if (validate_multicast_transmit_profile(
                socket->public_options, socket->native_options)
            == SRT_ERROR)
            return SRT_ERROR;
        if (!generate_listener_cookie_secret(socket->listener_cookie_secret)) {
            return fail(SRT_ESECFAIL);
        }
        try {
            const std::size_t requested =
                std::min<std::size_t>(static_cast<std::size_t>(backlog), 512U)
                * 8U;
            inbox = std::make_shared<HandshakeInbox>(
                std::clamp<std::size_t>(requested, 16U, 4'096U));
            listener_runtime = std::make_shared<ListenerRuntime>(socket,
                std::min<std::size_t>(
                    static_cast<std::size_t>(backlog), 4'096U));
        } catch (const std::bad_alloc&) {
            default_crypto_provider().secure_erase(
                socket->listener_cookie_secret);
            return fail(SRT_ENOBUF);
        } catch (...) {
            default_crypto_provider().secure_erase(
                socket->listener_cookie_secret);
            return fail(SRT_ESYSOBJ);
        }
        channel = socket->channel;
        socket->listener_inbox = inbox;
        socket->listener_runtime = listener_runtime;
        socket->listen_backlog = backlog;
        socket->multicast_transmit_channel = multicast_transmitter;
        socket->multicast_transmit_source = multicast_source;
        socket->state = SRTS_LISTENING;
    }

    if (!channel->set_listener_inbox(inbox)) {
        inbox->close();
        listener_runtime->close();
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_LISTENING) {
            socket->multicast_transmit_channel.reset();
            socket->multicast_transmit_source = {};
            socket->listener_inbox.reset();
            socket->listener_runtime.reset();
            default_crypto_provider().secure_erase(
                socket->listener_cookie_secret);
            socket->listen_backlog = 0;
            socket->state = SRTS_OPENED;
        }
        return fail(SRT_EDUPLISTEN);
    }
    if (!channel->start() || !listener_runtime->start()) {
        inbox->close();
        listener_runtime->close();
        channel->clear_listener_inbox(inbox);
        bool was_closed = false;
        std::lock_guard lock(socket->mutex);
        was_closed = socket->state == SRTS_CLOSED;
        if (socket->state == SRTS_LISTENING) {
            socket->multicast_transmit_channel.reset();
            socket->multicast_transmit_source = {};
            socket->listener_inbox.reset();
            socket->listener_runtime.reset();
            default_crypto_provider().secure_erase(
                socket->listener_cookie_secret);
            socket->listen_backlog = 0;
            socket->state = SRTS_OPENED;
        }
        return fail(was_closed ? SRT_ESCLOSED : SRT_ETHREAD);
    }
    ReadinessSignal::notify();
    return 0;
}

int set_listen_callback(
    std::shared_ptr<SocketRecord> socket,
    srt_listen_callback_fn* callback,
    void* opaque) noexcept
{
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    std::lock_guard lock(socket->mutex);
    switch (socket->state) {
    case SRTS_INIT:
    case SRTS_OPENED:
        socket->listen_callback = callback;
        socket->listen_callback_opaque =
            callback == nullptr ? nullptr : opaque;
        return 0;
    case SRTS_LISTENING:
    case SRTS_CONNECTING:
    case SRTS_CONNECTED:
        return fail(SRT_ECONNSOCK);
    case SRTS_CLOSED:
        return fail(SRT_EINVSOCK);
    default:
        return fail(SRT_EINVOP);
    }
}

int set_connect_callback(
    std::shared_ptr<SocketRecord> socket,
    srt_connect_callback_fn* callback,
    void* opaque) noexcept
{
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    std::shared_ptr<ConnectionBreakCallback> retiring_break;
    std::shared_ptr<ConnectHandshakeOperation> pending_connect;
    try {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CLOSING || socket->state == SRTS_CLOSED) {
            return fail(SRT_EINVSOCK);
        }
        pending_connect = socket->connect_handshake_operation;
        const bool established =
            socket->state == SRTS_CONNECTED && socket->runtime != nullptr;
        std::shared_ptr<ConnectionBreakCallback> next_break;
        if (callback != nullptr
            && ((established && !socket->runtime->terminal())
                || pending_connect)) {
            auto args = callback_arguments(*socket, socket->peer_endpoint);
            args.callback = callback;
            args.opaque = opaque;
            next_break = make_break_callback(args);
        }

        // Publish only after all fallible preparation has succeeded. A
        // connecting runtime gets its break hook at connected publication.
        socket->connect_callback = callback;
        socket->connect_callback_opaque =
            callback == nullptr ? nullptr : opaque;
        if (established)
            socket->runtime->replace_break_callback(next_break);
        auto old_break =
            std::exchange(socket->break_callback, std::move(next_break));
        if (old_break && old_break->cancel()) {
            // Setup failure and established break are terminal. A replaced
            // invocation that is already running remains visible to close.
            socket->retiring_break_callback = std::move(old_break);
        }
        retiring_break = socket->retiring_break_callback;
    } catch (const std::bad_alloc&) {
        return fail(SRT_ENOBUF);
    } catch (...) {
        return fail(SRT_ESYSOBJ);
    }
    if (retiring_break)
        retiring_break->cancel_and_wait();
    if (pending_connect)
        pending_connect->wait_callback();
    return 0;
}

namespace {

struct CallerSetup {
    std::shared_ptr<DatagramChannel> channel;
    HandshakeMachine::Configuration configuration;
    SocketOptions options;
    std::shared_ptr<CryptoSession> crypto;
    std::size_t crypto_key_length = 0;
    bool enforced_encryption = true;
    bool shared_handshake_key = false;
    bool data_sender = false;
    std::int32_t timeout_milliseconds = 0;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool group_bound_peer_auth = false;
    std::int32_t group_commit_timeout_milliseconds = 30'000;
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    std::optional<SocketRecord::LiveAg1CallerSelection> live_ag1;
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    hybrid::ConclusionCapture conclusions;
#endif
};

struct RendezvousSetup {
    std::shared_ptr<DatagramChannel> channel;
    RendezvousHandshakeMachine::Configuration configuration;
    SocketOptions options;
    std::shared_ptr<CryptoSession> crypto;
    std::size_t crypto_key_length = 0;
    bool enforced_encryption = true;
    std::int32_t timeout_milliseconds = 0;
};

[[nodiscard]] CallerHandshakeDispatchStatus connect_submission_status(
    RuntimeScheduler::SubmitStatus status) noexcept
{
    switch (status) {
    case RuntimeScheduler::SubmitStatus::accepted:
        return CallerHandshakeDispatchStatus::completed;
    case RuntimeScheduler::SubmitStatus::full:
        return CallerHandshakeDispatchStatus::full;
    case RuntimeScheduler::SubmitStatus::stopped:
        return CallerHandshakeDispatchStatus::stopped;
    case RuntimeScheduler::SubmitStatus::invalid:
        return CallerHandshakeDispatchStatus::invalid;
    }
    return CallerHandshakeDispatchStatus::invalid;
}

class SetupRouteGuard {
public:
    SetupRouteGuard(
        std::shared_ptr<DatagramChannel> channel,
        std::uint32_t protocol_socket_id,
        std::shared_ptr<DatagramInbox> inbox) noexcept
        : channel_(std::move(channel))
        , protocol_socket_id_(protocol_socket_id)
        , inbox_(std::move(inbox))
    {
    }

    ~SetupRouteGuard()
    {
        inbox_->close();
        channel_->unregister_setup_inbox(
            protocol_socket_id_, inbox_);
    }

    SetupRouteGuard(const SetupRouteGuard&) = delete;
    SetupRouteGuard& operator=(
        const SetupRouteGuard&) = delete;

private:
    std::shared_ptr<DatagramChannel> channel_;
    std::uint32_t protocol_socket_id_ = 0;
    std::shared_ptr<DatagramInbox> inbox_;
};

class ListenerSetupOperation final : public ConnectHandshakeOperation {
public:
    explicit ListenerSetupOperation(
        std::shared_ptr<ListenerConnectionSetupActor> actor) noexcept
        : actor_(std::move(actor))
    {
    }

    void close() noexcept override
    {
        actor_->close();
    }

    void wait() noexcept override
    {
        actor_->stop();
    }

    [[nodiscard]] bool running_on_current_thread() const noexcept override
    {
        return false;
    }

private:
    std::shared_ptr<ListenerConnectionSetupActor> actor_;
};

class CallerEventSourceGuard {
public:
    explicit CallerEventSourceGuard(
        std::shared_ptr<CallerHandshakeEventSource> source) noexcept
        : source_(std::move(source))
    {
    }

    ~CallerEventSourceGuard()
    {
        stop();
    }

    CallerEventSourceGuard(const CallerEventSourceGuard&) = delete;
    CallerEventSourceGuard& operator=(const CallerEventSourceGuard&) = delete;

    void stop() noexcept
    {
        if (source_ == nullptr) {
            return;
        }
        source_->stop();
        source_.reset();
    }

private:
    std::shared_ptr<CallerHandshakeEventSource> source_;
};

class HandshakeInboxAcknowledgement {
public:
    void arm(std::shared_ptr<CallerHandshakeEventSource> source) noexcept
    {
        source_ = std::move(source);
    }

    ~HandshakeInboxAcknowledgement()
    {
        if (source_ != nullptr) {
            source_->acknowledge_inbox();
        }
    }

    HandshakeInboxAcknowledgement() = default;
    HandshakeInboxAcknowledgement(
        const HandshakeInboxAcknowledgement&) = delete;
    HandshakeInboxAcknowledgement& operator=(
        const HandshakeInboxAcknowledgement&) = delete;

private:
    std::shared_ptr<CallerHandshakeEventSource> source_;
};

[[nodiscard]] std::shared_ptr<DatagramInbox>
create_setup_inbox() noexcept
{
    try {
        return std::make_shared<DatagramInbox>(
            setup_inbox_capacity);
    } catch (...) {
        return {};
    }
}

[[nodiscard]] bool enqueue_setup_handshake(
    DatagramInbox& inbox, const HandshakeEnvelope& envelope) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (envelope.message.has_peer_authentication) {
        std::array<std::byte, DatagramEnvelope::maximum_size> bytes {};
        const auto encoded = encode_peer_authentication_datagram(
            envelope.message.peer_authentication_payload.view(),
            envelope.control.timestamp, envelope.control.destination_socket_id,
            bytes);
        return encoded
            && inbox.push(
                std::span {bytes}.first(encoded.bytes_written), envelope.peer);
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (envelope.raw_size && envelope.raw_size <= envelope.raw_datagram.size())
        return inbox.push(
            std::span {envelope.raw_datagram}.first(envelope.raw_size),
            envelope.peer);
#endif
    if (envelope.message.has_unknown_extension
        || (envelope.message.has_npd && !envelope.message.npd_valid)) {
        return false;
    }
    const HandshakeAction action {
        .kind = HandshakeActionKind::send,
        .packet = envelope.message.packet,
        .has_handshake_extension = envelope.message.has_handshake_extension,
        .extension_type = envelope.message.extension_type,
        .extension_parameters = envelope.message.extension_parameters,
        .has_key_material_extension =
            envelope.message.has_key_material_extension,
        .key_material_extension_type =
            envelope.message.key_material_extension_type,
        .key_material = envelope.message.key_material,
        .has_stream_id_extension = envelope.message.has_stream_id_extension,
        .stream_id = envelope.message.stream_id,
        .has_congestion_extension = envelope.message.has_congestion_extension,
        .congestion_controller = envelope.message.congestion_controller,
        .has_packet_filter_extension =
            envelope.message.has_packet_filter_extension,
        .packet_filter_configuration =
            envelope.message.packet_filter_configuration,
        .has_group_membership = envelope.message.has_group_membership,
        .group_membership = envelope.message.group_membership,
        .has_session_authentication =
            envelope.message.has_session_authentication,
        .session_authentication = envelope.message.session_authentication,
        .has_path_identifier = envelope.message.has_path_identifier,
        .path_identifier = envelope.message.path_identifier,
        .has_multicast_dispatch = envelope.message.has_multicast_dispatch,
        .multicast_dispatch = envelope.message.multicast_dispatch,
        .has_multicast_source = envelope.message.has_multicast_source,
        .multicast_source = envelope.message.multicast_source,
        .has_standby_rtt = envelope.message.has_standby_rtt,
        .standby_rtt = envelope.message.standby_rtt,
        .implementation_identity = envelope.message.implementation_identity,
        .has_npd = envelope.message.has_npd,
        .npd_valid = envelope.message.npd_valid,
    };
    std::array<std::byte, DatagramEnvelope::maximum_size> bytes {};
    const HandshakeDatagramEncodeResult encoded =
        encode_handshake_datagram(action, envelope.control.timestamp,
            envelope.control.destination_socket_id, bytes);
    return encoded
        && inbox.push(
            std::span {bytes}.first(encoded.bytes_written), envelope.peer);
}

// Shared HSv5 Caller establishment boundary. Blocking and asynchronous
// transports own different wait/readiness mechanics, but protocol mutation,
// crypto policy, terminal error mapping, group admission, and runtime
// publication must remain one contract.
class CallerHsv5Establishment {
public:
    CallerHsv5Establishment(SocketRecord& socket, IpEndpoint peer,
        CallerSetup& setup, std::shared_ptr<DatagramInbox> inbox,
        Clock::time_point origin, CallerHandshakeSender sender,
        void* sender_context, bool defer_peer_rejection = false) noexcept
        : socket_(socket)
        , peer_(peer)
        , setup_(setup)
        , inbox_(std::move(inbox))
        , origin_(origin)
        , driver_(setup.configuration, sender, sender_context)
        , defer_peer_rejection_(defer_peer_rejection)
    {
    }

    [[nodiscard]] CallerHandshakeEventResult dispatch(
        const CallerHandshakeEvent& event) noexcept
    {
        if (event.has_not_after && event.kind != CallerHandshakeEventKind::close
            && event.kind != CallerHandshakeEventKind::overall_timeout
            && Clock::now() >= event.not_after) {
            return {.outcome = CallerHandshakeEventOutcome::timed_out};
        }
        return driver_.dispatch(event);
    }

    [[nodiscard]] int validate_peer_protocol(
        const HandshakeMessage& message) noexcept
    {
        if (driver_.protocol().ignores_setup_message(message)) {
            return 0;
        }
        if (message.packet.request == HandshakeRequest::induction
            && message.packet.syn_cookie != 0U
            && classify_caller_induction_response(message)
                == ListenerHandshakeProtocol::unsupported_hsv4) {
            return reject_peer(SRT_ECONNREJ, 0, SRT_REJ_VERSION);
        }
        return 0;
    }

    [[nodiscard]] int apply_crypto_policy(const HandshakeMessage& message,
        Clock::time_point overall_deadline) noexcept
    {
        if (driver_.protocol().ignores_setup_message(message)) {
            return 0;
        }
        if (message.packet.request == HandshakeRequest::induction
            && setup_.crypto != nullptr
            && message.packet.encryption_field != 0U) {
            const std::size_t peer_key_length = key_length_for_encryption_field(
                message.packet.encryption_field);
            if (peer_key_length == 0U) {
                return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
            }
            if (peer_key_length != setup_.crypto_key_length) {
                // An explicit application choice is a requirement, not a
                // default that an unauthenticated advertisement may replace.
                if (setup_.options.configured_encryption_key_length() != 0U) {
                    return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                }
                const int replaced = replace_crypto(peer_key_length,
                    message.packet.encryption_field, overall_deadline);
                if (replaced == SRT_ERROR) {
                    return SRT_ERROR;
                }
            }
        }
        if (setup_.options.session_authentication()) {
            if (setup_.crypto == nullptr)
                return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
            SessionAuthenticationParameters local_parameters;
            if (message.packet.request == HandshakeRequest::induction) {
                if (setup_.crypto->start_session_authentication(true,
                        setup_.options.experimental_acp1()
                            ? (setup_.configuration.has_group_membership
                                      ? acp1_group_session_version
                                      : acp1_session_version)
                            : session_authentication_version)
                    != Error::none)
                    return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                local_parameters =
                    setup_.crypto->session_authentication()->parameters();
            } else if (message.packet.request == HandshakeRequest::conclusion) {
                auto* authentication = setup_.crypto->session_authentication();
                if (authentication == nullptr)
                    return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
                const bool group_auth = setup_.options.experimental_acp1()
                    && setup_.configuration.has_group_membership;
                if (group_auth && !message.has_group_membership)
                    return ignore_unverified_response(SRT_REJ_GROUP);
                if (!message.has_handshake_extension
                    || message.extension_type
                        != HandshakeExtensionType::handshake_response)
                    return ignore_unverified_response(SRT_REJ_ROGUE);
                const std::uint16_t advertised =
                    message.packet.encryption_field;
                const bool key_length_matches = advertised == 0U
                    || key_length_for_encryption_field(advertised)
                        == setup_.crypto_key_length;
                const bool has_response = message.has_key_material_extension
                    && message.key_material_extension_type
                        == HandshakeExtensionType::key_material_response;
                const auto pending_material =
                    setup_.crypto->pending_key_material();
                if (!message.has_session_authentication || !has_response
                    || !key_length_matches
                    || message.key_material.view().size()
                        != pending_material.size()
                    || !std::equal(message.key_material.view().begin(),
                        message.key_material.view().end(),
                        pending_material.begin())) {
                    return ignore_unverified_response(
                        has_response && key_length_matches ? SRT_REJ_BADSECRET
                                                           : SRT_REJ_UNSECURE);
                }
                const auto context =
                    acp1_group_context(setup_.configuration.group_membership,
                        message.group_membership,
                        setup_.configuration.path_identifier,
                        message.has_standby_rtt, message.standby_rtt);
                Acp1CallerTranscript caller_transcript {};
                Acp1Transcript full_transcript {};
                if (setup_.options.experimental_acp1()) {
                    const auto& local_cfg = driver_.protocol().configuration();
                    caller_transcript = acp1_caller_transcript_from_local(
                        local_cfg.initial_sequence,
                        local_cfg.maximum_transmission_unit,
                        local_cfg.flow_window, local_cfg.encryption_field,
                        driver_.protocol().cookie(),
                        local_cfg.extension_parameters,
                        local_cfg.congestion_controller, local_cfg.require_npd,
                        local_cfg.stream_id,
                        local_cfg.packet_filter_configuration);
                    full_transcript = acp1_transcript_with_wire_responder(
                        caller_transcript, message);
                }
                // A response that does not prove the passphrase is not the
                // listener's: it changes nothing and setup keeps waiting for
                // the listener's own retry. A bounded number are tolerated,
                // so that each one costs at most one session KDF.
                if (!authentication->ready()) {
                    const Error established =
                        setup_.crypto
                            ->establish_and_verify_session_authentication(
                                message.session_authentication,
                                message.key_material.view(),
                                setup_.configuration.local_socket_id,
                                message.packet.socket_id, 0, 0,
                                group_auth
                                    ? std::span<const std::byte> {context}
                                    : std::span<const std::byte> {},
                                full_transcript.view());
                    if (established != Error::none) {
                        if (established == Error::invalid_key_material) {
                            return ignore_unverified_response(
                                SRT_REJ_BADSECRET);
                        }
                        return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                    }
                } else if (!authentication->verify_handshake(false,
                               message.key_material.view(),
                               message.session_authentication,
                               full_transcript.view())) {
                    return ignore_unverified_response(SRT_REJ_BADSECRET);
                }
                if (authentication->handshake_proof(true,
                        message.key_material.view(), local_parameters,
                        full_transcript.view())
                    != Error::none)
                    return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                acp1_caller_transcript_ = caller_transcript;
            } else {
                return 0;
            }
            const auto changed = driver_.dispatch(
                {.kind = CallerHandshakeEventKind::session_authentication,
                    .session_authentication = local_parameters});
            if (changed.outcome != CallerHandshakeEventOutcome::running)
                return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
        } else if (message.has_session_authentication) {
            return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
        }
        if (message.packet.request != HandshakeRequest::conclusion) {
            return 0;
        }
        if (setup_.crypto != nullptr) {
            // Encryption field 0 means "no encryption advertised" (the
            // reference implementation's default without SRTO_PBKEYLEN); the
            // echoed key material then defines the key length on its own.
            const std::uint16_t advertised = message.packet.encryption_field;
            const bool key_length_matches = advertised == 0U
                || key_length_for_encryption_field(advertised)
                    == setup_.crypto_key_length;
            const bool has_response = message.has_key_material_extension
                && message.key_material_extension_type
                    == HandshakeExtensionType::key_material_response;
            // A dispatch receiver never keeps the handshake key for
            // reception: the sender's directional key arrives by KMREQ on
            // this link, and a stale clone under the same selector would
            // turn "no key yet" into silently garbled plaintext for the
            // multicast copy that may arrive first. Without a receive key
            // such DATA stays unacknowledged until it can be decrypted.
            if (!key_length_matches || !has_response
                || setup_.crypto->acknowledge_key_material(
                       message.key_material.view(),
                       !message.has_multicast_dispatch)
                    != Error::none) {
                if (setup_.enforced_encryption
                    || !setup_.crypto->allows_plaintext_fallback()) {
                    return reject_peer(SRT_ESECFAIL, 0,
                        crypto_rejection_reason(*setup_.crypto,
                            key_length_matches
                                    && (!has_response
                                        || setup_.crypto->sender_state()
                                            == CryptoState::no_secret)
                                ? SRT_REJ_UNSECURE
                                : SRT_REJ_BADSECRET));
                }
                // Optional encryption: keep encrypting with the local key
                // instead of releasing plaintext, as the reference does. The
                // reported NOSECRET/BADSECRET becomes SRTO_SNDKMSTATE; no
                // response at all counts as NOSECRET.
                const CryptoState reported = setup_.crypto->sender_state();
                if (setup_.crypto->continue_without_peer_key(reported)
                    != Error::none) {
                    return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                }
            }
        } else if (message.has_key_material_extension
            && setup_.enforced_encryption) {
            return reject_peer(SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
        }
        return 0;
    }

    [[nodiscard]] int publish_connection(const HandshakeMessage& message,
        PacketTimestamp peer_handshake_timestamp,
        std::span<const std::byte> accepted_datagram,
        Clock::time_point deadline) noexcept
    {
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        (void)accepted_datagram;
#endif
        const HandshakeMachine& protocol = driver_.protocol();
        if (setup_.configuration.has_group_membership) {
            SRTSOCKET group = SRT_INVALID_SOCK;
            std::uint64_t group_generation = 0;
            std::uint64_t member_generation = 0;
            SRTSOCKET handle = SRT_INVALID_SOCK;
            {
                std::lock_guard lock(socket_.mutex);
                group = socket_.group_id;
                group_generation = socket_.group_generation;
                member_generation = socket_.member_generation;
                handle = static_cast<SRTSOCKET>(socket_.protocol_socket_id);
            }
            if (!protocol.has_peer_group_membership()
                || !GroupRegistry::instance().set_peer_group(group,
                    group_generation, handle, member_generation,
                    static_cast<SRTSOCKET>(
                        protocol.peer_group_membership().group_id))) {
                return reject_peer(SRT_ECONNREJ, 0, SRT_REJ_GROUP);
            }
        }
        {
            // The listener's CONCLUSION carries the sequence its DATA starts
            // at. A reference listener echoes our ISN; another listener may
            // pick its own. A dispatch sender's payload is already running
            // on the group sequence; its announcement names the position a
            // joiner starts receiving at, so no gap is reported for the
            // stream before the join.
            std::lock_guard lock(socket_.mutex);
            socket_.peer_connection_initial_sequence =
                protocol.has_peer_multicast_dispatch()
                ? protocol.peer_multicast_dispatch().initial_sequence
                : protocol.peer_initial_sequence().value();
        }
        // CONNECTED wakes group waits and asynchronous senders. Keep every
        // profile CONNECTING until its usable runtime has been installed.
        const bool staged = finish_connect(socket_, SRTS_CONNECTING, peer_,
            driver_.peer_socket_id(), message.packet.maximum_transmission_unit,
            protocol);
        if (!staged)
            return fail_connect(socket_,
                setup_.options.experimental_acp1() ? SRT_ESECFAIL
                                                   : SRT_ECONNSETUP,
                0);
        if (socket_was_closed(socket_)) {
            return fail(SRT_ESCLOSED);
        }
        if (attach_runtime(socket_, setup_.channel, origin_,
                microseconds_since(origin_), peer_handshake_timestamp,
                setup_.options.session_authentication()
                    ? &protocol.session_confirmation()
                    : nullptr,
                0U, inbox_, {}, protocol.standby_rtt_identity(), true,
                setup_.options.experimental_acp1() ? &acp1_caller_transcript_
                                                   : nullptr)
            == SRT_ERROR) {
            return fail_connect(socket_,
                static_cast<SRT_ERRNO>(last_error().code),
                last_error().system_error);
        }
        confirm_peer_group(socket_);
        if (attach_dispatch_receiver(socket_, protocol) == SRT_ERROR) {
            const ErrorState error = last_error();
            detach_attached_runtime();
            return fail_connect(socket_, static_cast<SRT_ERRNO>(error.code),
                error.system_error);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (setup_.configuration.require_multicast_source) {
            (void)setup_.conclusions.observe(accepted_datagram);
            auto frozen = setup_.conclusions.freeze(true,
                setup_.configuration.local_socket_id, driver_.peer_socket_id());
            std::shared_ptr<ConnectionRuntime> runtime;
            {
                std::lock_guard lock(socket_.mutex);
                runtime = socket_.runtime;
            }
            if (!runtime || !frozen
                || !runtime->publish_hybrid_conclusions(
                    std::move(frozen), true)) {
                detach_attached_runtime();
                return fail_connect(socket_, SRT_ECONNSETUP, 0);
            }
        }
        std::shared_ptr<const hybrid::StartupOptions> startup;
        std::shared_ptr<ConnectionRuntime> runtime;
        {
            std::lock_guard lock(socket_.mutex);
            startup = socket_.hybrid_startup_options;
            runtime = socket_.runtime;
        }
        if (startup) {
            auto session = hybrid::StartupSession::start(runtime, startup, {},
                static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        deadline.time_since_epoch())
                        .count()));
            if (!session) {
                detach_attached_runtime();
                return fail_connect(socket_, SRT_ECONNSETUP, 0);
            }
            bool closed = false;
            {
                std::lock_guard lock(socket_.mutex);
                if (socket_.state != SRTS_CONNECTING) {
                    closed = true;
                } else {
                    socket_.hybrid_startup_session = session;
                }
            }
            if (closed) {
                session->close();
                detach_attached_runtime();
                return fail(SRT_ESCLOSED);
            }
            startup_ = std::move(session);
            return 1;
        }
#else
        (void)deadline;
#endif
        publish_connected_state(socket_, SRTS_CONNECTED);
        return 0;
    }
    void detach_attached_runtime() noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        std::shared_ptr<hybrid::StartupSession> startup = std::move(startup_);
#endif
        std::shared_ptr<ConnectionRuntime> runtime;
        std::uint32_t socket_id = 0U;
        SRTSOCKET group_id = SRT_INVALID_SOCK;
        {
            std::lock_guard lock(socket_.mutex);
            socket_id = socket_.protocol_socket_id;
            group_id = socket_.group_id;
            runtime = std::move(socket_.runtime);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
            if (!startup) {
                startup = std::move(socket_.hybrid_startup_session);
            } else {
                socket_.hybrid_startup_session.reset();
            }
#endif
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (startup != nullptr) {
            startup->close();
        }
#endif
        if (group_id != SRT_INVALID_SOCK && runtime != nullptr) {
            GroupRegistry::instance().release_dispatch_owner(group_id, runtime);
        }
        if (setup_.channel != nullptr && runtime != nullptr) {
            setup_.channel->unregister_connection(socket_id, runtime.get());
            if (driver_.protocol().has_peer_multicast_dispatch()) {
                setup_.channel->unregister_connection(
                    driver_.protocol().peer_multicast_dispatch().group_id,
                    runtime.get());
            }
        }
        if (runtime != nullptr) {
            close_connection_runtime(runtime);
        }
    }
    void abort_startup() noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (startup_) {
            detach_attached_runtime();
        }
#endif
    }
    [[nodiscard]] int poll_startup() noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (!startup_)
            return 0;
        const auto s = startup_->snapshot();
        if (socket_was_closed(socket_)) {
            detach_attached_runtime();
            return fail(SRT_ESCLOSED);
        }
        if (s.closed || s.phase == hybrid::StartupSession::Phase::failed) {
            detach_attached_runtime();
            const bool expired =
                hybrid::NativeService::monotonic_now() >= s.not_after_us;
            return fail_connect(socket_,
                expired                                    ? SRT_ENOSERVER
                    : s.outcome == hybrid::Outcome::budget ? SRT_ECONNREJ
                                                           : SRT_ESECFAIL,
                0, expired ? SRT_REJ_TIMEOUT : SRT_REJ_GROUP);
        }
        if (startup_->publish_ready(socket_)) {
            publish_group_member_state(socket_);
            ReadinessSignal::notify();
            return 0;
        }
        return 1;
#else
        return 0;
#endif
    }

    [[nodiscard]] int fail_dispatch(
        CallerHandshakeDispatchStatus status) noexcept
    {
        abort_startup();
        return fail_connect(socket_,
            status == CallerHandshakeDispatchStatus::full
                    || status
                        == CallerHandshakeDispatchStatus::allocation_failed
                ? SRT_ENOBUF
                : SRT_ETHREAD,
            0);
    }

    // Limited to an unechoed NPD offer; every other rejection keeps its
    // released wire behavior.
    void release_admitted_peer() noexcept
    {
        const auto admitted =
            driver_.protocol().admitted_peer_after_npd_rejection();
        if (admitted == 0U || !setup_.channel || admitted_peer_released_)
            return;
        admitted_peer_released_ = true;
        send_setup_shutdown(*setup_.channel, peer_, admitted, origin_);
    }

    [[nodiscard]] int fail_event(
        const CallerHandshakeEventResult& result) noexcept
    {
        switch (result.outcome) {
        case CallerHandshakeEventOutcome::rejected:
            release_admitted_peer();
            return fail_connect(
                socket_, SRT_ECONNREJ, 0, result.rejection_reason);
        case CallerHandshakeEventOutcome::failed:
            return fail_connect(socket_, SRT_ECONNSETUP, 0);
        case CallerHandshakeEventOutcome::io_error:
            return fail_connect(socket_, SRT_ESOCKFAIL, result.system_error);
        case CallerHandshakeEventOutcome::closed:
            return fail_connect(socket_, SRT_ESCLOSED, 0);
        case CallerHandshakeEventOutcome::timed_out:
            return fail_connect(socket_, SRT_ENOSERVER, 0);
        case CallerHandshakeEventOutcome::invalid:
        case CallerHandshakeEventOutcome::connected:
        case CallerHandshakeEventOutcome::running:
            return fail_connect(socket_, SRT_ECONNSETUP, 0);
        }
        return fail_connect(socket_, SRT_ECONNSETUP, 0);
    }

    [[nodiscard]] std::optional<CallerPeerRejection>
    take_peer_rejection() noexcept
    {
        auto result = peer_rejection_;
        peer_rejection_.reset();
        return result;
    }

private:
    // Return value 1 from apply_crypto_policy: drop this datagram unseen.
    [[nodiscard]] int ignore_unverified_response(int reason) noexcept
    {
        if (++unverified_responses_ > maximum_unverified_responses)
            return reject_peer(SRT_ESECFAIL, 0, reason);
        return 1;
    }

    [[nodiscard]] int reject_peer(
        SRT_ERRNO error, int system_error, int reason) noexcept
    {
        if (!defer_peer_rejection_) {
            return fail_connect(socket_, error, system_error, reason);
        }
        peer_rejection_ = CallerPeerRejection {error, system_error, reason};
        return fail(error, system_error);
    }

    [[nodiscard]] int replace_crypto(std::size_t peer_key_length,
        std::uint16_t encryption_field,
        Clock::time_point overall_deadline) noexcept
    {
        std::shared_ptr<CryptoSession> replacement;
        try {
            auto configuration = setup_.options.crypto_configuration();
            configuration.key_length = peer_key_length;
            configuration.shared_handshake_key = setup_.shared_handshake_key;
            replacement = std::make_shared<CryptoSession>(configuration);
        } catch (const std::bad_alloc&) {
            return fail_connect(socket_, SRT_ENOBUF, 0);
        } catch (...) {
            return fail_connect(socket_, SRT_ESYSOBJ, 0);
        }
        if (replacement->start_initiator() != Error::none) {
            return fail_connect(socket_, SRT_ESECFAIL, 0,
                crypto_rejection_reason(*replacement, SRT_REJ_BADSECRET));
        }
        KeyMaterialBuffer request;
        const auto material = replacement->pending_key_material();
        std::copy(material.begin(), material.end(), request.bytes.begin());
        request.size = material.size();
        const CallerHandshakeEventResult result = dispatch({
            .kind = CallerHandshakeEventKind::key_material,
            .key_material = request,
            .not_after = overall_deadline,
            .encryption_field = encryption_field,
            .has_not_after = true,
        });
        if (result.error != Error::none) {
            return fail_connect(socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
        }
        if (result.outcome != CallerHandshakeEventOutcome::running) {
            return fail_event(result);
        }
        setup_.crypto = std::move(replacement);
        setup_.crypto_key_length = peer_key_length;
        std::lock_guard lock(socket_.mutex);
        socket_.crypto = setup_.crypto;
        return 0;
    }

    SocketRecord& socket_;
    IpEndpoint peer_ {};
    CallerSetup& setup_;
    std::shared_ptr<DatagramInbox> inbox_;
    Clock::time_point origin_ {};
    bool admitted_peer_released_ = false;
    CallerHandshakeEventDriver driver_;
    bool defer_peer_rejection_ = false;
    static constexpr unsigned maximum_unverified_responses = 4;
    unsigned unverified_responses_ = 0;
    Acp1CallerTranscript acp1_caller_transcript_ {};
    std::optional<CallerPeerRejection> peer_rejection_;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::shared_ptr<hybrid::StartupSession> startup_;
#endif
};

// Serial, affinity-bound owner for one asynchronous HSv5 Caller handshake.
// Source readiness, protocol mutation, crypto policy, transport publication,
// callback ordering, and teardown all execute as one actor. Arbitrary
// application callback code leaves the shared shard only after the terminal
// transition. A genuine HSv4 discovery response terminates the actor with the
// public Version rejection; no downgrade state machine is entered.
class AsyncCallerHandshakeActor final
    : public ConnectHandshakeOperation
    , public std::enable_shared_from_this<AsyncCallerHandshakeActor> {
public:
    AsyncCallerHandshakeActor(std::shared_ptr<RuntimeScheduler> scheduler,
        std::shared_ptr<SocketRecord> socket, IpEndpoint peer,
        IpEndpoint callback_peer, CallerSetup setup,
        Clock::time_point connect_start) noexcept
        : scheduler_(std::move(scheduler))
        , socket_(std::move(socket))
        , peer_(peer)
        , callback_peer_(callback_peer)
        , setup_(std::move(setup))
        , rejection_completion_(connect_start)
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        peer_connect_start_ = connect_start;
        peer_mode_ = setup_.options.peer_authentication_required();
        if (peer_mode_)
            peer_executor_ = acquire_runtime_work_executor();
#endif
    }

    [[nodiscard]] CallerHandshakeDispatchStatus start() noexcept
    {
        std::shared_ptr<AsyncCallerHandshakeActor> owner;
        try {
            owner = shared_from_this();
        } catch (...) {
            return CallerHandshakeDispatchStatus::allocation_failed;
        }
        {
            std::lock_guard lock(state_mutex_);
            if (scheduled_ || completed_ || finishing_) {
                return CallerHandshakeDispatchStatus::invalid;
            }
            pending_ = true;
            scheduled_ = true;
        }
        // start() is called under the socket mutex, before scheduler admission.
        // Reserve an actual worker now: accepted callbacks must never queue or
        // fall back to running application code on a protocol shard.
        if (socket_->connect_callback != nullptr
            && !socket_->public_options.receive_synchronous) {
            const auto executor = acquire_connect_callback_executor();
            if (executor == nullptr
                || !executor->submit({
                    .function =
                        [](void* context, int) noexcept {
                            static_cast<AsyncCallerHandshakeActor*>(context)
                                ->await_callback();
                        },
                    .context = owner,
                })) {
                std::lock_guard lock(state_mutex_);
                pending_ = false;
                scheduled_ = false;
                completed_ = true;
                return CallerHandshakeDispatchStatus::full;
            }
            callback_reserved_ = true;
        }
        const RuntimeScheduler::SubmitStatus submitted =
            submit(std::move(owner));
        if (submitted == RuntimeScheduler::SubmitStatus::accepted) {
            return CallerHandshakeDispatchStatus::completed;
        }
        {
            std::lock_guard lock(state_mutex_);
            pending_ = false;
            scheduled_ = false;
            completed_ = true;
        }
        completed_signal_.notify_all();
        return connect_submission_status(submitted);
    }

    void close() noexcept override
    {
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            close_requested_ = true;
        }
        request_run();
    }

    void wait() noexcept override
    {
        std::unique_lock lock(state_mutex_);
        completed_signal_.wait(lock, [this] {
            return completed_;
        });
    }

    void wait_callback() noexcept override
    {
        std::unique_lock lock(state_mutex_);
        if (callback_thread_ != std::this_thread::get_id()) {
            completed_signal_.wait(lock, [this] {
                return callback_thread_ == std::thread::id {};
            });
        }
    }

    [[nodiscard]] bool callback_running() const noexcept override
    {
        std::lock_guard lock(state_mutex_);
        return callback_thread_ != std::thread::id {};
    }

    [[nodiscard]] bool running_on_current_thread() const noexcept override
    {
        std::lock_guard lock(state_mutex_);
        const std::thread::id current = std::this_thread::get_id();
        return active_thread_ == current || callback_thread_ == current;
    }

private:
    RuntimeScheduler::SubmitStatus submit(
        std::shared_ptr<AsyncCallerHandshakeActor> owner) noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_mode_) {
            const auto status = peer_executor_
                ? peer_executor_->submit(
                      {.function = run_task, .context = std::move(owner)})
                : RuntimeWorkExecutor::SubmitStatus::stopped;
            if (status == RuntimeWorkExecutor::SubmitStatus::accepted)
                return RuntimeScheduler::SubmitStatus::accepted;
            return status == RuntimeWorkExecutor::SubmitStatus::full
                ? RuntimeScheduler::SubmitStatus::full
                : RuntimeScheduler::SubmitStatus::stopped;
        }
#endif
        return scheduler_->submit(setup_.configuration.local_socket_id,
            {.function = run_task, .context = std::move(owner)});
    }

    static void run_task(void* context) noexcept
    {
        static_cast<AsyncCallerHandshakeActor*>(context)->run();
    }

    static void source_ready(void* context) noexcept
    {
        static_cast<AsyncCallerHandshakeActor*>(context)->request_run();
    }

    [[nodiscard]] CallerHandshakeEventResult dispatch(
        const CallerHandshakeEvent& event) noexcept
    {
        return establishment_->dispatch(event);
    }

    [[nodiscard]] CallerHandshakeDispatchStatus arm_retry(
        const CallerHandshakeEventResult& result) noexcept
    {
        if (!result.arm_retry_timer) {
            return CallerHandshakeDispatchStatus::completed;
        }
        return source_->arm_retry(result.retry_timeout_milliseconds);
    }

    void request_run() noexcept
    {
        std::shared_ptr<AsyncCallerHandshakeActor> owner;
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            pending_ = true;
            if (scheduled_) {
                return;
            }
            scheduled_ = true;
        }
        try {
            owner = shared_from_this();
        } catch (...) {
            handle_submission_failure(
                CallerHandshakeDispatchStatus::allocation_failed);
            return;
        }
        const RuntimeScheduler::SubmitStatus submitted =
            submit(std::move(owner));
        if (submitted != RuntimeScheduler::SubmitStatus::accepted) {
            handle_submission_failure(connect_submission_status(submitted));
        }
    }

    void handle_submission_failure(
        CallerHandshakeDispatchStatus status) noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            pending_ = false;
            scheduled_ = false;
            active_thread_ = std::this_thread::get_id();
        }
        finish_dispatch_failure(status);
        std::lock_guard lock(state_mutex_);
        active_thread_ = {};
    }

    void run() noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            active_thread_ = std::this_thread::get_id();
        }
        for (;;) {
            bool close_requested = false;
            {
                std::lock_guard lock(state_mutex_);
                pending_ = false;
                close_requested = close_requested_;
            }
            if (close_requested) {
                if (establishment_.has_value()) {
                    (void)dispatch({.kind = CallerHandshakeEventKind::close});
                }
                finish(fail_connect(*socket_, SRT_ESCLOSED, 0));
            } else if (!initialized_) {
                initialize();
            } else {
                drain_events();
            }

            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                scheduled_ = false;
                active_thread_ = {};
                return;
            }
            if (!pending_) {
                scheduled_ = false;
                active_thread_ = {};
                return;
            }
        }
    }

    void initialize() noexcept
    {
        if (socket_was_closed(*socket_)) {
            finish(fail(SRT_ESCLOSED));
            return;
        }
        inbox_ = create_setup_inbox();
        if (inbox_ == nullptr) {
            finish(fail_connect(*socket_, SRT_ENOBUF, 0));
            return;
        }
        if (!setup_.channel->register_setup_inbox(
                setup_.configuration.local_socket_id, peer_, inbox_
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                ,
                0U, setup_.live_ag1.has_value()
#endif
                    )) {
            finish(fail_connect(*socket_, SRT_ECONNSETUP, 0));
            return;
        }
        route_registered_ = true;
        if (!setup_.channel->start()) {
            finish(fail_connect(*socket_, SRT_ETHREAD, 0));
            return;
        }

        const auto connection_start = Clock::now();
        origin_ = socket_timestamp_origin(*socket_, connection_start);
        overall_deadline_ = connection_start
            + std::chrono::milliseconds {setup_.timeout_milliseconds};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_mode_)
            overall_deadline_ = peer_connect_start_
                + std::chrono::milliseconds {setup_.timeout_milliseconds};
#endif
        send_context_ = {
            .channel = setup_.channel.get(),
            .peer = peer_,
            .origin = origin_,
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
            .conclusions = setup_.configuration.require_multicast_source
                ? &setup_.conclusions
                : nullptr,
#endif
        };
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_mode_) {
            try {
                peer_handshake_ = std::make_unique<PeerAuthenticationHandshake>(
                    setup_.configuration, setup_.options,
                    default_crypto_provider(), origin_,
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                    setup_.live_ag1 ? std::optional {setup_.live_ag1->binding}
                                    : std::nullopt,
                    setup_.live_ag1 && setup_.live_ag1->create
                        ? peer_authentication::Admission::Ag1Mode::live_create
                        : setup_.live_ag1
                        ? peer_authentication::Admission::Ag1Mode::live_join
                        : peer_authentication::Admission::Ag1Mode::
                              proof_only_join,
#else
                    std::nullopt,
                    peer_authentication::Admission::Ag1Mode::proof_only_join,
#endif
                    setup_.group_bound_peer_auth, false);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                if (!setup_.live_ag1)
#endif
                    peer_early_data_.reserve(64);
            } catch (...) {
                finish(fail_connect(*socket_, SRT_ENOBUF));
                return;
            }
        } else
#endif
            establishment_.emplace(*socket_, peer_, setup_, inbox_, origin_,
                send_caller_handshake_action, &send_context_, true);
        try {
            source_ = std::make_shared<CallerHandshakeEventSource>(
                *scheduler_, setup_.configuration.local_socket_id, inbox_);
        } catch (...) {
            finish(fail_connect(*socket_, SRT_ENOBUF, 0));
            return;
        }
        if (!source_->set_event_ready_handler(
                source_ready, shared_from_this())) {
            finish(fail_connect(*socket_, SRT_ECONNSETUP, 0));
            return;
        }
        const CallerHandshakeDispatchStatus started =
            source_->start(overall_deadline_);
        if (started != CallerHandshakeDispatchStatus::completed) {
            finish_dispatch_failure(started);
            return;
        }
        initialized_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_mode_) {
            const auto result =
                peer_handshake_->start(Clock::now(), overall_deadline_);
            setup_.options.clear_peer_authentication();
            (void)setup_.options.set_passphrase({});
            (void)handle_peer_result(result);
            return;
        }
#endif

        const CallerHandshakeEventResult result = dispatch({
            .kind = CallerHandshakeEventKind::start,
            .not_after = overall_deadline_,
            .has_not_after = true,
        });
        const CallerHandshakeDispatchStatus armed = arm_retry(result);
        if (armed != CallerHandshakeDispatchStatus::completed) {
            finish_dispatch_failure(armed);
            return;
        }
        if (result.outcome != CallerHandshakeEventOutcome::running) {
            finish_event(result);
        }
    }

    void drain_events() noexcept
    {
        CallerHandshakeSourceEvent event;
        while (source_ != nullptr && source_->try_pop(event)) {
            if (!process_event(event)) {
                return;
            }
        }
    }

    [[nodiscard]] bool process_event(
        const CallerHandshakeSourceEvent& event) noexcept
    {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_mode_) {
            switch (event.kind) {
            case CallerHandshakeSourceEventKind::failure:
                finish_dispatch_failure(event.failure);
                return false;
            case CallerHandshakeSourceEventKind::closed:
                finish(fail_connect(*socket_, SRT_ESCLOSED));
                return false;
            case CallerHandshakeSourceEventKind::overall_timeout:
                finish(fail_connect(*socket_, SRT_ENOSERVER));
                return false;
            case CallerHandshakeSourceEventKind::retry_timer:
                return handle_peer_result(peer_handshake_->retry(Clock::now()));
            case CallerHandshakeSourceEventKind::inbox_ready:
                return process_inbox();
            case CallerHandshakeSourceEventKind::completion_timer:
                complete_peer_rejection();
                return false;
            }
        }
#endif
        switch (event.kind) {
        case CallerHandshakeSourceEventKind::failure:
            finish_dispatch_failure(event.failure);
            return false;
        case CallerHandshakeSourceEventKind::closed:
            (void)dispatch({.kind = CallerHandshakeEventKind::close});
            establishment_->abort_startup();
            finish(fail_connect(*socket_, SRT_ESCLOSED, 0));
            return false;
        case CallerHandshakeSourceEventKind::overall_timeout:
            (void)dispatch({.kind = CallerHandshakeEventKind::overall_timeout});
            establishment_->abort_startup();
            finish(fail_connect(*socket_, SRT_ENOSERVER, 0));
            return false;
        case CallerHandshakeSourceEventKind::completion_timer:
            complete_peer_rejection();
            return false;
        case CallerHandshakeSourceEventKind::retry_timer: {
            if (startup_pending_) {
                const auto status = establishment_->poll_startup();
                if (status != 1) {
                    finish(status);
                    return false;
                }
                if (source_->arm_retry(2)
                    != CallerHandshakeDispatchStatus::completed) {
                    finish_dispatch_failure(
                        CallerHandshakeDispatchStatus::full);
                    return false;
                }
                return true;
            }
            const CallerHandshakeEventResult result = dispatch({
                .kind = CallerHandshakeEventKind::retry_timer,
                .not_after = overall_deadline_,
                .has_not_after = true,
            });
            const CallerHandshakeDispatchStatus armed = arm_retry(result);
            if (armed != CallerHandshakeDispatchStatus::completed) {
                finish_dispatch_failure(armed);
                return false;
            }
            if (result.outcome != CallerHandshakeEventOutcome::running) {
                finish_event(result);
                return false;
            }
            return true;
        }
        case CallerHandshakeSourceEventKind::inbox_ready:
            if (startup_pending_) {
                HandshakeInboxAcknowledgement ack;
                ack.arm(source_);
                DatagramEnvelope ignored;
                for (unsigned i = 0; i < 8; ++i)
                    if (inbox_->pop_for(ignored, std::chrono::milliseconds {0})
                        != InboxPopStatus::received)
                        break;
                return true;
            }
            return process_inbox();
        }
        finish(fail_connect(*socket_, SRT_ECONNSETUP, 0));
        return false;
    }

    [[nodiscard]] bool process_inbox() noexcept
    {
        HandshakeInboxAcknowledgement acknowledgement;
        acknowledgement.arm(source_);
        DatagramEnvelope envelope;
        const InboxPopStatus received =
            inbox_->pop_for(envelope, std::chrono::milliseconds {0});
        if (received == InboxPopStatus::timeout) {
            return true;
        }
        if (received == InboxPopStatus::closed) {
            source_->close();
            if (establishment_)
                (void)dispatch({.kind = CallerHandshakeEventKind::close});
            finish(fail_connect(*socket_, SRT_ESCLOSED, 0));
            return false;
        }
        if (!same_endpoint(envelope.peer, peer_)) {
            return true;
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_mode_) {
            const auto bytes = std::span {envelope.bytes}.first(envelope.size);
            const auto packet = decode_packet(bytes);
            if (packet && packet.packet.kind == PacketKind::data) {
                if (
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                    !setup_.live_ag1 &&
#endif
                    packet.packet.data.destination_socket_id
                        == setup_.configuration.local_socket_id
                    && peer_early_data_.size() < 64)
                    peer_early_data_.push_back(envelope);
                return true;
            }
            const auto arrival_microseconds = microseconds_since(origin_);
            const auto result = peer_handshake_->receive(bytes, Clock::now());
            // Capture transport metadata only from the authenticated response
            // that caused us to emit our confirmation.
            if (result.size != 0) {
                const auto sent =
                    decode_handshake_datagram(result.outgoing[0].view());
                if (sent
                    && sent.message.packet.request
                        == HandshakeRequest::agreement) {
                    const auto response = decode_handshake_datagram(bytes);
                    if (response) {
                        peer_response_ = response.message;
                        peer_timestamp_ = response.control.timestamp;
                        peer_arrival_microseconds_ = arrival_microseconds;
                    }
                }
            }
            return handle_peer_result(result);
        }
#endif
        const auto decoded = decode_handshake_datagram(
            std::span {envelope.bytes}.first(envelope.size));
        if (!decoded) {
            return true;
        }

        if (establishment_->validate_peer_protocol(decoded.message)
            == SRT_ERROR) {
            finish_peer_policy_failure();
            return false;
        }
        const int crypto_policy = establishment_->apply_crypto_policy(
            decoded.message, overall_deadline_);
        if (crypto_policy == SRT_ERROR) {
            finish_peer_policy_failure();
            return false;
        }
        if (crypto_policy == 1) {
            return true;
        }

        const CallerHandshakeEventResult result = dispatch({
            .kind = CallerHandshakeEventKind::inbox_ready,
            .message = decoded.message,
            .not_after = overall_deadline_,
            .has_not_after = true,
        });
        const CallerHandshakeDispatchStatus armed = arm_retry(result);
        if (armed != CallerHandshakeDispatchStatus::completed) {
            finish_dispatch_failure(armed);
            return false;
        }
        if (result.outcome == CallerHandshakeEventOutcome::connected) {
            const int published = establishment_->publish_connection(
                decoded.message, decoded.control.timestamp,
                std::span {envelope.bytes}.first(envelope.size),
                overall_deadline_);
            if (published == 1) {
                startup_pending_ = true;
                if (source_->arm_retry(2)
                    != CallerHandshakeDispatchStatus::completed)
                    finish_dispatch_failure(
                        CallerHandshakeDispatchStatus::full);
                return false;
            }
            if (published == SRT_ERROR) {
                finish_peer_policy_failure();
            } else {
                finish(0);
            }
            return false;
        }
        if (result.outcome != CallerHandshakeEventOutcome::running) {
            finish_event(result);
            return false;
        }
        return true;
    }

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool handle_peer_result(
        const PeerAuthenticationHandshake::Result& result) noexcept
    {
        if (result.failed) {
            // A listener's own reason (stream refused, application code) is
            // reported as the legacy handshake reports it. UNSECURE, and any
            // local proof failure, stay a security failure.
            const bool peer_reason = result.rejection_reason >= 0
                && result.rejection_reason != SRT_REJ_UNSECURE;
            finish(Clock::now() >= overall_deadline_
                    ? fail_connect(*socket_, SRT_ENOSERVER)
                    : peer_reason ? fail_connect(*socket_, SRT_ECONNREJ, 0,
                                        result.rejection_reason)
                                  : fail_connect(*socket_, SRT_ESECFAIL, 0,
                                        SRT_REJ_UNSECURE));
            return false;
        }
        for (std::size_t i = 0; i < result.size; ++i) {
            const auto sent =
                setup_.channel->send_datagram(result.outgoing[i].view(), peer_);
            if (!sent) {
                finish(
                    fail_connect(*socket_, SRT_ESOCKFAIL, sent.system_error));
                return false;
            }
        }
        if (result.ready) {
            finish(publish_peer_connection());
            return false;
        }
        if (result.size != 0) {
            const auto status =
                source_->arm_retry(setup_.configuration.timeout_milliseconds);
            if (status != CallerHandshakeDispatchStatus::completed) {
                finish_dispatch_failure(status);
                return false;
            }
        }
        return true;
    }

    int publish_peer_connection() noexcept
    {
        const auto now = Clock::now();
        const auto* protocol = peer_handshake_->transport(now);
        const auto key = peer_handshake_->peer_public_key(now);
        const auto agreed_flags = peer_handshake_->agreed_flags(now);
        const bool is_ag1 =
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            setup_.live_ag1.has_value();
#else
            false;
#endif
        bool policy_ok = false;
        SRTSOCKET group_id = SRT_INVALID_SOCK;
        std::uint64_t group_generation = 0;
        std::uint64_t member_generation = 0;
        SRTSOCKET member_handle = SRT_INVALID_SOCK;
        {
            std::lock_guard lock(socket_->mutex);
            if (socket_->state != SRTS_CONNECTING)
                return fail(SRT_ESCLOSED);
            policy_ok = verify_peer_publication_policy(socket_->native_options,
                key, agreed_flags, false, is_ag1, setup_.group_bound_peer_auth);
            group_id = socket_->group_id;
            group_generation = socket_->group_generation;
            member_generation = socket_->member_generation;
            member_handle = static_cast<SRTSOCKET>(socket_->protocol_socket_id);
        }
        if (!protocol || !peer_response_.has_peer_authentication || !policy_ok)
            return fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
        if (setup_.group_bound_peer_auth) {
            if (!protocol->has_peer_group_membership()
                || !GroupRegistry::instance().set_peer_group(group_id,
                    group_generation, member_handle, member_generation,
                    static_cast<SRTSOCKET>(
                        protocol->peer_group_membership().group_id))) {
                return fail_connect(*socket_, SRT_ECONNREJ, 0, SRT_REJ_GROUP);
            }
        }
        std::array<std::byte, 64> authenticated_peer {};
        std::copy(key.begin(), key.end(), authenticated_peer.begin());
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        std::optional<ConnectionRuntime::LiveAg1> live_runtime;
        std::optional<peer_authentication::Ag1CreateIds> live_ids;
        if (setup_.live_ag1) {
            const auto proof = peer_handshake_->prepared_proof(now);
            if (!proof)
                return fail_connect(
                    *socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
            live_ids = proof->ids;
            auto end_state = ag1::make_live_end_state();
            if (!end_state)
                return fail_connect(*socket_, SRT_ENOBUF);
            live_runtime.emplace(ConnectionRuntime::LiveAg1 {
                .member = {},
                .initial_request = proof->initial_request,
                .km_expiry = proof->expiry,
                .end = std::move(end_state),
            });
        }
#endif
        auto crypto = peer_handshake_->release_crypto(now);
        if (!crypto)
            return fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
        {
            std::lock_guard lock(socket_->mutex);
            if (socket_->state != SRTS_CONNECTING)
                return fail(SRT_ESCLOSED);
            socket_->crypto = std::move(crypto);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            if (live_runtime)
                socket_->live_ag1_end = live_runtime->end;
#endif
            socket_->receiver_key_state = CryptoState::secured;
            // A connected socket never signs or derives from passphrase again.
            socket_->native_options.forget_peer_authentication_key();
            socket_->native_options.forget_passphrase();
            setup_.options.forget_peer_authentication_key();
            setup_.options.forget_passphrase();
            socket_->authenticated_peer = authenticated_peer;
            socket_->has_authenticated_peer = true;
            socket_->peer_connection_initial_sequence =
                protocol->peer_initial_sequence().value();
        }
        if (!finish_connect(*socket_, SRTS_CONNECTING, peer_,
                peer_handshake_->peer_socket_id(),
                peer_response_.packet.maximum_transmission_unit, *protocol))
            return fail_connect(*socket_, SRT_ECONNSETUP);
        GroupBoundRuntimeConfig group_bound_cfg {};
        if (setup_.group_bound_peer_auth) {
            group_bound_cfg.enabled = true;
            group_bound_cfg.caller = true;
            group_bound_cfg.commit_timeout_milliseconds =
                setup_.group_commit_timeout_milliseconds;
            group_bound_cfg.member_id = member_handle;
            group_bound_cfg.member_generation = member_generation;
        }
        if (attach_runtime(*socket_, setup_.channel, origin_,
                peer_arrival_microseconds_, peer_timestamp_, nullptr, 0U,
                inbox_, {}, protocol->standby_rtt_identity(), true, nullptr,
                std::move(group_bound_cfg)
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                    ,
                std::move(live_runtime)
#endif
                    )
            == SRT_ERROR)
            return fail_connect(*socket_,
                static_cast<SRT_ERRNO>(last_error().code),
                last_error().system_error);
        if (setup_.group_bound_peer_auth) {
            confirm_peer_group(*socket_);
            GroupRegistry::instance().record_caller_group_peer_key(
                group_id, group_generation, authenticated_peer);
        }
        std::shared_ptr<ConnectionRuntime> runtime;
        {
            std::lock_guard lock(socket_->mutex);
            runtime = socket_->runtime;
        }
        if (!runtime)
            return fail_connect(*socket_, SRT_ESCLOSED);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (setup_.live_ag1) {
            {
                std::lock_guard lock(socket_->mutex);
                if (socket_->state != SRTS_CONNECTING)
                    return fail(SRT_ESCLOSED);
                socket_->live_ag1_caller_ids = live_ids;
            }
            publish_connected_state(*socket_, SRTS_CONNECTED);
            return 0;
        }
#endif
        for (const auto& envelope : peer_early_data_) {
            const auto packet =
                decode_packet(std::span {envelope.bytes}.first(envelope.size));
            if (packet)
                runtime->process_packet(packet.packet, envelope.peer);
        }
        publish_connected_state(*socket_, SRTS_CONNECTED);
        return 0;
    }
#endif

    void finish_dispatch_failure(CallerHandshakeDispatchStatus status) noexcept
    {
        if (establishment_.has_value()) {
            finish(establishment_->fail_dispatch(status));
            return;
        }
        finish(fail_connect(*socket_,
            status == CallerHandshakeDispatchStatus::full
                    || status
                        == CallerHandshakeDispatchStatus::allocation_failed
                ? SRT_ENOBUF
                : SRT_ETHREAD,
            0));
    }

    void finish_event(const CallerHandshakeEventResult& result) noexcept
    {
        if (result.outcome == CallerHandshakeEventOutcome::rejected) {
            establishment_->release_admitted_peer();
            defer_peer_rejection({SRT_ECONNREJ, 0, result.rejection_reason});
            return;
        }
        finish(establishment_->fail_event(result));
    }

    void finish_peer_policy_failure() noexcept
    {
        if (const auto rejection = establishment_->take_peer_rejection()) {
            defer_peer_rejection(*rejection);
        } else {
            finish(SRT_ERROR);
        }
    }

    void defer_peer_rejection(CallerPeerRejection rejection) noexcept
    {
        rejection_completion_.record(rejection);
        complete_peer_rejection();
    }

    void complete_peer_rejection() noexcept
    {
        if (const auto rejection =
                rejection_completion_.take_if_due(Clock::now())) {
            finish(fail_connect(*socket_, rejection->error,
                rejection->system_error, rejection->reason));
            return;
        }
        if (!rejection_completion_.pending())
            return;
        const auto armed =
            source_->arm_completion_at(rejection_completion_.deadline());
        if (armed != CallerHandshakeDispatchStatus::completed) {
            finish_dispatch_failure(armed);
        }
    }

    void finish(int result) noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            finishing_ = true;
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (peer_handshake_)
            peer_handshake_->abort();
        if (peer_mode_ && result != 0) {
            std::shared_ptr<ConnectionRuntime> abandoned_runtime;
            {
                std::lock_guard lock(socket_->mutex);
                abandoned_runtime = std::move(socket_->runtime);
                socket_->crypto.reset();
                socket_->has_authenticated_peer = false;
                socket_->authenticated_peer = {};
            }
            if (abandoned_runtime)
                abandoned_runtime->close();
        }
        setup_.options.clear_peer_authentication();
        if (peer_mode_)
            (void)setup_.options.set_passphrase({});
        peer_early_data_.clear();
#endif
        rejection_completion_.cancel();
        const int error_code = result == 0 ? SRT_SUCCESS : last_error().code;
        if (result != 0 && establishment_)
            establishment_->abort_startup();
        if (source_ != nullptr) {
            source_->clear_event_ready_handler();
            source_->stop();
            source_.reset();
        }
        if (inbox_ != nullptr) {
            inbox_->close();
        }
        if (route_registered_) {
            setup_.channel->unregister_setup_inbox(
                setup_.configuration.local_socket_id, inbox_);
            route_registered_ = false;
        }
        if (callback_reserved_) {
            {
                std::lock_guard lock(state_mutex_);
                callback_error_ = error_code;
                callback_ready_ = true;
            }
            completed_signal_.notify_all();
            return;
        }
        run_callback(error_code);
    }

    void await_callback() noexcept
    {
        std::unique_lock lock(state_mutex_);
        completed_signal_.wait(lock, [this] {
            return callback_ready_ || completed_;
        });
        if (!callback_ready_)
            return; // Scheduler admission failed; no callback was promised.
        const int error = callback_error_;
        lock.unlock();
        run_callback(error);
    }

    void run_callback(int error_code) noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            callback_thread_ = std::this_thread::get_id();
        }
        const auto handle = socket_->protocol_socket_id;
        if (callback_reserved_) {
            invoke_connect_callback(socket_, callback_peer_, error_code);
        } else if (error_code != SRT_SUCCESS && error_code != SRT_ESCLOSED) {
            std::shared_ptr<ConnectionBreakCallback> deferred;
            {
                std::lock_guard lock(socket_->mutex);
                deferred = socket_->break_callback;
            }
            if (deferred != nullptr) {
                deferred->notify_with_error(error_code);
            }
        }
        {
            std::lock_guard lock(socket_->mutex);
            if (socket_->connect_worker.joinable()
                && socket_->connect_worker.get_id()
                    == std::this_thread::get_id()) {
                socket_->connect_worker.detach();
            }
            if (socket_->connect_handshake_operation.get() == this
                && !socket_->callback_retire_deferred) {
                socket_->connect_handshake_operation.reset();
            }
        }
        {
            std::lock_guard lock(state_mutex_);
            finishing_ = false;
            completed_ = true;
            callback_thread_ = {};
        }
        completed_signal_.notify_all();
        complete_callback_retirement(handle);
    }

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool peer_mode_ = false;
    Clock::time_point peer_connect_start_ {};
    std::shared_ptr<RuntimeWorkExecutor> peer_executor_;
    std::unique_ptr<PeerAuthenticationHandshake> peer_handshake_;
    std::vector<DatagramEnvelope> peer_early_data_;
    HandshakeMessage peer_response_ {};
    PacketTimestamp peer_timestamp_ {};
    // Pair M2's timestamp with its arrival, not final key confirmation.
    std::uint64_t peer_arrival_microseconds_ = 0;
#endif
    std::shared_ptr<RuntimeScheduler> scheduler_;
    std::shared_ptr<SocketRecord> socket_;
    IpEndpoint peer_ {};
    IpEndpoint callback_peer_ {};
    CallerSetup setup_;
    CallerRejectionCompletion rejection_completion_;
    std::shared_ptr<DatagramInbox> inbox_;
    std::shared_ptr<CallerHandshakeEventSource> source_;
    std::optional<CallerHsv5Establishment> establishment_;
    CallerHandshakeSendContext send_context_;
    Clock::time_point origin_ {};
    Clock::time_point overall_deadline_ {};
    mutable ::robotweax::srt::compat::lks::Mutex<> state_mutex_;
    ::robotweax::srt::compat::lks::ConditionVariable completed_signal_;
    std::thread::id active_thread_ {};
    std::thread::id callback_thread_ {};
    bool callback_reserved_ = false;
    bool callback_ready_ = false;
    int callback_error_ = SRT_SUCCESS;
    bool pending_ = false;
    bool scheduled_ = false;
    bool startup_pending_ = false;
    bool initialized_ = false;
    bool route_registered_ = false;
    bool close_requested_ = false;
    bool finishing_ = false;
    bool completed_ = false;
};

[[nodiscard]] int run_caller_handshake(
    const std::shared_ptr<SocketRecord>& socket, IpEndpoint peer,
    CallerSetup setup) noexcept
{
    const auto inbox = create_setup_inbox();
    if (inbox == nullptr) {
        return fail_connect(*socket, SRT_ENOBUF);
    }
    if (!setup.channel->register_setup_inbox(
            setup.configuration.local_socket_id,
            peer, inbox)) {
        return fail_connect(*socket, SRT_ECONNSETUP);
    }
    SetupRouteGuard setup_route{
        setup.channel,
        setup.configuration.local_socket_id,
        inbox,
    };
    if (!setup.channel->start()) {
        return fail_connect(*socket, SRT_ETHREAD);
    }

    const Clock::time_point connection_start = Clock::now();
    const Clock::time_point origin =
        socket_timestamp_origin(*socket, connection_start);
    const Clock::time_point overall_deadline = connection_start
        + std::chrono::milliseconds {setup.timeout_milliseconds};
    Clock::time_point retry_deadline = connection_start
        + std::chrono::milliseconds {retry_interval_milliseconds};
    CallerHandshakeSendContext send_context {
        .channel = setup.channel.get(),
        .peer = peer,
        .origin = origin,
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        .conclusions = setup.configuration.require_multicast_source
            ? &setup.conclusions
            : nullptr,
#endif
    };
    CallerHsv5Establishment establishment {*socket, peer, setup, inbox, origin,
        send_caller_handshake_action, &send_context};
    const auto arm_retry = [&retry_deadline](
                               const CallerHandshakeEventResult& result) {
        if (!result.arm_retry_timer) {
            return;
        }
        retry_deadline = Clock::now()
            + std::chrono::milliseconds {result.retry_timeout_milliseconds};
    };

    CallerHandshakeEventResult action_result = establishment.dispatch({
        .kind = CallerHandshakeEventKind::start,
        .not_after = overall_deadline,
        .has_not_after = true,
    });
    arm_retry(action_result);
    if (action_result.outcome != CallerHandshakeEventOutcome::running) {
        return establishment.fail_event(action_result);
    }

    for (;;) {
        if (socket_was_closed(*socket)) {
            (void)establishment.dispatch(
                {.kind = CallerHandshakeEventKind::close});
            return fail(SRT_ESCLOSED);
        }

        if (Clock::now() >= overall_deadline) {
            break;
        }
        if (Clock::now() >= retry_deadline) {
            action_result = establishment.dispatch({
                .kind = CallerHandshakeEventKind::retry_timer,
                .not_after = overall_deadline,
                .has_not_after = true,
            });
            arm_retry(action_result);
            if (action_result.outcome != CallerHandshakeEventOutcome::running) {
                return establishment.fail_event(action_result);
            }
        }

        DatagramEnvelope envelope;
        const InboxPopStatus received = inbox->pop_for(envelope,
            std::chrono::milliseconds {
                wait_duration(retry_deadline, overall_deadline)});
        if (received == InboxPopStatus::timeout) {
            continue;
        }
        if (received == InboxPopStatus::closed) {
            (void)establishment.dispatch(
                {.kind = CallerHandshakeEventKind::close});
            return fail_connect(*socket, SRT_ESCLOSED);
        }
        const auto decoded = decode_handshake_datagram(
            std::span{envelope.bytes}.first(
                envelope.size));
        if (!decoded
            || !same_endpoint(envelope.peer, peer)) {
            continue;
        }

        if (establishment.validate_peer_protocol(decoded.message)
            == SRT_ERROR) {
            return SRT_ERROR;
        }
        const int crypto_policy = establishment.apply_crypto_policy(
            decoded.message, overall_deadline);
        if (crypto_policy == SRT_ERROR) {
            return SRT_ERROR;
        }
        if (crypto_policy == 1) {
            continue;
        }
        action_result = establishment.dispatch({
            .kind = CallerHandshakeEventKind::inbox_ready,
            .message = decoded.message,
            .not_after = overall_deadline,
            .has_not_after = true,
        });
        arm_retry(action_result);
        if (action_result.outcome == CallerHandshakeEventOutcome::connected) {
            auto published = establishment.publish_connection(decoded.message,
                decoded.control.timestamp,
                std::span {envelope.bytes}.first(envelope.size),
                overall_deadline);
            while (published == 1) {
                if (socket_was_closed(*socket)) {
                    establishment.abort_startup();
                    return fail(SRT_ESCLOSED);
                }
                if (Clock::now() >= overall_deadline) {
                    establishment.abort_startup();
                    return fail_connect(*socket, SRT_ENOSERVER, 0);
                }
                const auto generation = ReadinessSignal::generation();
                published = establishment.poll_startup();
                if (published == 1)
                    ReadinessSignal::wait_until(generation,
                        std::min(overall_deadline,
                            Clock::now() + std::chrono::milliseconds {2}));
            }
            return published;
        }
        if (action_result.outcome != CallerHandshakeEventOutcome::running) {
            return establishment.fail_event(action_result);
        }
    }
    action_result = establishment.dispatch({
        .kind = CallerHandshakeEventKind::overall_timeout,
    });
    return establishment.fail_event(action_result);
}

class RendezvousHandshakeSession {
public:
    RendezvousHandshakeSession(std::shared_ptr<SocketRecord> socket,
        IpEndpoint peer, RendezvousSetup setup,
        std::shared_ptr<DatagramInbox> inbox) noexcept
        : socket_(std::move(socket))
        , peer_(peer)
        , setup_(std::move(setup))
        , inbox_(std::move(inbox))
        , machine_(setup_.configuration)
        , origin_(socket_timestamp_origin(*socket_, Clock::now()))
        , overall_deadline_(Clock::now()
              + std::chrono::milliseconds {setup_.timeout_milliseconds})
        , retry_deadline_(Clock::now()
              + std::chrono::milliseconds {retry_interval_milliseconds})
        , initial_crypto_(setup_.crypto)
        , configured_crypto_key_length_(setup_.crypto_key_length)
        , configured_option_key_length_(
              setup_.options.get(SocketOption::encryption_key_length).value)
        , configured_encryption_field_(setup_.configuration.encryption_field)
        , configured_extension_flags_(
              setup_.configuration.extension_parameters.flags)
    {
    }

    [[nodiscard]] Clock::time_point overall_deadline() const noexcept
    {
        return overall_deadline_;
    }

    [[nodiscard]] Clock::time_point retry_deadline() const noexcept
    {
        return retry_deadline_;
    }

    [[nodiscard]] std::optional<int> start() noexcept
    {
        const ActionResult result = apply_actions(*setup_.channel, peer_, 0U,
            machine_.start(), origin_, retry_deadline_);
        if (result.outcome == ActionOutcome::io_error) {
            return fail_connect(*socket_, SRT_ESOCKFAIL, result.system_error);
        }
        remember_replay(result);
        return std::nullopt;
    }

    [[nodiscard]] std::optional<int> timeout() noexcept
    {
        const ActionResult result = apply_actions(*setup_.channel, peer_,
            peer_socket_id_, machine_.timeout(), origin_, retry_deadline_);
        if (result.outcome == ActionOutcome::io_error) {
            return fail_connect(*socket_, SRT_ESOCKFAIL, result.system_error);
        }
        if (result.outcome == ActionOutcome::failed) {
            return fail_connect(*socket_, SRT_ENOSERVER, 0);
        }
        remember_replay(result);
        return std::nullopt;
    }

    [[nodiscard]] std::optional<int> receive(
        const DatagramEnvelope& envelope) noexcept
    {
        if (!same_endpoint(envelope.peer, peer_)) {
            return std::nullopt;
        }
        const auto wire_packet =
            decode_packet(std::span {envelope.bytes}.first(envelope.size));
        if (!wire_packet) {
            return std::nullopt;
        }
        if (wire_packet.packet.kind != PacketKind::control
            || wire_packet.packet.control.type != ControlType::handshake) {
            // ACP1 requires the Initiator's final handshake proof. Even a
            // correctly encrypted DATA packet or signed runtime control is
            // insufficient to publish a pending Responder.
            if (setup_.options.experimental_acp1())
                return std::nullopt;
            const std::uint32_t destination_socket_id =
                wire_packet.packet.kind == PacketKind::data
                ? wire_packet.packet.data.destination_socket_id
                : wire_packet.packet.control.destination_socket_id;
            if (destination_socket_id != setup_.configuration.local_socket_id
                || machine_.role() != RendezvousRole::responder
                || (machine_.state() != RendezvousState::initiated
                    && machine_.state() != RendezvousState::fine)) {
                return std::nullopt;
            }
            const ActionResult result =
                apply_actions(*setup_.channel, peer_, peer_socket_id_,
                    machine_.note_connected_packet(), origin_, retry_deadline_);
            if (result.outcome == ActionOutcome::connected) {
                return complete_connection(
                    peer_handshake_timestamp_, &wire_packet.packet);
            }
            if (result.outcome == ActionOutcome::io_error) {
                return fail_connect(
                    *socket_, SRT_ESOCKFAIL, result.system_error);
            }
            if (result.outcome == ActionOutcome::failed) {
                return fail_connect(*socket_, SRT_ECONNSETUP, 0);
            }
            return std::nullopt;
        }

        const auto decoded = decode_handshake_datagram(
            std::span {envelope.bytes}.first(envelope.size));
        if (!decoded) {
            return std::nullopt;
        }
        if (machine_.ignores_setup_message(decoded.message))
            return std::nullopt;

        const bool wire_rejection =
            static_cast<std::int32_t>(decoded.message.packet.request) >= 1'000;
        RendezvousRole event_role = machine_.role();
        if (!role_prepared_ && !wire_rejection) {
            const RendezvousRole resolved =
                resolve_rendezvous_role(setup_.configuration.local_cookie,
                    decoded.message.packet.syn_cookie);
            if (resolved != RendezvousRole::unresolved
                && setup_.crypto != nullptr) {
                const std::uint16_t advertised =
                    decoded.message.packet.encryption_field;
                const std::size_t peer_key_length = advertised == 0U
                    ? 0U
                    : key_length_for_encryption_field(advertised);
                if (advertised != 0U && peer_key_length == 0U) {
                    if (setup_.options.experimental_acp1()) {
                        const int status =
                            ignore_or_fail_authentication(SRT_REJ_BADSECRET);
                        return status == SRT_ERROR
                            ? std::optional<int> {SRT_ERROR}
                            : std::nullopt;
                    }
                    return fail_connect(
                        *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                }
                const std::size_t selected_key_length =
                    resolved == RendezvousRole::initiator
                        && peer_key_length != 0U
                    ? peer_key_length
                    : configured_crypto_key_length_;
                if (install_crypto(selected_key_length,
                        resolved == RendezvousRole::initiator)
                    == SRT_ERROR) {
                    return SRT_ERROR;
                }
                if (resolved == RendezvousRole::initiator) {
                    KeyMaterialBuffer request;
                    const auto material = setup_.crypto->pending_key_material();
                    std::copy(material.begin(), material.end(),
                        request.bytes.begin());
                    request.size = material.size();
                    if (machine_.set_key_material_request(request,
                            encryption_field_for_key_length(
                                selected_key_length))
                        != Error::none) {
                        return fail_connect(
                            *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                    }
                } else {
                    const KeyMaterialBuffer empty_request;
                    if (machine_.set_key_material_request(empty_request,
                            encryption_field_for_key_length(
                                selected_key_length))
                        != Error::none) {
                        return fail_connect(
                            *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                    }
                }
            }
            role_prepared_ = resolved != RendezvousRole::unresolved;
            event_role = resolved;
        }

        const bool handshake_request = decoded.message.has_handshake_extension
            && decoded.message.extension_type
                == HandshakeExtensionType::handshake_request;
        const bool handshake_response = decoded.message.has_handshake_extension
            && decoded.message.extension_type
                == HandshakeExtensionType::handshake_response;
        if (!wire_rejection) {
            const int auth_status =
                prepare_authentication(decoded.message, event_role);
            if (auth_status == SRT_ERROR)
                return SRT_ERROR;
            if (auth_status > 0) {
                rollback_unprepared_role();
                return std::nullopt;
            }
        }
        if (!setup_.options.experimental_acp1()
            || decoded.message.packet.request != HandshakeRequest::agreement) {
            peer_maximum_segment_size_ =
                decoded.message.packet.maximum_transmission_unit;
            peer_handshake_timestamp_ = decoded.control.timestamp;
            peer_handshake_arrival_ = microseconds_since(origin_);
            peer_socket_id_ = decoded.message.packet.socket_id;
        }
        if (event_role == RendezvousRole::responder && handshake_request) {
            const bool valid_key_material_request =
                decoded.message.has_key_material_extension
                && decoded.message.key_material_extension_type
                    == HandshakeExtensionType::key_material_request;
            if (setup_.crypto == nullptr) {
                if (valid_key_material_request) {
                    if (setup_.enforced_encryption) {
                        return fail_connect(
                            *socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
                    }
                    if (set_key_material_failure(CryptoState::no_secret)
                        == SRT_ERROR) {
                        return SRT_ERROR;
                    }
                } else if (decoded.message.has_key_material_extension) {
                    return fail_connect(
                        *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                }
            } else if (!valid_key_material_request) {
                if (setup_.enforced_encryption
                    || !setup_.crypto->allows_plaintext_fallback()) {
                    return fail_connect(
                        *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                }
                if (keep_encrypting(CryptoState::no_secret) == SRT_ERROR) {
                    return SRT_ERROR;
                }
            } else {
                const auto material =
                    decode_key_material(decoded.message.key_material.view());
                const bool invalid_material = !material
                    || material.key_material.key_length
                        != setup_.crypto_key_length;
                const Error accepted = invalid_material
                    ? Error::invalid_key_material
                    : setup_.crypto->accept_key_material(
                          decoded.message.key_material.view(), true);
                if (accepted != Error::none) {
                    if (!setup_.enforced_encryption
                        && setup_.crypto->allows_plaintext_fallback()) {
                        const CryptoState reported = invalid_material
                            ? CryptoState::bad_crypto_mode
                            : setup_.crypto->receiver_state();
                        if (set_key_material_failure(reported) == SRT_ERROR
                            || keep_encrypting(reported) == SRT_ERROR) {
                            return SRT_ERROR;
                        }
                    } else {
                        return fail_connect(*socket_, SRT_ESECFAIL, 0,
                            crypto_rejection_reason(
                                *setup_.crypto, SRT_REJ_BADSECRET));
                    }
                }
            }
        }
        if (event_role == RendezvousRole::initiator && handshake_response) {
            const bool valid_key_material_response =
                decoded.message.has_key_material_extension
                && decoded.message.key_material_extension_type
                    == HandshakeExtensionType::key_material_response;
            if (setup_.crypto != nullptr) {
                const Error acknowledged = valid_key_material_response
                    ? setup_.crypto->acknowledge_key_material(
                          decoded.message.key_material.view(), true)
                    : Error::invalid_key_material;
                if (acknowledged != Error::none) {
                    if (setup_.enforced_encryption
                        || !setup_.crypto->allows_plaintext_fallback()) {
                        return fail_connect(*socket_, SRT_ESECFAIL, 0,
                            crypto_rejection_reason(
                                *setup_.crypto, SRT_REJ_BADSECRET));
                    }
                    if (keep_encrypting(setup_.crypto->sender_state())
                        == SRT_ERROR) {
                        return SRT_ERROR;
                    }
                }
            } else if (decoded.message.has_key_material_extension
                && setup_.enforced_encryption) {
                return fail_connect(
                    *socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
            }
        }

        const ActionResult result =
            apply_actions(*setup_.channel, peer_, peer_socket_id_,
                machine_.receive(decoded.message), origin_, retry_deadline_);
        remember_replay(result);
        switch (result.outcome) {
        case ActionOutcome::connected:
            return complete_connection(peer_handshake_timestamp_, nullptr);
        case ActionOutcome::rejected:
            return fail_connect(
                *socket_, SRT_ECONNREJ, 0, result.rejection_reason);
        case ActionOutcome::failed:
            return fail_connect(*socket_, SRT_ECONNSETUP, 0);
        case ActionOutcome::io_error:
            return fail_connect(*socket_, SRT_ESOCKFAIL, result.system_error);
        case ActionOutcome::running:
            return std::nullopt;
        }
        return fail_connect(*socket_, SRT_ECONNSETUP, 0);
    }

private:
    static constexpr unsigned maximum_unverified_responses = 4U;

    [[nodiscard]] int ignore_or_fail_authentication(int reason) noexcept
    {
        if (++invalid_authentication_packets_ > maximum_unverified_responses)
            return fail_connect(*socket_, SRT_ESECFAIL, 0, reason);
        return 1;
    }

    [[nodiscard]] int prepare_group_authentication(
        const HandshakeMessage& message, RendezvousRole role, bool request,
        bool response,
        std::array<std::byte, acp1_group_rendezvous_context_size>&
            candidate_context) noexcept
    {
        const auto fail_group = [&]() noexcept -> int {
            return ignore_or_fail_authentication(SRT_REJ_GROUP);
        };
        const auto& config = setup_.configuration;
        if (!config.has_group_membership)
            return message.has_group_membership || message.has_path_identifier
                    || message.has_standby_rtt
                ? fail_group()
                : 0;
        const auto& peer = message.group_membership;
        if (!message.has_group_membership
            || message.packet.maximum_transmission_unit < 256U
            || message.packet.flow_window == 0U
            || validate_group_membership(peer)
                != GroupMembershipValidation::compatible
            || peer.type != config.group_membership.type || peer.flags != 0
            || peer.weight > 32767U
            || message.has_path_identifier != config.require_path_identifier
            || (message.has_path_identifier
                && message.path_identifier != config.path_identifier)
            || message.has_standby_rtt != config.require_standby_rtt
            || (request && role != RendezvousRole::responder)
            || (response && role != RendezvousRole::initiator))
            return fail_group();
        const auto group = GroupRegistry::instance().find(
            static_cast<SRTSOCKET>(config.group_membership.group_id));
        if (!group)
            return fail_connect(*socket_, SRT_ESCLOSED, 0);
        bool rejected = false;
        {
            std::lock_guard lock(group->mutex);
            rejected = group->closed
                || !peer_group_admits(
                    *group, static_cast<SRTSOCKET>(peer.group_id));
        }
        if (rejected)
            return fail_group();
        StandbyRttIdentity standby {};
        if (config.require_standby_rtt) {
            if (request) {
                if (!message.standby_rtt.is_offer()
                    || message.standby_rtt.caller == config.standby_rtt_nonce)
                    return fail_group();
                standby = {.caller = message.standby_rtt.caller,
                    .listener = config.standby_rtt_nonce};
            } else {
                if (!message.standby_rtt.is_pair()
                    || (role == RendezvousRole::initiator
                               ? message.standby_rtt.caller
                               : message.standby_rtt.listener)
                        != config.standby_rtt_nonce)
                    return fail_group();
                standby = message.standby_rtt;
            }
        }
        const bool initiator = role == RendezvousRole::initiator;
        candidate_context = acp1_group_rendezvous_context(
            initiator ? config.group_membership : peer,
            initiator ? peer : config.group_membership, config.path_identifier,
            config.require_standby_rtt, standby,
            initiator ? config.initial_sequence
                      : message.packet.initial_sequence,
            initiator ? message.packet.initial_sequence
                      : config.initial_sequence);
        if (group_authentication_context_ready_
            && candidate_context != group_authentication_context_)
            return fail_group();
        return 0;
    }
    [[nodiscard]] int prepare_authentication(
        const HandshakeMessage& message, RendezvousRole role) noexcept
    {
        const bool request = message.has_handshake_extension
            && message.extension_type
                == HandshakeExtensionType::handshake_request;
        const bool response = message.has_handshake_extension
            && message.extension_type
                == HandshakeExtensionType::handshake_response;
        const bool agreement =
            message.packet.request == HandshakeRequest::agreement;
        if (!setup_.options.experimental_acp1()) {
            return message.has_session_authentication
                ? fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE)
                : 0;
        }
        if (!request && !response && !agreement) {
            return message.has_session_authentication
                ? ignore_or_fail_authentication(SRT_REJ_UNSECURE)
                : 0;
        }
        // Nothing below is authenticated until a proof verifies, and every
        // value a forger must match is cleartext in the WAVEAHAND. A packet
        // that fails any pre-proof check, whichever role and extension type
        // it claims, therefore only counts against the bounded allowance.
        if (setup_.crypto == nullptr
            || setup_.crypto->session_authentication() == nullptr)
            return fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
        if (!message.has_session_authentication
            || message.session_authentication.version
                != (setup_.configuration.has_group_membership
                        ? acp1_group_rendezvous_session_version
                        : acp1_rendezvous_session_version)
            || (((request || response)
                    && message.packet.request != HandshakeRequest::conclusion)
                || (agreement && message.has_handshake_extension))) {
            return ignore_or_fail_authentication(SRT_REJ_UNSECURE);
        }
        std::array<std::byte, acp1_group_rendezvous_context_size>
            candidate_group_context {};
        const int group_status = prepare_group_authentication(
            message, role, request, response, candidate_group_context);
        if (group_status != 0)
            return group_status;
        const auto group_context = setup_.configuration.has_group_membership
            ? std::span<const std::byte> {candidate_group_context}
            : std::span<const std::byte> {};
        auto* authentication = setup_.crypto->session_authentication();
        if (role == RendezvousRole::responder && request) {
            if (!message.session_authentication.is_offer()
                || message.packet.socket_id == 0U
                || message.packet.syn_cookie == 0U
                || message.packet.syn_cookie
                    == setup_.configuration.local_cookie
                || !message.has_key_material_extension
                || message.key_material_extension_type
                    != HandshakeExtensionType::key_material_request
                || message.key_material.size == 0
                || message.key_material.size
                    > message.key_material.bytes.size())
                return ignore_or_fail_authentication(SRT_REJ_UNSECURE);
            const auto& local_cfg = machine_.configuration();
            PacketFilterConfiguration negotiated_filter {};
            if (message.has_packet_filter_extension) {
                const auto filter = negotiate_packet_filter_configuration(
                    local_cfg.packet_filter_configuration,
                    message.packet_filter_configuration, true);
                if (local_cfg.congestion_controller
                        == CongestionController::control
                    || !filter
                    || (local_cfg.receive_capacity_packets != 0U
                        && !fec_geometry_fits_receive_capacity(
                            filter.configuration,
                            local_cfg.receive_capacity_packets))) {
                    return ignore_or_fail_authentication(SRT_REJ_FILTER);
                }
                negotiated_filter = filter.configuration;
            }
            const auto caller_transcript =
                acp1_caller_transcript_from_wire(message);
            const auto full_transcript = acp1_transcript_with_local_responder(
                caller_transcript, local_cfg.initial_sequence,
                local_cfg.maximum_transmission_unit, local_cfg.flow_window,
                local_cfg.encryption_field, local_cfg.local_cookie,
                local_cfg.extension_parameters, message.extension_parameters,
                local_cfg.congestion_controller, false, negotiated_filter);
            if (!authentication->ready()) {
                // Unwrap and validate KMREQ before latching session
                // authentication so a forger without a valid passphrase-wrapped
                // KMREQ (such as an off-passphrase WAVEAHAND observer) can
                // neither pin a fake caller nonce nor abort the Responder
                // handshake on a single spoofed packet. If an on-path observer
                // copies a genuine Initiator KMREQ into a CONCLUSION with a
                // modified caller nonce that arrives first, the Responder
                // latches that modified nonce (KMREQ does not bind
                // caller_nonce), causing genuine retransmissions and handshake
                // proof verification to mismatch and aborting the setup attempt
                // without authenticating or learning keys.
                const auto material =
                    decode_key_material(message.key_material.view());
                const bool invalid_material = !material
                    || material.key_material.key_length
                        != setup_.crypto_key_length;
                const Error accepted = invalid_material
                    ? Error::invalid_key_material
                    : setup_.crypto->accept_key_material(
                          message.key_material.view(), true);
                if (accepted != Error::none) {
                    const int rejection = invalid_material
                        ? SRT_REJ_BADSECRET
                        : crypto_rejection_reason(
                              *setup_.crypto, SRT_REJ_BADSECRET);
                    const int status = ignore_or_fail_authentication(rejection);
                    if (status > 0)
                        setup_.crypto->retract_unsecured_receiver_failure();
                    return status;
                }
                if (setup_.crypto->establish_session_authentication(
                        message.session_authentication,
                        setup_.configuration.local_socket_id,
                        message.packet.socket_id,
                        setup_.configuration.local_cookie,
                        message.packet.syn_cookie, group_context)
                    != Error::none)
                    return fail_connect(
                        *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                if (setup_.configuration.has_group_membership) {
                    group_authentication_context_ = candidate_group_context;
                    group_authentication_context_ready_ = true;
                }
                authentication_initial_material_ = message.key_material;
                authentication_transcript_ = full_transcript;
            } else if (message.session_authentication.caller_nonce
                    != authentication->parameters().caller_nonce
                || message.key_material.size
                    != authentication_initial_material_.size
                || !std::equal(message.key_material.view().begin(),
                    message.key_material.view().end(),
                    authentication_initial_material_.view().begin())
                || full_transcript != authentication_transcript_) {
                return ignore_or_fail_authentication(SRT_REJ_BADSECRET);
            }
            SessionAuthenticationParameters local, confirmation;
            if (authentication->handshake_proof(false,
                    authentication_initial_material_.view(), local,
                    authentication_transcript_.view())
                    != Error::none
                || authentication->handshake_proof(true,
                       authentication_initial_material_.view(), confirmation,
                       authentication_transcript_.view())
                    != Error::none
                || machine_.set_session_authentication(local, confirmation)
                    != Error::none)
                return fail_connect(
                    *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
            return 0;
        }
        if (role == RendezvousRole::initiator && response) {
            if (!message.session_authentication.is_proof()
                || !message.has_key_material_extension
                || message.key_material_extension_type
                    != HandshakeExtensionType::key_material_response
                || message.key_material.size
                    != authentication_initial_material_.size
                || !std::equal(message.key_material.view().begin(),
                    message.key_material.view().end(),
                    authentication_initial_material_.view().begin()))
                return ignore_or_fail_authentication(SRT_REJ_UNSECURE);
            const auto& local_cfg = machine_.configuration();
            const auto caller_transcript = acp1_caller_transcript_from_local(
                local_cfg.initial_sequence, local_cfg.maximum_transmission_unit,
                local_cfg.flow_window, local_cfg.encryption_field,
                local_cfg.local_cookie, local_cfg.extension_parameters,
                local_cfg.congestion_controller, false, local_cfg.stream_id,
                local_cfg.packet_filter_configuration);
            const auto full_transcript =
                acp1_transcript_with_wire_responder(caller_transcript, message);
            if (!authentication->ready()) {
                const Error established =
                    setup_.crypto->establish_and_verify_session_authentication(
                        message.session_authentication,
                        authentication_initial_material_.view(),
                        setup_.configuration.local_socket_id,
                        message.packet.socket_id,
                        setup_.configuration.local_cookie,
                        message.packet.syn_cookie, group_context,
                        full_transcript.view());
                if (established != Error::none) {
                    if (established == Error::invalid_key_material)
                        return ignore_or_fail_authentication(SRT_REJ_BADSECRET);
                    return fail_connect(
                        *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
                }
                if (setup_.configuration.has_group_membership) {
                    group_authentication_context_ = candidate_group_context;
                    group_authentication_context_ready_ = true;
                }
                acp1_caller_transcript_ = caller_transcript;
                authentication_transcript_ = full_transcript;
            } else if (!authentication->verify_handshake(false,
                           authentication_initial_material_.view(),
                           message.session_authentication,
                           full_transcript.view())) {
                return ignore_or_fail_authentication(SRT_REJ_BADSECRET);
            }
            SessionAuthenticationParameters local;
            if (authentication->handshake_proof(true,
                    authentication_initial_material_.view(), local,
                    full_transcript.view())
                    != Error::none
                || machine_.set_session_authentication(
                       local, message.session_authentication)
                    != Error::none)
                return fail_connect(
                    *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
            peer_authenticated_ = true;
            return 0;
        }
        if (role == RendezvousRole::responder && agreement) {
            if (!authentication->ready()
                || !authentication->verify_handshake(true,
                    authentication_initial_material_.view(),
                    message.session_authentication,
                    authentication_transcript_.view()))
                return ignore_or_fail_authentication(SRT_REJ_BADSECRET);
            peer_authenticated_ = true;
            return 0;
        }
        return ignore_or_fail_authentication(SRT_REJ_UNSECURE);
    }

    void rollback_unprepared_role() noexcept
    {
        if (machine_.role() != RendezvousRole::unresolved) {
            return;
        }
        role_prepared_ = false;
        peer_authenticated_ = false;
        setup_.crypto = initial_crypto_;
        setup_.crypto_key_length = configured_crypto_key_length_;
        (void)setup_.options.set(
            SocketOption::encryption_key_length, configured_option_key_length_);
        group_authentication_context_ = {};
        group_authentication_context_ready_ = false;
        default_crypto_provider().secure_erase(
            authentication_initial_material_.bytes);
        authentication_initial_material_ = {};
        acp1_caller_transcript_ = {};
        authentication_transcript_ = {};
        machine_.reset_uncommitted_security(
            configured_encryption_field_, configured_extension_flags_);
        {
            std::lock_guard lock(socket_->mutex);
            socket_->crypto = setup_.crypto;
            (void)socket_->native_options.set(
                SocketOption::encryption_key_length,
                configured_option_key_length_);
        }
    }

    [[nodiscard]] int install_crypto(
        std::size_t key_length, bool start_initiator) noexcept
    {
        std::shared_ptr<CryptoSession> replacement;
        try {
            auto configuration = setup_.options.crypto_configuration();
            configuration.key_length = key_length;
            configuration.negotiation_context =
                CryptoNegotiationContext::rendezvous;
            replacement = std::make_shared<CryptoSession>(configuration);
        } catch (const std::bad_alloc&) {
            return fail_connect(*socket_, SRT_ENOBUF, 0);
        } catch (...) {
            return fail_connect(*socket_, SRT_ESYSOBJ, 0);
        }
        if (start_initiator && replacement->start_initiator() != Error::none) {
            return fail_connect(*socket_, SRT_ESECFAIL, 0,
                crypto_rejection_reason(*replacement, SRT_REJ_BADSECRET));
        }
        if (setup_.options.experimental_acp1()) {
            if (replacement->start_session_authentication(start_initiator,
                    setup_.configuration.has_group_membership
                        ? acp1_group_rendezvous_session_version
                        : acp1_rendezvous_session_version)
                != Error::none)
                return fail_connect(
                    *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
            if (start_initiator) {
                const auto material = replacement->pending_key_material();
                std::copy(material.begin(), material.end(),
                    authentication_initial_material_.bytes.begin());
                authentication_initial_material_.size = material.size();
                if (machine_.set_session_authentication(
                        replacement->session_authentication()->parameters())
                    != Error::none)
                    return fail_connect(
                        *socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
            }
        }
        setup_.crypto = std::move(replacement);
        setup_.crypto_key_length = key_length;
        (void)setup_.options.set(SocketOption::encryption_key_length,
            static_cast<std::int64_t>(key_length));
        {
            std::lock_guard lock(socket_->mutex);
            socket_->crypto = setup_.crypto;
            (void)socket_->native_options.set(
                SocketOption::encryption_key_length,
                static_cast<std::int64_t>(key_length));
        }
        return 0;
    }

    // Optional encryption never falls back to plaintext: stop offering key
    // material in further handshake packets, but keep the local session and
    // encrypt with its key, as the reference implementation does.
    [[nodiscard]] int keep_encrypting(CryptoState reported) noexcept
    {
        const KeyMaterialBuffer empty_request;
        if (machine_.set_key_material_request(empty_request, 0U) != Error::none
            || setup_.crypto->continue_without_peer_key(reported)
                != Error::none) {
            return fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
        }
        return 0;
    }

    [[nodiscard]] int set_key_material_failure(CryptoState state) noexcept
    {
        KeyMaterialBuffer response;
        const auto encoded = encode_key_material_state(state);
        std::copy(encoded.begin(), encoded.end(), response.bytes.begin());
        response.size = encoded.size();
        if (machine_.set_key_material_response(response) != Error::none) {
            return fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_BADSECRET);
        }
        {
            std::lock_guard lock(socket_->mutex);
            socket_->receiver_key_state = state;
        }
        return 0;
    }

    void remember_replay(const ActionResult& result) noexcept
    {
        if (result.has_last_sent
            && ((machine_.role() == RendezvousRole::initiator
                    && result.last_sent.packet.request
                        == HandshakeRequest::agreement)
                || (machine_.role() == RendezvousRole::responder
                    && result.last_sent.has_handshake_extension
                    && result.last_sent.extension_type
                        == HandshakeExtensionType::handshake_response))) {
            replay_response_ = result.last_sent;
        }
    }

    [[nodiscard]] int complete_connection(PacketTimestamp handshake_timestamp,
        const PacketView* first_connected_packet) noexcept
    {
        if (setup_.options.experimental_acp1()
            && (!peer_authenticated_ || setup_.crypto == nullptr
                || setup_.crypto->session_authentication() == nullptr
                || !setup_.crypto->session_authentication()->ready()))
            return fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_UNSECURE);
        if (setup_.configuration.has_group_membership) {
            SRTSOCKET group;
            std::uint64_t generation;
            std::uint64_t member_generation;
            SRTSOCKET handle;
            {
                std::lock_guard lock(socket_->mutex);
                group = socket_->group_id;
                generation = socket_->group_generation;
                member_generation = socket_->member_generation;
                handle = static_cast<SRTSOCKET>(socket_->protocol_socket_id);
            }
            if (!machine_.has_peer_group_membership()
                || !GroupRegistry::instance().set_peer_group(group, generation,
                    handle, member_generation,
                    static_cast<SRTSOCKET>(
                        machine_.peer_group_membership().group_id)))
                return fail_connect(*socket_, SRT_ESECFAIL, 0, SRT_REJ_GROUP);
        }
        {
            std::lock_guard lock(socket_->mutex);
            socket_->peer_connection_initial_sequence =
                machine_.peer_initial_sequence().value();
        }
        // Runtime installation precedes CONNECTED for every profile, so an
        // asynchronous observer can immediately use the connected transport.
        const bool staged = finish_connect(*socket_, SRTS_CONNECTING, peer_,
            peer_socket_id_, peer_maximum_segment_size_, machine_);
        if (!staged)
            return fail_connect(*socket_, SRT_ECONNSETUP, 0);
        if (socket_was_closed(*socket_)) {
            return fail(SRT_ESCLOSED);
        }
        const HandshakeAction* replay =
            replay_response_.kind == HandshakeActionKind::send
            ? &replay_response_
            : nullptr;
        const auto now = microseconds_since(origin_);
        handshake_timestamp = PacketTimestamp {handshake_timestamp.value()
            + static_cast<std::uint32_t>(now - peer_handshake_arrival_)};
        if (attach_runtime(*socket_, setup_.channel, origin_, now,
                handshake_timestamp, replay, machine_.peer_cookie(), inbox_, {},
                machine_.standby_rtt_identity(),
                machine_.role() == RendezvousRole::initiator,
                setup_.options.experimental_acp1()
                        && machine_.role() == RendezvousRole::initiator
                    ? &acp1_caller_transcript_
                    : nullptr)
            == SRT_ERROR) {
            return fail_connect(*socket_,
                static_cast<SRT_ERRNO>(last_error().code),
                last_error().system_error);
        }
        if (setup_.configuration.has_group_membership)
            confirm_peer_group(*socket_);
        publish_connected_state(*socket_, SRTS_CONNECTED);
        if (first_connected_packet != nullptr) {
            std::shared_ptr<ConnectionRuntime> runtime;
            {
                std::lock_guard lock(socket_->mutex);
                runtime = socket_->runtime;
            }
            if (runtime != nullptr) {
                runtime->process_packet(*first_connected_packet, peer_);
            }
        }
        return 0;
    }

    std::shared_ptr<SocketRecord> socket_;
    IpEndpoint peer_ {};
    RendezvousSetup setup_;
    std::shared_ptr<DatagramInbox> inbox_;
    RendezvousHandshakeMachine machine_;
    Clock::time_point origin_ {};
    Clock::time_point overall_deadline_ {};
    Clock::time_point retry_deadline_ {};
    std::shared_ptr<CryptoSession> initial_crypto_;
    std::size_t configured_crypto_key_length_ = 0;
    std::int64_t configured_option_key_length_ = 0;
    std::uint16_t configured_encryption_field_ = 0;
    std::uint32_t configured_extension_flags_ = 0;
    std::uint32_t peer_socket_id_ = 0;
    std::uint32_t peer_maximum_segment_size_ = default_maximum_segment_size;
    bool role_prepared_ = false, peer_authenticated_ = false;
    std::array<std::byte, acp1_group_rendezvous_context_size>
        group_authentication_context_ {};
    bool group_authentication_context_ready_ = false;
    unsigned invalid_authentication_packets_ = 0U;
    KeyMaterialBuffer authentication_initial_material_ {};
    Acp1CallerTranscript acp1_caller_transcript_ {};
    Acp1Transcript authentication_transcript_ {};
    HandshakeAction replay_response_;
    PacketTimestamp peer_handshake_timestamp_ {};
    std::uint64_t peer_handshake_arrival_ = 0;
};

[[nodiscard]] int run_rendezvous_handshake(
    const std::shared_ptr<SocketRecord>& socket, IpEndpoint peer,
    RendezvousSetup setup) noexcept
{
    const auto inbox = create_setup_inbox();
    if (inbox == nullptr) {
        return fail_connect(*socket, SRT_ENOBUF, 0);
    }
    if (!setup.channel->register_setup_inbox(
            setup.configuration.local_socket_id, peer, inbox)) {
        return fail_connect(*socket, SRT_ECONNSETUP, 0);
    }
    SetupRouteGuard setup_route {
        setup.channel,
        setup.configuration.local_socket_id,
        inbox,
    };
    if (!setup.channel->start()) {
        return fail_connect(*socket, SRT_ETHREAD, 0);
    }

    RendezvousHandshakeSession session(socket, peer, std::move(setup), inbox);
    if (const std::optional<int> result = session.start(); result.has_value()) {
        return *result;
    }
    while (Clock::now() < session.overall_deadline()) {
        if (socket_was_closed(*socket)) {
            return fail(SRT_ESCLOSED);
        }
        if (Clock::now() >= session.retry_deadline()) {
            if (const std::optional<int> result = session.timeout();
                result.has_value()) {
                return *result;
            }
        }

        DatagramEnvelope envelope;
        const InboxPopStatus received = inbox->pop_for(envelope,
            std::chrono::milliseconds {wait_duration(
                session.retry_deadline(), session.overall_deadline())});
        if (received == InboxPopStatus::timeout) {
            continue;
        }
        if (received == InboxPopStatus::closed) {
            return fail_connect(*socket, SRT_ESCLOSED, 0);
        }
        if (const std::optional<int> result = session.receive(envelope);
            result.has_value()) {
            return *result;
        }
    }
    return fail_connect(*socket, SRT_ENOSERVER, 0);
}

// Serial, affinity-bound owner for one asynchronous Rendezvous handshake.
// Inbox readiness, retry and overall deadlines, protocol mutation, crypto
// policy, runtime publication, callback ordering, and teardown all share the
// socket-ID actor. Arbitrary application callbacks leave the scheduler shard
// only after the terminal transition.
class AsyncRendezvousHandshakeActor final
    : public ConnectHandshakeOperation
    , public std::enable_shared_from_this<AsyncRendezvousHandshakeActor> {
public:
    AsyncRendezvousHandshakeActor(std::shared_ptr<RuntimeScheduler> scheduler,
        std::shared_ptr<SocketRecord> socket, IpEndpoint peer,
        IpEndpoint callback_peer, RendezvousSetup setup) noexcept
        : scheduler_(std::move(scheduler))
        , socket_(std::move(socket))
        , peer_(peer)
        , callback_peer_(callback_peer)
        , channel_(setup.channel)
        , local_socket_id_(setup.configuration.local_socket_id)
        , setup_(std::move(setup))
    {
    }

    [[nodiscard]] CallerHandshakeDispatchStatus start() noexcept
    {
        std::shared_ptr<AsyncRendezvousHandshakeActor> owner;
        try {
            owner = shared_from_this();
        } catch (...) {
            return CallerHandshakeDispatchStatus::allocation_failed;
        }
        {
            std::lock_guard lock(state_mutex_);
            if (scheduled_ || completed_ || finishing_) {
                return CallerHandshakeDispatchStatus::invalid;
            }
            pending_ = true;
            scheduled_ = true;
        }
        // start() is called under the socket mutex, before scheduler admission.
        // Reserve an actual worker now: accepted callbacks must never queue or
        // fall back to running application code on a protocol shard.
        if (socket_->connect_callback != nullptr) {
            const auto executor = acquire_connect_callback_executor();
            if (executor == nullptr
                || !executor->submit({
                    .function =
                        [](void* context, int) noexcept {
                            static_cast<AsyncRendezvousHandshakeActor*>(context)
                                ->await_callback();
                        },
                    .context = owner,
                })) {
                std::lock_guard lock(state_mutex_);
                pending_ = false;
                scheduled_ = false;
                completed_ = true;
                return CallerHandshakeDispatchStatus::full;
            }
            callback_reserved_ = true;
        }
        const RuntimeScheduler::SubmitStatus submitted =
            scheduler_->submit(local_socket_id_,
                {
                    .function = run_task,
                    .context = std::move(owner),
                });
        if (submitted == RuntimeScheduler::SubmitStatus::accepted) {
            return CallerHandshakeDispatchStatus::completed;
        }
        {
            std::lock_guard lock(state_mutex_);
            pending_ = false;
            scheduled_ = false;
            completed_ = true;
        }
        completed_signal_.notify_all();
        return connect_submission_status(submitted);
    }

    void close() noexcept override
    {
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            close_requested_ = true;
        }
        request_run();
    }

    void wait() noexcept override
    {
        std::unique_lock lock(state_mutex_);
        completed_signal_.wait(lock, [this] {
            return completed_;
        });
    }

    void wait_callback() noexcept override
    {
        std::unique_lock lock(state_mutex_);
        if (callback_thread_ != std::this_thread::get_id()) {
            completed_signal_.wait(lock, [this] {
                return callback_thread_ == std::thread::id {};
            });
        }
    }

    [[nodiscard]] bool callback_running() const noexcept override
    {
        std::lock_guard lock(state_mutex_);
        return callback_thread_ != std::thread::id {};
    }

    [[nodiscard]] bool running_on_current_thread() const noexcept override
    {
        std::lock_guard lock(state_mutex_);
        const std::thread::id current = std::this_thread::get_id();
        return active_thread_ == current || callback_thread_ == current;
    }

private:
    static void run_task(void* context) noexcept
    {
        static_cast<AsyncRendezvousHandshakeActor*>(context)->run();
    }

    static void source_ready(void* context) noexcept
    {
        static_cast<AsyncRendezvousHandshakeActor*>(context)->request_run();
    }

    void request_run() noexcept
    {
        std::shared_ptr<AsyncRendezvousHandshakeActor> owner;
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            pending_ = true;
            if (scheduled_) {
                return;
            }
            scheduled_ = true;
        }
        try {
            owner = shared_from_this();
        } catch (...) {
            handle_submission_failure(
                CallerHandshakeDispatchStatus::allocation_failed);
            return;
        }
        const RuntimeScheduler::SubmitStatus submitted =
            scheduler_->submit(local_socket_id_,
                {
                    .function = run_task,
                    .context = std::move(owner),
                });
        if (submitted != RuntimeScheduler::SubmitStatus::accepted) {
            handle_submission_failure(connect_submission_status(submitted));
        }
    }

    void handle_submission_failure(
        CallerHandshakeDispatchStatus status) noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            pending_ = false;
            scheduled_ = false;
            active_thread_ = std::this_thread::get_id();
        }
        finish_dispatch_failure(status);
        std::lock_guard lock(state_mutex_);
        active_thread_ = {};
    }

    void run() noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            active_thread_ = std::this_thread::get_id();
        }
        for (;;) {
            bool close_requested = false;
            {
                std::lock_guard lock(state_mutex_);
                pending_ = false;
                close_requested = close_requested_;
            }
            if (close_requested) {
                finish(fail_connect(*socket_, SRT_ESCLOSED, 0));
            } else if (!initialized_) {
                initialize();
            } else {
                drain_events();
            }

            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                scheduled_ = false;
                active_thread_ = {};
                return;
            }
            if (!pending_) {
                scheduled_ = false;
                active_thread_ = {};
                return;
            }
        }
    }

    void initialize() noexcept
    {
        if (socket_was_closed(*socket_)) {
            finish(fail(SRT_ESCLOSED));
            return;
        }
        inbox_ = create_setup_inbox();
        if (inbox_ == nullptr) {
            finish(fail_connect(*socket_, SRT_ENOBUF, 0));
            return;
        }
        if (!channel_->register_setup_inbox(local_socket_id_, peer_, inbox_)) {
            finish(fail_connect(*socket_, SRT_ECONNSETUP, 0));
            return;
        }
        route_registered_ = true;
        if (!channel_->start()) {
            finish(fail_connect(*socket_, SRT_ETHREAD, 0));
            return;
        }

        session_.emplace(socket_, peer_, std::move(setup_), inbox_);
        try {
            source_ = std::make_shared<CallerHandshakeEventSource>(
                *scheduler_, local_socket_id_, inbox_);
        } catch (...) {
            finish(fail_connect(*socket_, SRT_ENOBUF, 0));
            return;
        }
        if (!source_->set_event_ready_handler(
                source_ready, shared_from_this())) {
            finish(fail_connect(*socket_, SRT_ECONNSETUP, 0));
            return;
        }
        const CallerHandshakeDispatchStatus source_started =
            source_->start(session_->overall_deadline());
        if (source_started != CallerHandshakeDispatchStatus::completed) {
            finish_dispatch_failure(source_started);
            return;
        }
        initialized_ = true;

        if (const std::optional<int> result = session_->start();
            result.has_value()) {
            finish(*result);
            return;
        }
        if (!arm_retry()) {
            return;
        }
    }

    void drain_events() noexcept
    {
        CallerHandshakeSourceEvent event;
        while (source_ != nullptr && source_->try_pop(event)) {
            if (!process_event(event)) {
                return;
            }
        }
    }

    [[nodiscard]] bool process_event(
        const CallerHandshakeSourceEvent& event) noexcept
    {
        if (socket_was_closed(*socket_)) {
            finish(fail_connect(*socket_, SRT_ESCLOSED, 0));
            return false;
        }
        switch (event.kind) {
        case CallerHandshakeSourceEventKind::completion_timer:
            break;
        case CallerHandshakeSourceEventKind::failure:
            finish_dispatch_failure(event.failure);
            return false;
        case CallerHandshakeSourceEventKind::closed:
            finish(fail_connect(*socket_, SRT_ESCLOSED, 0));
            return false;
        case CallerHandshakeSourceEventKind::overall_timeout:
            finish(fail_connect(*socket_, SRT_ENOSERVER, 0));
            return false;
        case CallerHandshakeSourceEventKind::retry_timer:
            if (const std::optional<int> result = session_->timeout();
                result.has_value()) {
                finish(*result);
                return false;
            }
            return arm_retry();
        case CallerHandshakeSourceEventKind::inbox_ready:
            return process_inbox();
        }
        finish(fail_connect(*socket_, SRT_ECONNSETUP, 0));
        return false;
    }

    [[nodiscard]] bool process_inbox() noexcept
    {
        HandshakeInboxAcknowledgement acknowledgement;
        acknowledgement.arm(source_);
        DatagramEnvelope envelope;
        const InboxPopStatus received =
            inbox_->pop_for(envelope, std::chrono::milliseconds {0});
        if (received == InboxPopStatus::timeout) {
            return true;
        }
        if (received == InboxPopStatus::closed) {
            source_->close();
            finish(fail_connect(*socket_, SRT_ESCLOSED, 0));
            return false;
        }
        const Clock::time_point previous_deadline = session_->retry_deadline();
        if (const std::optional<int> result = session_->receive(envelope);
            result.has_value()) {
            finish(*result);
            return false;
        }
        if (session_->retry_deadline() != previous_deadline) {
            return arm_retry();
        }
        return true;
    }

    [[nodiscard]] bool arm_retry() noexcept
    {
        const CallerHandshakeDispatchStatus armed =
            source_->arm_retry_at(session_->retry_deadline());
        if (armed == CallerHandshakeDispatchStatus::completed) {
            return true;
        }
        finish_dispatch_failure(armed);
        return false;
    }

    void finish_dispatch_failure(CallerHandshakeDispatchStatus status) noexcept
    {
        finish(fail_connect(*socket_,
            status == CallerHandshakeDispatchStatus::full
                    || status
                        == CallerHandshakeDispatchStatus::allocation_failed
                ? SRT_ENOBUF
                : SRT_ETHREAD,
            0));
    }

    void finish(int result) noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            if (completed_ || finishing_) {
                return;
            }
            finishing_ = true;
        }
        const int error_code = result == 0 ? SRT_SUCCESS : last_error().code;
        if (source_ != nullptr) {
            source_->clear_event_ready_handler();
            source_->stop();
            source_.reset();
        }
        if (inbox_ != nullptr) {
            inbox_->close();
        }
        if (route_registered_) {
            channel_->unregister_setup_inbox(local_socket_id_, inbox_);
            route_registered_ = false;
        }
        if (callback_reserved_) {
            {
                std::lock_guard lock(state_mutex_);
                callback_error_ = error_code;
                callback_ready_ = true;
            }
            completed_signal_.notify_all();
            return;
        }
        run_callback(error_code);
    }

    void await_callback() noexcept
    {
        std::unique_lock lock(state_mutex_);
        completed_signal_.wait(lock, [this] {
            return callback_ready_ || completed_;
        });
        if (!callback_ready_)
            return; // Scheduler admission failed; no callback was promised.
        const int error = callback_error_;
        lock.unlock();
        run_callback(error);
    }

    void run_callback(int error_code) noexcept
    {
        {
            std::lock_guard lock(state_mutex_);
            callback_thread_ = std::this_thread::get_id();
        }
        const auto handle = socket_->protocol_socket_id;
        if (callback_reserved_) {
            invoke_connect_callback(socket_, callback_peer_, error_code);
        } else if (error_code != SRT_SUCCESS && error_code != SRT_ESCLOSED) {
            std::shared_ptr<ConnectionBreakCallback> deferred;
            {
                std::lock_guard lock(socket_->mutex);
                deferred = socket_->break_callback;
            }
            if (deferred != nullptr) {
                deferred->notify_with_error(error_code);
            }
        }
        {
            std::lock_guard lock(socket_->mutex);
            if (socket_->connect_worker.joinable()
                && socket_->connect_worker.get_id()
                    == std::this_thread::get_id()) {
                socket_->connect_worker.detach();
            }
            if (socket_->connect_handshake_operation.get() == this
                && !socket_->callback_retire_deferred) {
                socket_->connect_handshake_operation.reset();
            }
        }
        {
            std::lock_guard lock(state_mutex_);
            finishing_ = false;
            completed_ = true;
            callback_thread_ = {};
        }
        completed_signal_.notify_all();
        complete_callback_retirement(handle);
    }

    std::shared_ptr<RuntimeScheduler> scheduler_;
    std::shared_ptr<SocketRecord> socket_;
    IpEndpoint peer_ {};
    IpEndpoint callback_peer_ {};
    std::shared_ptr<DatagramChannel> channel_;
    std::uint32_t local_socket_id_ = 0;
    RendezvousSetup setup_;
    std::shared_ptr<DatagramInbox> inbox_;
    std::shared_ptr<CallerHandshakeEventSource> source_;
    std::optional<RendezvousHandshakeSession> session_;
    mutable ::robotweax::srt::compat::lks::Mutex<> state_mutex_;
    ::robotweax::srt::compat::lks::ConditionVariable completed_signal_;
    std::thread::id active_thread_ {};
    std::thread::id callback_thread_ {};
    bool callback_reserved_ = false;
    bool callback_ready_ = false;
    int callback_error_ = SRT_SUCCESS;
    bool pending_ = false;
    bool scheduled_ = false;
    bool initialized_ = false;
    bool route_registered_ = false;
    bool close_requested_ = false;
    bool finishing_ = false;
    bool completed_ = false;
};

} // namespace

int connect_socket(
    std::shared_ptr<SocketRecord> socket,
    const sockaddr* name,
    int name_size,
    std::int32_t forced_initial_sequence) noexcept
{
    const auto connect_start = Clock::now();
    IpEndpoint peer;
    if (decode_ip_endpoint(
            name, name_size, peer, false) == SRT_ERROR) {
        return SRT_ERROR;
    }
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }
    const IpEndpoint callback_peer = peer;

    bool asynchronous = false;
    bool rendezvous = false;
    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CLOSED) {
            return fail(SRT_EINVSOCK);
        }
        if (socket->state == SRTS_BROKEN
            || socket->state == SRTS_CLOSING) {
            return fail(SRT_ESCLOSED);
        }
        if (socket->state != SRTS_INIT
            && socket->state != SRTS_OPENED) {
            return fail(socket->state == SRTS_LISTENING
                    || socket->state == SRTS_CONNECTING
                    || socket->state == SRTS_CONNECTED
                ? SRT_ECONNSOCK
                : SRT_EINVOP);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (socket->native_options.peer_authentication_required()) {
            const bool is_live_ag1 =
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                socket->live_ag1_caller.has_value();
#else
                false;
#endif
            const bool is_group_bound =
                !is_live_ag1 && socket->group_id != SRT_INVALID_SOCK;
            if (is_group_bound
                && ((socket->group_type != SRT_GTYPE_BROADCAST
                        && socket->group_type != SRT_GTYPE_BACKUP)
                    || socket->public_options.transmission_type != SRTT_LIVE
                    || !socket->public_options.message_api
                    || !socket->public_options.tsbpd_mode
                    || socket->public_options.rendezvous
                    || socket->public_options.multicast_independent
                    || socket->public_options.multicast_source_set
                    || socket->public_options.multicast_coordinated)) {
                return fail(SRT_ESECFAIL);
            }
            if (socket->native_options.validate_peer_authentication_setup(
                    false, is_live_ag1, is_group_bound)
                != Error::none)
                return fail(SRT_ESECFAIL);
        }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (socket->live_ag1_caller
            && (socket->group_id != SRT_INVALID_SOCK
                || socket->public_options.group_connect
                || socket->public_options.rendezvous
                || socket->public_options.transmission_type != SRTT_LIVE
                || !socket->public_options.message_api
                || socket->public_options.stream_id.size == 0
                || !socket->native_options.peer_authentication_required()
                || socket->native_options.crypto_configuration().mode
                    != CryptoMode::aes_gcm
                || socket->native_options.configured_encryption_key_length()
                    != 32
                || socket->native_options.experimental_acp1()))
            return fail(SRT_EINVOP);
#endif
        if (socket->native_options.experimental_acp1()
            && (!socket->native_options.session_authentication()
                || !socket->native_options.encryption_enabled()
                || !socket->native_options.enforced_encryption()
                || !configured_aes_gcm(socket->native_options)
                || socket->group_type == ROBOTWEAX_SRT_GTYPE_MULTICAST
                || socket->public_options.multicast_group_set
                || socket->public_options.multicast_independent
                || socket->public_options.multicast_source_set
                || socket->public_options.multicast_coordinated
                || socket->native_options.maximum_segment_size() < 256U))
            return fail(SRT_ESECFAIL);
        if (socket->public_options.rendezvous
            && socket->group_id != SRT_INVALID_SOCK
            && !socket->native_options.experimental_acp1())
            return fail(SRT_EINVOP);
        if (socket->public_options.shared_handshake_key
            && (socket->public_options.rendezvous
                || socket->group_id != SRT_INVALID_SOCK
                || socket->native_options.session_authentication()
                || socket->native_options.experimental_acp1()
                || configured_aes_gcm(socket->native_options)))
            return fail(SRT_EINVPARAM);
        if ((socket->native_options.requires_authenticated_data()
                || socket->native_options.session_authentication())
            && !socket->native_options.encryption_enabled()) {
            return fail(SRT_ESECFAIL);
        }
        const auto& path_options = socket->public_options;
        if (path_options.multicast_source_set
            || path_options.multicast_coordinated
            || (path_options.multicast_independent
                && (socket->group_id == SRT_INVALID_SOCK
                    || socket->group_type != ROBOTWEAX_SRT_GTYPE_MULTICAST
                    || path_options.rendezvous || !peer.is_ipv4())))
            return fail(SRT_EINVPARAM);
        // A Caller states what it requires; only a Listener may accept
        // either form of a peer.
        if (path_options.standby_rtt_if_offered
            || path_options.path_identifier_if_offered
            || path_options.npd_policy == ROBOTWEAX_SRT_EXTENSION_IF_OFFERED)
            return fail(SRT_EINVPARAM);
        if (path_options.standby_rtt_required
            && (socket->group_id == SRT_INVALID_SOCK
                || socket->group_type != SRT_GTYPE_BACKUP
                || path_options.transmission_type != SRTT_LIVE
                || !path_options.message_api || !path_options.tsbpd_mode
                || (path_options.rendezvous
                    && !socket->native_options.experimental_acp1())))
            return fail(SRT_EINVPARAM);
        if ((path_options.path_identifier_required
                && (socket->group_id == SRT_INVALID_SOCK
                    || !path_options.path_identifier.valid()
                    || (path_options.rendezvous
                        && !socket->native_options.experimental_acp1())
                    || path_options.transmission_type != SRTT_LIVE))
            || (!path_options.path_identifier_required
                && path_options.path_identifier.size != 0U))
            return fail(SRT_EINVPARAM);
        asynchronous =
            !socket->public_options.receive_synchronous;
        rendezvous =
            socket->public_options.rendezvous;
        if (socket->has_local_endpoint
            && socket->local_endpoint.family != peer.family) {
            const bool can_map_ipv4 =
                !rendezvous
                && socket->local_endpoint.is_ipv6()
                && socket->local_endpoint.is_wildcard()
                && socket->effective_ipv6_only == 0
                && peer.is_ipv4();
            if (!can_map_ipv4) {
                return fail(SRT_EINVPARAM);
            }
            peer = ipv4_mapped_endpoint(peer);
        }
        if (rendezvous
            && socket->state == SRTS_INIT) {
            return fail(SRT_ERDVUNBOUND);
        }
        if (forced_initial_sequence < SRT_SEQNO_NONE) {
            return fail(SRT_EINVPARAM);
        }
    }
    if (!rendezvous
        && bind_any_socket(*socket, peer.family) == SRT_ERROR) {
        return SRT_ERROR;
    }

    if (rendezvous) {
        RendezvousSetup setup;
        {
            std::lock_guard lock(socket->mutex);
            if (socket->state != SRTS_OPENED
                || socket->channel == nullptr
                || !socket->has_local_endpoint) {
                return fail(
                    socket->state == SRTS_CLOSED
                    ? SRT_ESCLOSED
                    : SRT_ERDVUNBOUND);
            }
            const auto rendezvous_cookie = make_rendezvous_cookie(
                socket->protocol_socket_id, socket->local_endpoint, peer);
            if (!rendezvous_cookie) {
                return fail(SRT_ESYSOBJ);
            }
            if (reserve_caller_channel(*socket) == SRT_ERROR) {
                return SRT_ERROR;
            }
            if (forced_initial_sequence != SRT_SEQNO_NONE) {
                socket->connection_initial_sequence =
                    static_cast<std::uint32_t>(
                        forced_initial_sequence);
                socket->peer_connection_initial_sequence =
                    socket->connection_initial_sequence;
            }
            setup.channel = socket->channel;
            const std::int64_t expanded_timeout =
                static_cast<std::int64_t>(
                    socket->public_options
                        .connection_timeout_milliseconds)
                * 10;
            setup.timeout_milliseconds =
                static_cast<std::int32_t>(
                    std::min<std::int64_t>(
                        expanded_timeout,
                        std::numeric_limits<
                            std::int32_t>::max()));
            setup.configuration = {
                .local_socket_id = socket->protocol_socket_id,
                .local_cookie = *rendezvous_cookie,
                .initial_sequence =
                    SequenceNumber {socket->connection_initial_sequence},
                .maximum_transmission_unit = static_cast<std::uint32_t>(
                    socket->public_options.maximum_segment_size),
                .flow_window = advertised_flow_window(
                    socket->native_options, socket->public_options),
                .timeout_milliseconds = retry_interval_milliseconds,
                .maximum_retries = retry_budget(setup.timeout_milliseconds),
                .extension_parameters =
                    socket->native_options.handshake_parameters(),
                .minimum_peer_srt_version = static_cast<std::uint32_t>(
                    socket->public_options.minimum_peer_srt_version),
                .stream_id = socket->public_options.stream_id,
                .congestion_controller =
                    socket->native_options.congestion_controller(),
                .packet_filter_configuration =
                    socket->native_options.packet_filter_configuration(),
                .receive_capacity_packets = std::min<std::size_t>(
                    socket->native_options.receive_buffer_packets(),
                    static_cast<std::size_t>(
                        socket->public_options.flow_window_packets)),
            };
            setup.configuration.has_group_membership =
                socket->group_id != SRT_INVALID_SOCK;
            setup.configuration.group_membership = {
                .group_id = static_cast<std::uint32_t>(socket->group_id),
                .type = socket->group_type == SRT_GTYPE_BACKUP
                    ? GroupType::backup
                    : GroupType::broadcast,
                .flags = 0,
                .weight = socket->group_weight};
            setup.configuration.require_path_identifier =
                socket->public_options.path_identifier_required;
            setup.configuration.path_identifier =
                socket->public_options.path_identifier;
            setup.configuration.require_standby_rtt =
                socket->public_options.standby_rtt_required;
            if (setup.configuration.require_standby_rtt) {
                const auto nonce = random_standby_rtt_nonce();
                if (!nonce)
                    return fail(SRT_ESYSOBJ);
                setup.configuration.standby_rtt_nonce = *nonce;
            }
            setup.configuration.require_session_authentication =
                socket->native_options.experimental_acp1();
            setup.configuration.implementation_identity =
                local_implementation_identity(
                    socket->public_options.identity_advertisement);
            setup.options = socket->native_options;
            setup.enforced_encryption =
                socket->native_options
                    .enforced_encryption();
            socket->state = SRTS_CONNECTING;
            socket->peer_endpoint = peer;
            socket->connect_error = SRT_SUCCESS;
            socket->connect_system_error = 0;
            socket->rejection_reason =
                SRT_REJ_UNKNOWN;
        }
        ReadinessSignal::notify();

        if (setup.options.encryption_enabled()) {
            try {
                auto crypto_configuration =
                    setup.options.crypto_configuration();
                crypto_configuration.negotiation_context =
                    CryptoNegotiationContext::rendezvous;
                setup.crypto =
                    std::make_shared<CryptoSession>(crypto_configuration);
            } catch (const std::bad_alloc&) {
                return fail_connect(
                    *socket, SRT_ENOBUF);
            } catch (...) {
                return fail_connect(
                    *socket, SRT_ESYSOBJ);
            }
            setup.crypto_key_length =
                setup.options.crypto_configuration()
                    .key_length;
            setup.configuration.encryption_field =
                encryption_field_for_key_length(
                    setup.crypto_key_length);
            {
                std::lock_guard lock(socket->mutex);
                socket->crypto = setup.crypto;
            }
        }

        if (!asynchronous) {
            return run_rendezvous_handshake(socket, peer, std::move(setup));
        }

        std::shared_ptr<RuntimeScheduler> scheduler =
            acquire_runtime_scheduler();
        if (scheduler == nullptr) {
            return fail_connect(*socket, SRT_ETHREAD, 0);
        }
        // Prepare off-shard cleanup on the API caller, not in a later shard
        // failure path. Resource failure retains bounded synchronous cleanup.
        (void)acquire_runtime_work_executor();
        std::shared_ptr<AsyncRendezvousHandshakeActor> actor;
        try {
            actor = std::make_shared<AsyncRendezvousHandshakeActor>(
                scheduler, socket, peer, callback_peer, std::move(setup));
        } catch (...) {
            return fail_connect(*socket, SRT_ENOBUF, 0);
        }
        CallerHandshakeDispatchStatus started =
            CallerHandshakeDispatchStatus::invalid;
        {
            std::lock_guard lock(socket->mutex);
            if (socket->state == SRTS_CLOSING || socket->state == SRTS_CLOSED) {
                return fail(SRT_ESCLOSED);
            }
            socket->connect_handshake_operation = actor;
            started = actor->start();
            if (started != CallerHandshakeDispatchStatus::completed) {
                socket->connect_handshake_operation.reset();
            }
        }
        if (started != CallerHandshakeDispatchStatus::completed) {
            return fail_connect(*socket,
                started == CallerHandshakeDispatchStatus::full
                        || started
                            == CallerHandshakeDispatchStatus::allocation_failed
                    ? SRT_ENOBUF
                    : SRT_ETHREAD,
                0);
        }
        return 0;
    }

    CallerSetup setup;
    {
        std::lock_guard lock(socket->mutex);
        if (socket->state != SRTS_OPENED
            || socket->channel == nullptr) {
            return fail(socket->state == SRTS_CLOSED
                    ? SRT_ESCLOSED
                    : SRT_EINVOP);
        }
        if (reserve_caller_channel(*socket) == SRT_ERROR) {
            return SRT_ERROR;
        }
        if (forced_initial_sequence != SRT_SEQNO_NONE) {
            socket->connection_initial_sequence =
                static_cast<std::uint32_t>(
                    forced_initial_sequence);
            socket->peer_connection_initial_sequence =
                socket->connection_initial_sequence;
        }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        else if (socket->live_ag1_caller
            && socket->live_ag1_caller->initial_sequence) {
            socket->connection_initial_sequence =
                *socket->live_ag1_caller->initial_sequence;
            socket->peer_connection_initial_sequence =
                socket->connection_initial_sequence;
        }
#endif
        setup.channel = socket->channel;
        setup.timeout_milliseconds =
            socket->public_options.connection_timeout_milliseconds;
        setup.configuration = {
            .role = ConnectionRole::caller,
            .local_socket_id = socket->protocol_socket_id,
            .initial_sequence =
                SequenceNumber {socket->connection_initial_sequence},
            .maximum_transmission_unit = static_cast<std::uint32_t>(
                socket->public_options.maximum_segment_size),
            .flow_window = advertised_flow_window(
                socket->native_options, socket->public_options),
            .timeout_milliseconds = retry_interval_milliseconds,
            .maximum_retries = retry_budget(setup.timeout_milliseconds),
            .extension_parameters =
                socket->native_options.handshake_parameters(),
            .minimum_peer_srt_version = static_cast<std::uint32_t>(
                socket->public_options.minimum_peer_srt_version),
            .stream_id = socket->public_options.stream_id,
            .congestion_controller =
                socket->native_options.congestion_controller(),
            .packet_filter_configuration =
                socket->native_options.packet_filter_configuration(),
            .receive_capacity_packets = std::min<std::size_t>(
                socket->native_options.receive_buffer_packets(),
                static_cast<std::size_t>(
                    socket->public_options.flow_window_packets)),
            .has_group_membership = socket->group_id != SRT_INVALID_SOCK,
            .group_membership =
                {
                    .group_id = static_cast<std::uint32_t>(socket->group_id),
                    .type = static_cast<GroupType>(socket->group_type),
                    .flags = 0U,
                    .weight = socket->group_weight,
                },
            // A dispatch receiver admits the Listener's type-4 answer and
            // its announcement; a bonding member keeps the v1.5.7 profile.
            .group_membership_policy = {.admit_multicast_dispatch =
                                            socket->group_type
                    == ROBOTWEAX_SRT_GTYPE_MULTICAST},
        };
        setup.configuration.require_multicast_source =
            socket->public_options.multicast_independent;
        setup.configuration.implementation_identity =
            local_implementation_identity(
                socket->public_options.identity_advertisement);
        setup.configuration.require_standby_rtt =
            socket->public_options.standby_rtt_required;
        if (setup.configuration.require_standby_rtt) {
            const auto nonce = random_standby_rtt_nonce();
            if (!nonce)
                return fail(SRT_ESYSOBJ);
            setup.configuration.standby_rtt_nonce = *nonce;
        }
        setup.configuration.require_npd = socket->public_options.npd_policy
            == ROBOTWEAX_SRT_EXTENSION_REQUIRED;
        setup.configuration.require_path_identifier =
            socket->public_options.path_identifier_required;
        setup.configuration.path_identifier =
            socket->public_options.path_identifier;
        setup.configuration.require_session_authentication =
            socket->native_options.session_authentication();
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        setup.live_ag1 = socket->live_ag1_caller;
        // The option can change between configuration and connect.
        if (setup.live_ag1
            && !ag1::key_refresh_rate_allows_lifetime(socket->native_options))
            return fail(SRT_EINVPARAM);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        setup.group_bound_peer_auth =
            socket->native_options.peer_authentication_required()
            && socket->group_id != SRT_INVALID_SOCK
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            && !socket->live_ag1_caller.has_value()
#endif
            ;
        setup.group_commit_timeout_milliseconds =
            socket->public_options.group_commit_timeout_milliseconds;
#endif
        setup.options = socket->native_options;
        setup.enforced_encryption =
            socket->native_options.enforced_encryption();
        setup.shared_handshake_key =
            socket->public_options.shared_handshake_key;
        setup.data_sender = socket->public_options.data_sender;
        socket->state = SRTS_CONNECTING;
        socket->peer_endpoint = peer;
        socket->connect_error = SRT_SUCCESS;
        socket->connect_system_error = 0;
        socket->rejection_reason = SRT_REJ_UNKNOWN;
    }
    ReadinessSignal::notify();

    bool peer_enabled = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    peer_enabled = setup.options.peer_authentication_required();
#endif
    if (!peer_enabled && setup.options.encryption_enabled()) {
        try {
            auto crypto_configuration = setup.options.crypto_configuration();
            crypto_configuration.shared_handshake_key =
                setup.shared_handshake_key;
            setup.crypto =
                std::make_shared<CryptoSession>(crypto_configuration);
        } catch (const std::bad_alloc&) {
            return fail_connect(*socket, SRT_ENOBUF);
        } catch (...) {
            return fail_connect(*socket, SRT_ESYSOBJ);
        }
        if (setup.crypto->start_initiator() != Error::none) {
            return fail_connect(*socket, SRT_ESECFAIL, 0,
                crypto_rejection_reason(*setup.crypto, SRT_REJ_BADSECRET));
        }
        const auto request =
            setup.crypto->pending_key_material();
        std::copy(request.begin(), request.end(),
            setup.configuration.key_material_request.bytes.begin());
        setup.configuration.key_material_request.size =
            request.size();
        setup.configuration.encryption_field =
            encryption_field_for_key_length(
                setup.options.crypto_configuration().key_length);
        setup.crypto_key_length =
            setup.options.crypto_configuration().key_length;
        {
            std::lock_guard lock(socket->mutex);
            socket->crypto = setup.crypto;
        }
    }

    if (!asynchronous && !peer_enabled) {
        return run_caller_handshake(socket, peer, std::move(setup));
    }

    std::shared_ptr<RuntimeScheduler> scheduler = acquire_runtime_scheduler();
    if (scheduler == nullptr) {
        return fail_connect(*socket, SRT_ETHREAD, 0);
    }
    (void)acquire_runtime_work_executor();
    std::shared_ptr<AsyncCallerHandshakeActor> actor;
    try {
        actor = std::make_shared<AsyncCallerHandshakeActor>(scheduler, socket,
            peer, callback_peer, std::move(setup), connect_start);
    } catch (...) {
        return fail_connect(*socket, SRT_ENOBUF, 0);
    }
    CallerHandshakeDispatchStatus started =
        CallerHandshakeDispatchStatus::invalid;
    {
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CLOSING || socket->state == SRTS_CLOSED) {
            return fail(SRT_ESCLOSED);
        }
        socket->connect_handshake_operation = actor;
        started = actor->start();
        if (started != CallerHandshakeDispatchStatus::completed) {
            socket->connect_handshake_operation.reset();
        }
    }
    if (started != CallerHandshakeDispatchStatus::completed) {
        return fail_connect(*socket,
            started == CallerHandshakeDispatchStatus::full
                    || started
                        == CallerHandshakeDispatchStatus::allocation_failed
                ? SRT_ENOBUF
                : SRT_ETHREAD,
            0);
    }
    if (!asynchronous) {
        actor->wait();
        std::lock_guard lock(socket->mutex);
        if (socket->state == SRTS_CONNECTED)
            return 0;
        if (socket->state == SRTS_CLOSED || socket->state == SRTS_CLOSING)
            return fail(SRT_ESCLOSED);
        return fail(static_cast<SRT_ERRNO>(socket->connect_error),
            socket->connect_system_error);
    }
    return 0;
}

int connect_bound_socket(
    std::shared_ptr<SocketRecord> socket,
    const sockaddr* source,
    const sockaddr* target,
    int name_size) noexcept
{
    IpEndpoint source_endpoint;
    if (decode_ip_endpoint(source, name_size,
            source_endpoint, true) == SRT_ERROR) {
        return SRT_ERROR;
    }
    IpEndpoint target_endpoint;
    if (decode_ip_endpoint(target, name_size,
            target_endpoint, false) == SRT_ERROR) {
        return SRT_ERROR;
    }
    if (source_endpoint.family != target_endpoint.family) {
        return fail(SRT_EINVPARAM);
    }
    if (socket == nullptr) {
        return fail(SRT_EINVSOCK);
    }

    if (bind_socket(socket.get(), source, name_size) == SRT_ERROR) {
        return SRT_ERROR;
    }
    return connect_socket(socket, target, name_size);
}

struct ListenerRuntime::SetupContext {
    std::shared_ptr<SocketRecord> listener;
    std::shared_ptr<SocketRecord> accepted;
    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<DatagramInbox> setup_inbox;
    std::shared_ptr<ListenerConnectionSetupActor> actor;
    std::shared_ptr<ListenerSetupOperation> operation;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    static constexpr std::size_t maximum_unauthenticated_offer_credits = 3U;
    static constexpr std::size_t terminal_rejection_reserve_bytes =
        packet_header_size + handshake_size;
    static_assert(terminal_rejection_reserve_bytes == 64U);

    std::shared_ptr<PeerAuthenticationHandshake> peer_authentication;
    std::shared_ptr<const PeerCredentials> peer_credentials;
    std::shared_ptr<InitialKeyResponseGate> initial_key_response_gate;
    IpEndpoint normalized_source {};
    std::uint32_t validated_cookie = 0U;
    Clock::time_point last_progress {};
    std::size_t unauthenticated_bytes_received = 0U;
    std::size_t unauthenticated_bytes_sent = 0U;
    std::size_t unauthenticated_offer_credits = 0U;
    bool peer_auth_concurrent = false;
    bool peer_auth_group_bound = false;
    std::shared_ptr<GroupAdmissionWatch> group_admission_watch;
    std::optional<ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1>
        group_admission_selection;
    std::atomic<bool> peer_proof_verified {false};

    [[nodiscard]] bool can_send_unauthenticated(std::size_t bytes,
        bool reserve_terminal_rejection = false) const noexcept
    {
        const std::size_t reserve =
            reserve_terminal_rejection ? terminal_rejection_reserve_bytes : 0U;
        return unauthenticated_bytes_sent + bytes + reserve
            <= 3U * unauthenticated_bytes_received;
    }

    void note_unauthenticated_sent(std::size_t bytes) noexcept
    {
        unauthenticated_bytes_sent += bytes;
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    std::optional<robotweax_srt_private_ag1_selection_v1> live_ag1_selection;
    Clock::time_point live_ag1_expiry {};
#endif
    std::unique_ptr<SetupRouteGuard> setup_route;
    ListenerGroupAdmission group_admission;
    ApprovedCookieContext cookie_context;
    HandshakeEnvelope initial;
    HandshakeExtensionParameters response_parameters {};
    std::shared_ptr<CryptoSession> crypto;
    Clock::time_point origin {};
    SRTSOCKET accepted_handle = SRT_INVALID_SOCK;
    std::uint32_t caller_socket_id = 0U;
    SRT_ERRNO policy_error = SRT_ECONNREJ;
    ListenerHandshakeProtocol selected_protocol =
        ListenerHandshakeProtocol::invalid;
    bool policy_rejected = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    hybrid::ConclusionCapture conclusions;
    bool capture_conclusions = false;
#endif
};

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
void ListenerRuntime::set_front_unauthenticated_bytes_sent_for_testing(
    std::size_t bytes) noexcept
{
    std::lock_guard lock(mutex_);
    if (!active_setups_.empty() && active_setups_.front().context != nullptr) {
        active_setups_.front().context->unauthenticated_bytes_sent = bytes;
    }
}
#endif

SRTSOCKET ListenerRuntime::start_admitted_socket(
    std::shared_ptr<SocketRecord> listener,
    const ListenerHandshakeAdmission& admitted,
    Clock::time_point admitted_at) noexcept
{
    if (listener == nullptr) {
        return fail_accept(SRT_EINVSOCK);
    }

    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<HandshakeInbox> listener_inbox;
    PublicSocketOptions public_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::shared_ptr<const hybrid::StartupOptions> startup_options;
#endif
    SocketOptions native_options;
    IpEndpoint local_endpoint;
    std::int32_t effective_ipv6_only = -1;
    std::uint32_t listener_socket_id = 0;
    std::int32_t timeout_milliseconds = 0;
    srt_listen_callback_fn* listen_callback = nullptr;
    void* listen_callback_opaque = nullptr;
    bool private_profile_callback = false;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    std::shared_ptr<ag1::PreparedWatch> live_ag1_watch;
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    std::optional<peer_authentication::Ag1Binding> ag1_binding;
    auto ag1_mode = peer_authentication::Admission::Ag1Mode::proof_only_join;
    std::shared_ptr<GroupAdmissionWatch> group_admission_watch;
    std::optional<ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1>
        group_admission_selection;
#endif
    {
        std::lock_guard lock(listener->mutex);
        if (listener->state == SRTS_CLOSED) {
            return fail_accept(SRT_EINVSOCK);
        }
        if (listener->state != SRTS_LISTENING) {
            return fail_accept(SRT_ENOLISTEN);
        }
        channel = listener->channel;
        listener_inbox = listener->listener_inbox;
        public_options = listener->public_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        startup_options = listener->hybrid_startup_options;
#endif
        if (public_options.multicast_independent)
            public_options.multicast_source =
                listener->multicast_transmit_source;
        native_options = listener->native_options;
        local_endpoint = listener->local_endpoint;
        effective_ipv6_only = listener->effective_ipv6_only;
        listener_socket_id = listener->protocol_socket_id;
        timeout_milliseconds = public_options.connection_timeout_milliseconds;
        listen_callback = listener->listen_callback;
        listen_callback_opaque = listener->listen_callback_opaque;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_P1
        private_profile_callback = listener->private_profile_callback;
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        live_ag1_watch = listener->live_ag1_listener_watch;
        private_profile_callback =
            private_profile_callback || live_ag1_watch != nullptr;
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        group_admission_watch = listener->group_admission_watch;
#endif
    }
    if (private_profile_callback && !listen_callback)
        return fail_accept(SRT_ECONNREJ);
    if (channel == nullptr || listener_inbox == nullptr) {
        return fail_accept(SRT_EUNBOUNDSOCK);
    }

    ListenerHandshakeAdmission admission = admitted;
    const HandshakeEnvelope initial = admission.initial;
    const ListenerHandshakeProtocol selected_protocol = admission.protocol;
    if (selected_protocol != ListenerHandshakeProtocol::hsv5) {
        return fail_accept(SRT_ECONNSETUP);
    }
    const std::uint32_t caller_socket_id = initial.message.packet.socket_id;
    // Zero-allocation pre-SetupContext admission gate: reject the reserved
    // caller socket ID before allocating per-setup state.
    // Future multi-slice suites inspect slice 0 (key IDs, outbound caller
    // nonce anti-loopback set, mode flags) and drop orphaned slice_idx > 0
    // packets here at zero heap allocation and zero asymmetric ops.
    if (caller_socket_id == 0U) {
        return fail_accept(SRT_ECONNSETUP);
    }
    const std::uint32_t connection_sequence =
        initial.message.packet.initial_sequence.value();
    const Clock::time_point origin = Clock::now();

    bool crypto_budget_charged = false;
    const auto charge_crypto_budget = [&] {
        std::lock_guard lock(mutex_);
        return crypto_budget_.admit(initial.peer, admitted_at);
    };
    const bool early_crypto_gate = native_options.encryption_enabled()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        || native_options.peer_authentication_required()
#endif
        ;

    auto accept_reservation = accepts_.reserve();
    if (!accept_reservation) {
        const auto status = accept_reservation.acquire();
        if (status == ListenerAcceptReserveStatus::closed)
            return fail_accept(SRT_ESCLOSED);
        if (status == ListenerAcceptReserveStatus::full) {
            if (private_profile_callback)
                return fail_accept(SRT_EASYNCRCV);
            const auto& conclusion = admission.conclusion.message;
            if (!conclusion.has_group_membership)
                return fail_accept(SRT_EASYNCRCV);
            const auto type =
                compatible_group_type(conclusion.group_membership.type);
            const bool dispatch_candidate = public_options.multicast_group_set
                && type == ROBOTWEAX_SRT_GTYPE_MULTICAST;
            const bool bonding_proposal = public_options.group_connect
                && (type == SRT_GTYPE_BROADCAST || type == SRT_GTYPE_BACKUP);
            if (!dispatch_candidate && !bonding_proposal)
                return fail_accept(SRT_EASYNCRCV);
            // Charge every unreserved proposal before the group registry is
            // consulted, so a proposal for an unknown group costs a token like
            // any other cookie-valid conclusion. A known peer group is not
            // authentication either; callback domain checks still authorize
            // the join.
            if (early_crypto_gate) {
                if (!charge_crypto_budget())
                    return fail_accept(SRT_EASYNCRCV);
                crypto_budget_charged = true;
            } else {
                std::lock_guard lock(mutex_);
                if (!group_overflow_budget_.admit(initial.peer, admitted_at))
                    return fail_accept(SRT_EASYNCRCV);
            }
            if (!dispatch_candidate
                && !GroupRegistry::instance().has_existing_mirror(
                    static_cast<SRTSOCKET>(listener_socket_id),
                    static_cast<SRTSOCKET>(
                        conclusion.group_membership.group_id),
                    type))
                return fail_accept(SRT_EASYNCRCV);
        }
    }

    if (early_crypto_gate && !crypto_budget_charged) {
        if (!charge_crypto_budget())
            return fail_accept(SRT_EASYNCRCV);
        crypto_budget_charged = true;
    }

    SocketRegistry& registry = SocketRegistry::instance();
    const SRTSOCKET accepted_handle = registry.create();
    if (accepted_handle == SRT_INVALID_SOCK) {
        return fail_accept(SRT_ENOBUF);
    }
    const auto accepted = registry.find(accepted_handle);
    if (accepted == nullptr) {
        registry.close(accepted_handle);
        return fail_accept(SRT_ESYSOBJ);
    }
    if (accepted->protocol_socket_id == listener_socket_id) {
        registry.close(accepted_handle);
        return fail_accept(SRT_ECONNSETUP);
    }
    const auto close_with_error = [&](SRT_ERRNO error,
                                      int system_error = 0) -> SRTSOCKET {
        registry.close(accepted_handle);
        return fail_accept(error, system_error);
    };

    std::shared_ptr<SetupContext> setup_context;
    try {
        setup_context = std::make_shared<SetupContext>();
    } catch (...) {
        return close_with_error(SRT_ENOBUF);
    }
    setup_context->listener = listener;
    setup_context->accepted = accepted;
    setup_context->channel = channel;
    setup_context->initial = initial;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (admission.conclusion.raw_size
        <= admission.conclusion.raw_datagram.size())
        (void)setup_context->conclusions.observe(
            std::span {admission.conclusion.raw_datagram}.first(
                admission.conclusion.raw_size));
#endif
    setup_context->origin = origin;
    setup_context->accepted_handle = accepted_handle;
    setup_context->caller_socket_id = caller_socket_id;
    setup_context->selected_protocol = selected_protocol;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    setup_context->validated_cookie = admission.validated_cookie;
    setup_context->last_progress = origin;
    const std::size_t conclusion_wire_bytes =
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        admission.conclusion.raw_size > 0U
        ? admission.conclusion.raw_size
        :
#endif
        (admission.conclusion.message.has_peer_authentication
                ? packet_header_size
                    + admission.conclusion.message.peer_authentication_payload
                        .size
                : packet_header_size + handshake_size);
    setup_context->unauthenticated_bytes_received = conclusion_wire_bytes;
#endif
    ListenerGroupAdmission& group_admission = setup_context->group_admission;
    group_admission.accept_reservation = std::move(accept_reservation);
    group_admission.listener = static_cast<SRTSOCKET>(listener_socket_id);
    group_admission.initial_sequence = connection_sequence;
    group_admission.enabled = public_options.group_connect;
    group_admission.member_handle = accepted_handle;
    group_admission.member = accepted;
    group_admission.endpoint = initial.peer;
    const HandshakeMessage& original_conclusion = admission.conclusion.message;
    HandshakeMessage private_transport_conclusion;
    if (private_profile_callback)
        private_transport_conclusion = original_conclusion;
    const HandshakeMessage& conclusion = private_profile_callback
        ? private_transport_conclusion
        : original_conclusion;
    if (!private_profile_callback)
        group_admission.path_identifier = conclusion.path_identifier;
    // An IF_OFFERED Listener policy becomes this connection's strict setting
    // before the listen callback runs: REQUIRED when the caller offered the
    // extension, OFF otherwise. The callback, every later check, the HSv5
    // response and the accepted socket then see one bilateral decision.
    if (!private_profile_callback)
        resolve_offered_extensions(public_options, conclusion);
    const bool has_stream_id =
        selected_protocol == ListenerHandshakeProtocol::hsv5
        && conclusion.has_stream_id_extension
        && conclusion.has_handshake_extension
        && conclusion.extension_type
            == HandshakeExtensionType::handshake_request;
    {
        std::lock_guard lock(accepted->mutex);
        accepted->open_time_microseconds = srt_time_now();
        accepted->state = SRTS_CONNECTING;
        accepted->public_options = public_options;
        accepted->public_options.stream_id =
            has_stream_id ? conclusion.stream_id : StreamId {};
        accepted->native_options = native_options;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        // COMPAT_NO_ACP1 is provisional-child-only on listeners and never inherited.
        accepted->native_options.clear_peer_authentication_compat_no_acp1();
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        accepted->live_ag1_setup_watch = live_ag1_watch;
#endif
        accepted->group_admission_setup_watch = group_admission_watch;
        accepted->private_profile_callback = private_profile_callback;
        if (private_profile_callback)
            accepted->native_options.clear_peer_authentication();
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        accepted->hybrid_startup_options = startup_options;
#endif
        accepted->channel = channel;
        accepted->local_endpoint = local_endpoint;
        accepted->effective_ipv6_only = effective_ipv6_only;
        accepted->has_local_endpoint = true;
        accepted->peer_endpoint = initial.peer;
        accepted->has_peer_endpoint = true;
        accepted->peer_protocol_socket_id = caller_socket_id;
        accepted->connection_initial_sequence = connection_sequence;
        accepted->peer_connection_initial_sequence = connection_sequence;
    }

    int policy_rejection = SRT_REJ_UNKNOWN;
    SRT_ERRNO policy_error = SRT_ECONNREJ;
    bool policy_rejected = false;
    if (listen_callback != nullptr) {
        sockaddr_storage peer_address {};
        int peer_address_size = static_cast<int>(sizeof(peer_address));
        if (write_ip_endpoint(initial.peer,
                reinterpret_cast<sockaddr*>(&peer_address), &peer_address_size)
            == SRT_ERROR) {
            return close_with_error(SRT_ECONNSETUP);
        }
        std::array<char, maximum_stream_id_size + 1U> stream_id {};
        if (has_stream_id) {
            std::copy_n(conclusion.stream_id.bytes.begin(),
                conclusion.stream_id.size, stream_id.begin());
        }
        {
            std::lock_guard lock(accepted->mutex);
            accepted->listen_callback_active = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            peer_authentication::Record offered;
            accepted->has_incoming_peer_authentication =
                conclusion.has_peer_authentication
                && peer_authentication::decode_record(
                       conclusion.peer_authentication.view(), offered)
                    == Error::none
                && offered.message == peer_authentication::Message::offer;
            if (accepted->has_incoming_peer_authentication) {
                accepted->incoming_peer_authentication = offered.key_identifier;
                accepted->incoming_peer_authentication_flags = offered.flags;
            } else {
                accepted->incoming_peer_authentication_flags = 0;
            }
#endif
            if (!private_profile_callback) {
                accepted->incoming_peer_handshake = {};
                accepted->incoming_peer_identity =
                    conclusion.implementation_identity;
                if (conclusion.has_handshake_extension
                    && conclusion.extension_type
                        == HandshakeExtensionType::handshake_request) {
                    const auto& peer = conclusion.extension_parameters;
                    accepted->incoming_peer_handshake = {
                        .abi_version = ROBOTWEAX_SRT_PEER_HANDSHAKE_VERSION,
                        .available = 1,
                        .srt_version = peer.srt_version,
                        .flags = peer.flags,
                        .receiver_delay_milliseconds =
                            peer.receiver_tsbpd_delay_milliseconds,
                        .sender_delay_milliseconds =
                            peer.sender_tsbpd_delay_milliseconds,
                    };
                }
                accepted->incoming_peer_group = conclusion.has_group_membership
                    ? static_cast<SRTSOCKET>(
                          conclusion.group_membership.group_id)
                    : SRT_INVALID_SOCK;
                accepted->incoming_group_domain = 0;
                accepted->incoming_group_type =
                    selected_protocol == ListenerHandshakeProtocol::hsv5
                        && conclusion.has_group_membership
                    ? compatible_group_type(conclusion.group_membership.type)
                    : SRT_GTYPE_UNDEFINED;
            }
        }
        int callback_result = SRT_ERROR;
        try {
            lks::no_locks();
            RuntimeCallbackScope callback_scope;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            ag1::LiveSelectionScope live_selection(
                live_ag1_watch ? accepted_handle : SRT_INVALID_SOCK);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            GroupAdmissionSelectionScope group_selection_scope(
                group_admission_watch ? accepted_handle : SRT_INVALID_SOCK);
#endif
            callback_result = listen_callback(listen_callback_opaque,
                accepted_handle, static_cast<int>(conclusion.packet.version),
                reinterpret_cast<const sockaddr*>(&peer_address),
                stream_id.data());
        } catch (...) {
            callback_result = SRT_ERROR;
        }
        bool callback_socket_closed = false;
        {
            std::lock_guard lock(accepted->mutex);
            group_admission.admission_domain = accepted->incoming_group_domain;
            if (accepted->incoming_group_type != SRT_GTYPE_UNDEFINED
                && group_admission.admission_domain == 0)
                callback_result = SRT_ERROR;
            if (accepted->incoming_group_type
                == ROBOTWEAX_SRT_GTYPE_MULTICAST) {
                // The key is this join's admission token; without it the
                // callback did not admit the receiver into any stream.
                if (accepted->incoming_multicast_key_size == 0U) {
                    callback_result = SRT_ERROR;
                } else {
                    try {
                        group_admission.admission_key.assign(
                            accepted->incoming_multicast_key.data(),
                            accepted->incoming_multicast_key_size);
                    } catch (...) {
                        callback_result = SRT_ERROR;
                    }
                }
            }
            accepted->incoming_multicast_key = {};
            accepted->incoming_multicast_key_size = 0U;
            accepted->listen_callback_active = false;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            if (live_ag1_watch) {
                const auto& selection = accepted->live_ag1_selection;
                if (!selection) {
                    callback_result = SRT_ERROR;
                } else if (selection->profile == 1) {
                    if (!original_conclusion.has_group_membership
                        || !has_stream_id) {
                        callback_result = SRT_ERROR;
                    } else {
                        setup_context->live_ag1_selection = *selection;
                        auto& binding = ag1_binding.emplace();
                        binding.caller_group = selection->caller_group_id;
                        binding.listener_group = selection->listener_group_id;
                        binding.slot = selection->slot;
                        std::memcpy(binding.context.data(), selection->context,
                            binding.context.size());
                        std::memcpy(binding.incarnation.data(),
                            selection->incarnation, binding.incarnation.size());
                        ag1_mode = selection->operation == 1
                            ? peer_authentication::Admission::Ag1Mode::
                                  live_create
                            : peer_authentication::Admission::Ag1Mode::
                                  live_join;
                        // Keep the original M1 for the proof adapter.
                        private_transport_conclusion.has_group_membership =
                            false;
                    }
                }
            }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            if (private_profile_callback) {
                const auto& selected = accepted->selected_child_profile;
                const bool live_selected =
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                    setup_context->live_ag1_selection.has_value();
#else
                    false;
#endif
                if (!has_stream_id || (!live_selected && !selected)
                    || !accepted->native_options
                        .peer_authentication_configured()
                    || accepted->public_options.group_connect
                    || accepted->public_options.multicast_group_set) {
                    callback_result = SRT_ERROR;
                } else if (!live_selected && selected->ag1) {
                    if (!original_conclusion.has_group_membership)
                        callback_result = SRT_ERROR;
                    ag1_binding = selected->binding;
                    private_transport_conclusion.has_group_membership = false;
                }
                public_options = accepted->public_options;
                native_options = accepted->native_options;
                timeout_milliseconds =
                    public_options.connection_timeout_milliseconds;
            }
            accepted->has_incoming_peer_authentication = false;
            accepted->incoming_peer_authentication = {};
            accepted->incoming_peer_authentication_flags = 0;
            group_admission_selection = accepted->group_admission_selection;
#endif
            accepted->incoming_peer_handshake = {};
            accepted->incoming_peer_identity = {};
            accepted->incoming_group_type = SRT_GTYPE_UNDEFINED;
            accepted->incoming_peer_group = SRT_INVALID_SOCK;
            accepted->incoming_group_domain = 0;
            policy_rejection = accepted->rejection_reason;
            callback_socket_closed = accepted->state == SRTS_CLOSING
                || accepted->state == SRTS_CLOSED;
        }
        if (callback_socket_closed) {
            return close_with_error(SRT_ESCLOSED);
        }
        if (callback_result != 0) {
            policy_rejected = true;
            policy_error = SRT_ECONNREJ;
        } else {
            policy_rejection = SRT_REJ_UNKNOWN;
        }
    }

    if (private_profile_callback) {
        resolve_offered_extensions(public_options, conclusion);
        group_admission.path_identifier = conclusion.path_identifier;
    } else {
        std::lock_guard lock(accepted->mutex);
        public_options = accepted->public_options;
        native_options = accepted->native_options;
        timeout_milliseconds = public_options.connection_timeout_milliseconds;
    }
    bool peer_enabled = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool is_group_bound = false;
    bool deferred_group_bound = false;
    peer_enabled = native_options.peer_authentication_required();
    bool listener_requires_peer = false;
    {
        std::lock_guard lock(listener->mutex);
        listener_requires_peer =
            listener->native_options.peer_authentication_required();
    }
    if (!policy_rejected && group_admission_selection
        && group_admission_selection->defer == 1U
        && (!peer_enabled || ag1_binding.has_value()
            || !conclusion.has_group_membership || !public_options.group_connect
            || !group_admission_watch)) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_UNSECURE;
        policy_error = SRT_ESECFAIL;
    }
    if (!policy_rejected && peer_enabled && !ag1_binding.has_value()
        && conclusion.has_group_membership) {
        const SRT_GROUP_TYPE incoming_type =
            compatible_group_type(conclusion.group_membership.type);
        is_group_bound = true;
        if (selected_protocol != ListenerHandshakeProtocol::hsv5
            || !public_options.group_connect
            || public_options.multicast_group_set
            || (incoming_type != SRT_GTYPE_BROADCAST
                && incoming_type != SRT_GTYPE_BACKUP)
            || public_options.transmission_type != SRTT_LIVE
            || !public_options.message_api || !public_options.tsbpd_mode
            || native_options.validate_peer_authentication_setup(
                   true, false, true)
                != Error::none) {
            policy_rejected = true;
            policy_rejection = SRT_REJ_UNSECURE;
            policy_error = SRT_ESECFAIL;
        }
        deferred_group_bound = !policy_rejected && group_admission_selection
            && group_admission_selection->defer == 1U;
    }
    if (!policy_rejected
        && ((listener_requires_peer && !peer_enabled)
            || peer_enabled != conclusion.has_peer_authentication
            || (peer_enabled && !is_group_bound
                && (native_options.validate_peer_authentication_setup(
                        !ag1_binding.has_value(), ag1_binding.has_value(),
                        false)
                        != Error::none
                    || selected_protocol != ListenerHandshakeProtocol::hsv5
                    || (ag1_binding.has_value() && public_options.group_connect)
                    || public_options.multicast_group_set
                    || conclusion.has_group_membership
                    || conclusion.has_path_identifier
                    || conclusion.has_standby_rtt)))) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_UNSECURE;
        policy_error = SRT_ESECFAIL;
    }
    if (!policy_rejected && peer_enabled) {
        peer_authentication::Record offered;
        const auto expected_flags = ag1_binding.has_value()
            ? std::optional<std::uint8_t> {std::uint8_t {0}}
            : native_options.peer_authentication_wire_flags(is_group_bound);
        if (!expected_flags
            || peer_authentication::decode_record(
                   conclusion.peer_authentication.view(), offered)
                != Error::none
            || offered.message != peer_authentication::Message::offer
            || offered.flags != *expected_flags
            || (is_group_bound
                && !native_options.peer_authentication_trusts(
                    offered.key_identifier))) {
            policy_rejected = true;
            policy_rejection = SRT_REJ_UNSECURE;
            policy_error = SRT_ESECFAIL;
        } else if (is_group_bound) {
            group_admission.peer_auth_group_bound = true;
            group_admission.peer_auth_key_id = offered.key_identifier;
            group_admission.deferred = deferred_group_bound;
            setup_context->peer_auth_group_bound = true;
            if (deferred_group_bound) {
                setup_context->group_admission_watch = group_admission_watch;
                setup_context->group_admission_selection =
                    group_admission_selection;
            }
        }
    }
    if (!policy_rejected && peer_enabled && !crypto_budget_charged
        && !charge_crypto_budget())
        return close_with_error(SRT_EASYNCRCV);
#endif
    group_admission.enabled = public_options.group_connect;
    group_admission.dispatch_enabled = public_options.multicast_group_set;
    // The option is fixed before listen and refused inside the callback, so
    // the accepted socket still carries the listener's value here.
    group_admission.coordinated = public_options.multicast_coordinated;
    group_admission.path_identifier_required =
        public_options.path_identifier_required;
    group_admission.standby_rtt_required = public_options.standby_rtt_required;

    // The callback may change accepted-socket options. Check its final
    // receive window before constructing crypto state for this admission.
    if (!policy_rejected && conclusion.has_packet_filter_extension) {
        const auto filter = negotiate_packet_filter_configuration(
            native_options.packet_filter_configuration(),
            conclusion.packet_filter_configuration);
        const std::size_t receive_capacity =
            std::min<std::size_t>(native_options.receive_buffer_packets(),
                static_cast<std::size_t>(public_options.flow_window_packets));
        if (!filter
            || !fec_geometry_fits_receive_capacity(
                filter.configuration, receive_capacity)) {
            policy_rejected = true;
            policy_rejection = SRT_REJ_FILTER;
            policy_error = SRT_ECONNREJ;
        }
    }

    if (!policy_rejected && native_options.requires_authenticated_data()
        && !native_options.encryption_enabled()) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_UNSECURE;
        policy_error = SRT_ESECFAIL;
    }

    if (!policy_rejected && native_options.experimental_acp1()
        && (!native_options.session_authentication()
            || !native_options.encryption_enabled()
            || !native_options.enforced_encryption()
            || !configured_aes_gcm(native_options) || public_options.rendezvous
            || public_options.multicast_group_set
            || public_options.multicast_independent
            || public_options.multicast_source_set
            || public_options.multicast_coordinated
            || (conclusion.has_group_membership
                && conclusion.group_membership.type == GroupType::multicast)
            || conclusion.has_multicast_dispatch
            || conclusion.has_multicast_source
            || native_options.maximum_segment_size() < 256U)) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_UNSECURE;
        policy_error = SRT_ESECFAIL;
    }
    // connect() and listen() refuse the shared handshake key next to session
    // authentication, ACP1 and AES-GCM. The callback can complete such a
    // combination on the accepted socket, so its final options decide.
    if (!policy_rejected && public_options.shared_handshake_key
        && (native_options.session_authentication()
            || native_options.experimental_acp1()
            || configured_aes_gcm(native_options))) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_UNSECURE;
        policy_error = SRT_ESECFAIL;
    }
    if (!policy_rejected && public_options.shared_handshake_key
        && conclusion.has_group_membership) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_GROUP;
        policy_error = SRT_ECONNREJ;
    }
    if (!policy_rejected && !peer_enabled
        && (native_options.session_authentication()
                != conclusion.has_session_authentication
            || (native_options.session_authentication()
                && (!native_options.encryption_enabled()
                    || !conclusion.session_authentication.is_offer()
                    || conclusion.session_authentication.version
                        != (native_options.experimental_acp1()
                                ? (conclusion.has_group_membership
                                          ? acp1_group_session_version
                                          : acp1_session_version)
                                : session_authentication_version))))) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_UNSECURE;
        policy_error = SRT_ESECFAIL;
    }
    if (!policy_rejected
        && public_options.npd_policy != ROBOTWEAX_SRT_EXTENSION_OFF
        && (!conclusion.has_npd || !conclusion.npd_valid
            || conclusion.has_group_membership
            || selected_protocol != ListenerHandshakeProtocol::hsv5)) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_ROGUE;
        policy_error = SRT_ECONNREJ;
    }
    // A valid offer means the caller abandons setup unless it is echoed.
    // Admitting it here would hand the application a connection that the
    // caller has already closed, so an OFF listener rejects it explicitly.
    if (!policy_rejected
        && public_options.npd_policy == ROBOTWEAX_SRT_EXTENSION_OFF
        && conclusion.has_npd && conclusion.npd_valid) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_ROGUE;
        policy_error = SRT_ECONNREJ;
    }
    if (!policy_rejected
        && (public_options.path_identifier_required
                != conclusion.has_path_identifier
            || (public_options.path_identifier_required
                && (selected_protocol != ListenerHandshakeProtocol::hsv5
                    || !conclusion.has_group_membership
                    || public_options.transmission_type != SRTT_LIVE)))) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_GROUP;
        policy_error = SRT_ECONNREJ;
    }
    if (!policy_rejected
        && (public_options.standby_rtt_required != conclusion.has_standby_rtt
            || (public_options.standby_rtt_required
                && (selected_protocol != ListenerHandshakeProtocol::hsv5
                    || !public_options.group_connect
                    || !conclusion.has_group_membership
                    || conclusion.group_membership.type != GroupType::backup
                    || public_options.transmission_type != SRTT_LIVE
                    || !public_options.message_api
                    || !public_options.tsbpd_mode)))) {
        policy_rejected = true;
        policy_rejection = SRT_REJ_GROUP;
        policy_error = SRT_ECONNREJ;
    }
    GroupMembership authenticated_local_group {};
    StandbyRttNonce authenticated_standby_nonce {};
    if (!policy_rejected && native_options.experimental_acp1()
        && conclusion.has_group_membership) {
        bool listener_required = false;
        {
            std::lock_guard lock(listener->mutex);
            listener_required = listener->native_options.experimental_acp1();
        }
        if (!listener_required
            || !group_admission.prepare(
                conclusion.group_membership, authenticated_local_group)) {
            policy_rejected = true;
            policy_rejection = SRT_REJ_GROUP;
            policy_error = SRT_ESECFAIL;
        }
    }
    // A callback cannot turn off the listener's strict policy for a group join.
    if (!policy_rejected && conclusion.has_group_membership) {
        std::lock_guard lock(listener->mutex);
        if (listener->native_options.experimental_acp1()
            != native_options.experimental_acp1()) {
            policy_rejected = true;
            policy_rejection = SRT_REJ_GROUP;
            policy_error = SRT_ESECFAIL;
        }
    }
    if (public_options.standby_rtt_required) {
        const auto nonce = random_standby_rtt_nonce();
        if (!nonce)
            return close_with_error(SRT_ESYSOBJ);
        authenticated_standby_nonce = *nonce;
    }
    const auto group_context = acp1_group_context(conclusion.group_membership,
        authenticated_local_group, conclusion.path_identifier,
        public_options.standby_rtt_required,
        {.caller = conclusion.standby_rtt.caller,
            .listener = authenticated_standby_nonce});
    SessionAuthenticationParameters session_response {},
        session_confirmation {};
    std::shared_ptr<CryptoSession> crypto;
    CryptoState receiver_key_state = CryptoState::unsecured;
    if (!policy_rejected && !peer_enabled) {
        if (native_options.encryption_enabled()) {
            // A listen callback can enable encryption after the early gate.
            if (!crypto_budget_charged && !charge_crypto_budget())
                return close_with_error(SRT_EASYNCRCV);
            try {
                auto crypto_configuration =
                    native_options.crypto_configuration();
                crypto_configuration.shared_handshake_key =
                    public_options.shared_handshake_key;
                crypto = std::make_shared<CryptoSession>(crypto_configuration);
            } catch (const std::bad_alloc&) {
                return close_with_error(SRT_ENOBUF);
            } catch (...) {
                return close_with_error(SRT_ESYSOBJ);
            }
        }
        const bool has_request = conclusion.has_key_material_extension
            && conclusion.key_material_extension_type
                == HandshakeExtensionType::key_material_request;
        const KeyMaterialDecodeResult decoded_key_material = has_request
            ? decode_key_material(conclusion.key_material.view())
            : KeyMaterialDecodeResult {
                  .error = Error::invalid_key_material,
              };
        const std::size_t handshake_key_length =
            key_length_for_encryption_field(conclusion.packet.encryption_field);
        // Encryption field 0 means the caller advertised no key length (the
        // reference default without SRTO_PBKEYLEN); the key material carries
        // it. A nonzero advertisement must match the key material.
        const bool key_length_matches = has_request
            && static_cast<bool>(decoded_key_material)
            && (conclusion.packet.encryption_field == 0U
                || handshake_key_length
                    == decoded_key_material.key_material.key_length);
        const Error accepted_key_material =
            crypto != nullptr && key_length_matches
            ? crypto->accept_key_material(conclusion.key_material.view(), true)
            : Error::invalid_key_material;
        if (crypto != nullptr
            && (!key_length_matches || accepted_key_material != Error::none)) {
            if (native_options.enforced_encryption()
                || !crypto->allows_plaintext_fallback()) {
                policy_rejected = true;
                policy_rejection = crypto_rejection_reason(*crypto,
                    has_request ? SRT_REJ_BADSECRET : SRT_REJ_UNSECURE);
                policy_error = SRT_ESECFAIL;
            } else {
                // Optional encryption: answer like the reference
                // implementation (a four-byte KMRSP with the failure state)
                // and keep encrypting with a local key instead of falling
                // back to plaintext. Without a KMREQ the caller has no secret.
                const CryptoState reported = !has_request
                    ? CryptoState::no_secret
                    : key_length_matches ? crypto->receiver_state()
                                         : CryptoState::bad_crypto_mode;
                if (has_request) {
                    receiver_key_state = reported;
                    set_key_material_state_response(
                        admission.conclusion.message, reported);
                } else {
                    admission.conclusion.message.has_key_material_extension =
                        false;
                }
                if (crypto->continue_without_peer_key(reported)
                    != Error::none) {
                    policy_rejected = true;
                    policy_rejection = SRT_REJ_BADSECRET;
                    policy_error = SRT_ESECFAIL;
                }
            }
        } else if (crypto == nullptr && has_request) {
            if (native_options.enforced_encryption()) {
                policy_rejected = true;
                policy_rejection = SRT_REJ_UNSECURE;
                policy_error = SRT_ESECFAIL;
            } else {
                receiver_key_state = CryptoState::no_secret;
                set_key_material_state_response(
                    admission.conclusion.message, receiver_key_state);
            }
        }
        {
            std::lock_guard lock(accepted->mutex);
            accepted->crypto = crypto;
            accepted->receiver_key_state = receiver_key_state;
        }
    }

    auto response_parameters = native_options.handshake_parameters();
    if (native_options.transmission_type() == TransmissionType::live
        && !native_options.packet_filter_configuration().sensor_profile()
        && !conclusion.has_group_membership) {
        constexpr auto send =
            static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_send);
        constexpr auto receive =
            static_cast<std::uint32_t>(HandshakeExtensionFlag::tsbpd_receive);
        const auto caller_flags = conclusion.extension_parameters.flags;
        // The listener can honor a caller's playout delay independently of
        // its own receive-side TSBPD setting.
        response_parameters.flags &= ~send;
        if ((caller_flags & receive) != 0U)
            response_parameters.flags |= send;
        if ((caller_flags & send) == 0U)
            response_parameters.flags &= ~receive;
    }

    if (!policy_rejected && !peer_enabled
        && native_options.session_authentication()) {
        Acp1Transcript listener_transcript {};
        if (native_options.experimental_acp1()) {
            PacketFilterConfiguration negotiated_filter {};
            if (conclusion.has_packet_filter_extension) {
                negotiated_filter = negotiate_packet_filter_configuration(
                    native_options.packet_filter_configuration(),
                    conclusion.packet_filter_configuration)
                                        .configuration;
            }
            const std::size_t listener_key_length = crypto != nullptr
                    && crypto->receiver_state() == CryptoState::secured
                ? crypto->key_length()
                : native_options.configured_encryption_key_length();
            const std::uint16_t local_enc = static_cast<std::uint16_t>(
                encryption_field_for_key_length(listener_key_length));
            const std::uint16_t wire_enc = local_enc != 0U
                ? local_enc
                : conclusion.packet.encryption_field;
            const auto caller_transcript =
                acp1_caller_transcript_from_wire(conclusion);
            listener_transcript = acp1_transcript_with_local_responder(
                caller_transcript,
                admission.initial.message.packet.initial_sequence,
                std::min(static_cast<std::uint32_t>(
                             public_options.maximum_segment_size),
                    conclusion.packet.maximum_transmission_unit),
                advertised_flow_window(native_options, public_options),
                wire_enc, admission.validated_cookie, response_parameters,
                conclusion.extension_parameters,
                native_options.congestion_controller(),
                public_options.npd_policy == ROBOTWEAX_SRT_EXTENSION_REQUIRED,
                negotiated_filter);
        }
        if (crypto == nullptr
            || crypto->start_session_authentication(false,
                   native_options.experimental_acp1()
                       ? (conclusion.has_group_membership
                                 ? acp1_group_session_version
                                 : acp1_session_version)
                       : session_authentication_version)
                != Error::none
            || crypto->establish_session_authentication(
                   conclusion.session_authentication,
                   accepted->protocol_socket_id, caller_socket_id, 0, 0,
                   native_options.experimental_acp1()
                           && conclusion.has_group_membership
                       ? std::span<const std::byte> {group_context}
                       : std::span<const std::byte> {})
                != Error::none
            || crypto->session_authentication()->handshake_proof(false,
                   conclusion.key_material.view(), session_response,
                   listener_transcript.view())
                != Error::none
            || crypto->session_authentication()->handshake_proof(true,
                   conclusion.key_material.view(), session_confirmation,
                   listener_transcript.view())
                != Error::none) {
            policy_rejected = true;
            policy_rejection = SRT_REJ_BADSECRET;
            policy_error = SRT_ESECFAIL;
        }
    }

    setup_context->response_parameters = response_parameters;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    setup_context->capture_conclusions = public_options.multicast_independent;
#endif
    setup_context->crypto = crypto;
    group_admission.crypto = crypto;
    setup_context->policy_error = policy_error;
    setup_context->policy_rejected = policy_rejected;
    setup_context->cookie_context.cookie = admission.validated_cookie;
    // Callback options may differ from the caller's validated KMREQ. The
    // final response describes the accepted key, not the callback's default.
    const std::size_t response_key_length =
        crypto != nullptr && crypto->receiver_state() == CryptoState::secured
        ? crypto->key_length()
        : native_options.configured_encryption_key_length();
    ListenerConnectionSetupSteps::Configuration configuration;
    configuration.hsv5 = {
        .role = ConnectionRole::listener,
        .local_socket_id = accepted->protocol_socket_id,
        .initial_sequence = SequenceNumber {connection_sequence},
        .maximum_transmission_unit =
            static_cast<std::uint32_t>(public_options.maximum_segment_size),
        .flow_window = advertised_flow_window(native_options, public_options),
        .timeout_milliseconds = retry_interval_milliseconds,
        .maximum_retries = retry_budget(timeout_milliseconds),
        .encryption_field = static_cast<std::uint16_t>(
            encryption_field_for_key_length(response_key_length)),
        .extension_parameters = response_parameters,
        .minimum_peer_srt_version =
            static_cast<std::uint32_t>(public_options.minimum_peer_srt_version),
        .congestion_controller = native_options.congestion_controller(),
        .packet_filter_configuration =
            native_options.packet_filter_configuration(),
        .receive_capacity_packets =
            std::min<std::size_t>(native_options.receive_buffer_packets(),
                static_cast<std::size_t>(public_options.flow_window_packets)),
        .group_membership_negotiator =
            public_options.group_connect || public_options.multicast_group_set
            ? negotiate_listener_group
            : nullptr,
        .group_membership_context = &group_admission,
        .group_membership_policy = {.admit_multicast_dispatch =
                                        public_options.multicast_group_set},
        .multicast_dispatch_provider = provide_listener_dispatch,
        .multicast_dispatch_context = &group_admission,
        .cookie_generator = approved_connection_cookie,
        .cookie_context = &setup_context->cookie_context,
    };

    configuration.hsv5.require_multicast_source =
        public_options.multicast_independent;
    configuration.hsv5.multicast_source = public_options.multicast_independent
        ? public_options.multicast_source
        : IpEndpoint {};
    configuration.hsv5.implementation_identity =
        local_implementation_identity(public_options.identity_advertisement);
    configuration.hsv5.require_standby_rtt =
        public_options.standby_rtt_required;
    if (public_options.standby_rtt_required) {
        configuration.hsv5.standby_rtt_nonce = authenticated_standby_nonce;
    }
    configuration.hsv5.require_npd =
        public_options.npd_policy == ROBOTWEAX_SRT_EXTENSION_REQUIRED;
    configuration.hsv5.require_path_identifier =
        public_options.path_identifier_required;
    configuration.hsv5.require_session_authentication =
        native_options.session_authentication();
    configuration.hsv5.session_authentication = session_response;
    configuration.hsv5.session_authentication_confirmation =
        session_confirmation;

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (!policy_rejected && peer_enabled) {
        configuration.hsv5.require_session_authentication = false;
        configuration.hsv5.multicast_dispatch_provider = nullptr;
        if (!is_group_bound) {
            configuration.hsv5.group_membership_negotiator = nullptr;
        }
        try {
            setup_context->peer_authentication =
                std::make_shared<PeerAuthenticationHandshake>(
                    configuration.hsv5, native_options,
                    default_crypto_provider(), origin, ag1_binding, ag1_mode,
                    is_group_bound, deferred_group_bound);
            configuration.peer_authentication =
                setup_context->peer_authentication;
        } catch (...) {
            return close_with_error(SRT_ENOBUF);
        }
        // The adapter owns the only copy admission needs. The child never
        // signs or derives from passphrase again, so drop both secrets now.
        native_options.forget_peer_authentication_key();
        native_options.forget_passphrase();
        std::lock_guard lock(accepted->mutex);
        accepted->native_options.forget_peer_authentication_key();
        accepted->native_options.forget_passphrase();
    }
#endif
    const auto setup_inbox = create_setup_inbox();
    if (setup_inbox == nullptr) {
        return close_with_error(SRT_ENOBUF);
    }
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    std::shared_ptr<ag1::ReceiveObservations> ag1_observations;
    if (setup_context->live_ag1_selection) {
        try {
            ag1_observations = std::make_shared<ag1::ReceiveObservations>();
        } catch (...) {
            return close_with_error(SRT_ENOBUF);
        }
        std::lock_guard lock(accepted->mutex);
        accepted->ag1_receive_observations = ag1_observations;
    }
#endif
    if (!channel->register_setup_inbox(accepted->protocol_socket_id,
            initial.peer, setup_inbox, caller_socket_id
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            ,
            setup_context->live_ag1_selection.has_value()
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
                ,
            ag1_observations
#endif
#endif
            )) {
        return close_with_error(SRT_ECONNSETUP);
    }
    setup_context->setup_inbox = setup_inbox;
    try {
        setup_context->setup_route = std::make_unique<SetupRouteGuard>(
            channel, accepted->protocol_socket_id, setup_inbox);
    } catch (...) {
        setup_inbox->close();
        channel->unregister_setup_inbox(
            accepted->protocol_socket_id, setup_inbox);
        return close_with_error(SRT_ENOBUF);
    }

    // One bounded scratch batch avoids repeated full-inbox compaction. The
    // route is already installed, so excess or unencodable queued duplicates
    // can be dropped; a valid retry arrives directly in the setup inbox.
    // Skip allocating the scratch batch when the listener inbox is already empty.
    if (!listener_inbox->empty()) {
        const auto queued_handshakes = std::unique_ptr<HandshakeEnvelope[]>(
            new (std::nothrow) HandshakeEnvelope[setup_inbox_capacity]);
        if (queued_handshakes == nullptr) {
            return close_with_error(SRT_ENOBUF);
        }
        const auto extracted = listener_inbox->extract_matching(
            {queued_handshakes.get(), setup_inbox_capacity}, initial.peer,
            caller_socket_id);
        for (std::size_t index = 0; index < extracted.copied; ++index) {
            (void)enqueue_setup_handshake(
                *setup_inbox, queued_handshakes[index]);
        }
    }

    const std::shared_ptr<RuntimeScheduler> scheduler =
        acquire_runtime_scheduler();
    if (scheduler == nullptr) {
        return close_with_error(SRT_ETHREAD);
    }
    std::shared_ptr<ListenerConnectionSetupActor> setup_actor;
    std::shared_ptr<ListenerSetupOperation> setup_operation;
    try {
        setup_actor = std::make_shared<ListenerConnectionSetupActor>(scheduler,
            listener_socket_id, setup_inbox, admission, configuration, 1U);
        setup_operation = std::make_shared<ListenerSetupOperation>(setup_actor);
    } catch (const std::bad_alloc&) {
        return close_with_error(SRT_ENOBUF);
    } catch (...) {
        return close_with_error(SRT_ESYSOBJ);
    }
    if (policy_rejected && !setup_actor->reject(policy_rejection)) {
        return close_with_error(SRT_ECONNSETUP);
    }
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    setup_actor->set_ag1_observations_for_testing(std::move(ag1_observations));
#endif
    setup_context->actor = setup_actor;
    setup_context->operation = setup_operation;

    bool listener_closed = false;
    bool setup_refused = false;
    std::shared_ptr<ResultContext> result_context;
    // This function is noexcept; a failed allocation refuses the setup.
    const auto admit_setup = [&]() noexcept {
        try {
            active_setups_.push_back(
                {.context = setup_context, .actor = setup_actor});
            return true;
        } catch (...) {
            return false;
        }
    };
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    std::shared_ptr<SetupContext> evicted_setup;
#endif
    {
        std::lock_guard lock(mutex_);
        listener_closed = closed_;
        if (!listener_closed) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            const bool parallel = setup_context->peer_authentication != nullptr;
            if (parallel) {
                IpEndpoint normalized = initial.peer;
                normalized.port = 0;
                if (normalized.is_ipv4_mapped_ipv6()) {
                    IpEndpoint v4;
                    std::copy_n(
                        normalized.address.begin() + 12, 4, v4.address.begin());
                    normalized = v4;
                } else if (normalized.is_ipv6()) {
                    std::fill(normalized.address.begin() + 8,
                        normalized.address.end(), std::uint8_t {0});
                }
                setup_context->normalized_source = normalized;
                setup_context->peer_auth_concurrent = true;

                const std::size_t per_source_limit =
                    static_cast<std::size_t>(std::clamp<std::int32_t>(
                        public_options.peer_auth_max_setup_per_ip, 1,
                        static_cast<std::int32_t>(
                            maximum_concurrent_peer_auth_setups)));

                bool has_serial = false;
                bool duplicate_key = false;
                std::size_t source_count = 0U;
                std::size_t oldest_stale_index = active_setups_.size();
                Clock::time_point oldest_stale_time {};
                for (std::size_t index = 0U; index < active_setups_.size();
                    ++index) {
                    const auto& active = active_setups_[index];
                    const auto& entry = active.context;
                    if (entry == nullptr)
                        continue;
                    if (!entry->peer_auth_concurrent) {
                        has_serial = true;
                        break;
                    }
                    if (entry->initial.peer == initial.peer
                        && entry->caller_socket_id == caller_socket_id) {
                        duplicate_key = true;
                        break;
                    }
                    if (entry->normalized_source == normalized) {
                        ++source_count;
                        const bool proof_verified =
                            entry->peer_proof_verified.load(
                                std::memory_order_acquire)
                            || (active.actor != nullptr
                                && active.actor->peer_proof_verified());
                        if (!proof_verified && origin >= entry->last_progress
                            && origin - entry->last_progress
                                >= peer_auth_stale_eviction_age
                            && (oldest_stale_index == active_setups_.size()
                                || entry->last_progress < oldest_stale_time)) {
                            oldest_stale_index = index;
                            oldest_stale_time = entry->last_progress;
                        }
                    }
                }
                if (!has_serial && !duplicate_key
                    && source_count >= per_source_limit
                    && oldest_stale_index < active_setups_.size()) {
                    evicted_setup = active_setups_[oldest_stale_index].context;
                    active_setups_.erase(active_setups_.begin()
                        + static_cast<std::ptrdiff_t>(oldest_stale_index));
                    --source_count;
                }
                if (has_serial || duplicate_key
                    || active_setups_.size()
                        >= maximum_concurrent_peer_auth_setups
                    || source_count >= per_source_limit) {
                    setup_refused = true;
                } else if (!admit_setup()) {
                    setup_refused = true;
                } else {
                    admission_paused_ = active_setups_.size()
                        >= maximum_concurrent_peer_auth_setups;
                    result_context = result_context_;
                }
            } else {
                bool has_serial = false;
                bool duplicate_key = false;
                for (const auto& active : active_setups_) {
                    const auto& entry = active.context;
                    if (entry == nullptr)
                        continue;
                    if (!entry->peer_auth_concurrent) {
                        has_serial = true;
                        break;
                    }
                    if (entry->initial.peer == initial.peer
                        && entry->caller_socket_id == caller_socket_id) {
                        duplicate_key = true;
                        break;
                    }
                }
                if (has_serial) {
                    listener_closed = true;
                } else if (duplicate_key
                    || active_setups_.size()
                        >= maximum_concurrent_peer_auth_setups) {
                    setup_refused = true;
                } else if (!admit_setup()) {
                    setup_refused = true;
                } else {
                    admission_paused_ = true;
                    result_context = result_context_;
                }
            }
#else
            {
                if (!active_setups_.empty()) {
                    listener_closed = true;
                } else if (!admit_setup()) {
                    setup_refused = true;
                } else {
                    admission_paused_ = true;
                    result_context = result_context_;
                }
            }
#endif
        }
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (evicted_setup != nullptr) {
        abandon_setup_context(evicted_setup);
    }
#endif
    {
        std::lock_guard lock(accepted->mutex);
        if (accepted->state == SRTS_CLOSING || accepted->state == SRTS_CLOSED) {
            setup_actor->close();
        } else {
            accepted->connect_handshake_operation = setup_operation;
        }
    }
    const auto abandon_start = [&](SRT_ERRNO error,
                                   int system_error = 0) -> SRTSOCKET {
        setup_actor->clear_result_ready_handler();
        setup_actor->close();
        setup_actor->stop();
        {
            std::lock_guard lock(accepted->mutex);
            if (accepted->connect_handshake_operation == setup_operation) {
                accepted->connect_handshake_operation.reset();
            }
        }
        {
            std::lock_guard lock(mutex_);
            const auto found = std::ranges::find_if(
                active_setups_, [&](const ActiveSetup& entry) {
                    return entry.context == setup_context;
                });
            if (found != active_setups_.end()) {
                active_setups_.erase(found);
                const bool can_resume = active_setups_.empty()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                    || (active_setups_.size()
                            < maximum_concurrent_peer_auth_setups
                        && std::ranges::all_of(active_setups_,
                            [](const ActiveSetup& entry) {
                                return entry.context != nullptr
                                    && entry.context->peer_auth_concurrent;
                            }))
#endif
                    ;
                if (can_resume) {
                    admission_paused_ = false;
                }
            }
        }
        setup_context->setup_route.reset();
        return close_with_error(error, system_error);
    };

    if (setup_refused || listener_closed || result_context == nullptr
        || !setup_actor->set_result_ready_handler(
            result_ready, std::move(result_context))) {
        return abandon_start(setup_refused
                ? SRT_ENOBUF
                : (listener_closed ? SRT_ESCLOSED : SRT_ETHREAD));
    }

    auto setup_expiry =
        origin + std::chrono::milliseconds {timeout_milliseconds};
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (setup_context->live_ag1_selection) {
        const auto ticket_deadline = std::chrono::nanoseconds {
            setup_context->live_ag1_selection->relay_ticket_deadline_ns};
        setup_expiry = std::min(setup_expiry,
            Clock::time_point {
                std::chrono::duration_cast<Clock::duration>(ticket_deadline)});
        setup_context->live_ag1_expiry = setup_expiry;
    }
#endif
    const ListenerConnectionSetupDispatchStatus started =
        setup_actor->start(setup_expiry);
    if (started != ListenerConnectionSetupDispatchStatus::completed) {
        return abandon_start(
            started == ListenerConnectionSetupDispatchStatus::full
                    || started
                        == ListenerConnectionSetupDispatchStatus::
                            allocation_failed
                ? SRT_ENOBUF
                : SRT_ETHREAD);
    }
    return accepted_handle;
}

struct ListenerRuntime::ResultContext {
    std::weak_ptr<ListenerRuntime> owner;
    RuntimeWorkExecutor::CoalescedNode coalesced {};
};

ListenerRuntime::ListenerRuntime(
    std::weak_ptr<SocketRecord> listener, std::size_t capacity)
    : listener_(std::move(listener))
    , accepts_(capacity)
{
}

ListenerRuntime::~ListenerRuntime()
{
    close();
}

bool ListenerRuntime::start() noexcept
{
    std::shared_ptr<SocketRecord> listener;
    std::shared_ptr<HandshakeInbox> inbox;
    std::uint64_t affinity = 0U;
    StatelessListenerHandshakeRouter::Configuration configuration;
    {
        std::lock_guard lock(mutex_);
        if (handshake_actor_ != nullptr) {
            return true;
        }
        if (closed_) {
            return false;
        }
        listener = listener_.lock();
        if (listener == nullptr) {
            closed_ = true;
            return false;
        }
        std::lock_guard listener_lock(listener->mutex);
        if (listener->state != SRTS_LISTENING
            || listener->listener_inbox == nullptr) {
            closed_ = true;
            return false;
        }
        inbox = listener->listener_inbox;
        affinity = listener->protocol_socket_id;
        configuration = {
            .listener_socket_id = listener->protocol_socket_id,
            .maximum_transmission_unit = static_cast<std::uint32_t>(
                listener->public_options.maximum_segment_size),
            .flow_window = advertised_flow_window(
                listener->native_options, listener->public_options),
            .encryption_field = static_cast<std::uint16_t>(
                encryption_field_for_key_length(listener->native_options
                        .configured_encryption_key_length())),
            .cookie_secret = listener->listener_cookie_secret,
        };
    }
    const std::shared_ptr<RuntimeScheduler> scheduler =
        acquire_runtime_scheduler();
    const std::shared_ptr<RuntimeWorkExecutor> work_executor =
        acquire_runtime_work_executor();
    if (scheduler == nullptr || work_executor == nullptr) {
        default_crypto_provider().secure_erase(configuration.cookie_secret);
        std::lock_guard lock(mutex_);
        closed_ = true;
        return false;
    }

    std::shared_ptr<ListenerHandshakeActor> actor;
    std::shared_ptr<ResultContext> result_context;
    try {
        actor = std::make_shared<ListenerHandshakeActor>(scheduler, affinity,
            std::move(inbox), configuration,
            std::clamp<std::size_t>(
                accepts_.snapshot().capacity * 2U, 16U, 4'096U),
            listener_cookie_time_window_for_actor);
        result_context = std::make_shared<ResultContext>();
        result_context->owner = weak_from_this();
        default_crypto_provider().secure_erase(configuration.cookie_secret);
    } catch (...) {
        default_crypto_provider().secure_erase(configuration.cookie_secret);
        std::lock_guard lock(mutex_);
        closed_ = true;
        return false;
    }

    bool listener_closed = false;
    {
        std::lock_guard lock(mutex_);
        listener_closed = closed_;
        if (!listener_closed) {
            handshake_actor_ = actor;
            work_executor_ = work_executor;
            result_context_ = result_context;
        }
    }
    if (listener_closed
        || !actor->set_result_ready_handler(result_ready, result_context)) {
        actor->close();
        actor->stop();
        std::lock_guard lock(mutex_);
        if (handshake_actor_ == actor) {
            handshake_actor_.reset();
            work_executor_.reset();
            result_context_.reset();
        }
        closed_ = true;
        return false;
    }
    const ListenerHandshakeDispatchStatus started = actor->start();
    if (started == ListenerHandshakeDispatchStatus::completed) {
        return true;
    }

    actor->clear_result_ready_handler();
    actor->stop();
    {
        std::lock_guard lock(mutex_);
        if (handshake_actor_ == actor) {
            handshake_actor_.reset();
            work_executor_.reset();
            result_context_.reset();
        }
        closed_ = true;
    }
    return false;
}

ListenerAcceptPublishStatus ListenerRuntime::publish(
    ListenerAcceptQueue::Reservation&& reservation,
    ListenerAcceptedConnection connection) noexcept
{
    const auto listener = listener_.lock();
    const ListenerAcceptPublishStatus status =
        accepts_.publish(std::move(reservation), connection,
            listener != nullptr ? &listener->pending_accepts : nullptr);
    if (status == ListenerAcceptPublishStatus::published) {
        // Only the listener's own readiness changed.
        if (listener != nullptr) {
            ReadinessSignal::notify(*listener->readiness_source);
        } else {
            ReadinessSignal::notify();
        }
    }
    return status;
}

SRTSOCKET ListenerRuntime::pop(bool blocking, IpEndpoint& peer) noexcept
{
    ListenerAcceptedConnection connection;
    const auto listener = listener_.lock();
    if (!accepts_.pop(blocking, connection,
            listener != nullptr ? &listener->pending_accepts : nullptr,
            listener != nullptr ? listener->readiness_source.get() : nullptr)) {
        return SRT_INVALID_SOCK;
    }
    peer = connection.peer;
    if (listener != nullptr) {
        ReadinessSignal::notify(*listener->readiness_source);
    } else {
        ReadinessSignal::notify();
    }
    return connection.handle;
}

void ListenerRuntime::result_ready(void* context) noexcept
{
    auto& result_context = *static_cast<ResultContext*>(context);
    const std::shared_ptr<ListenerRuntime> owner = result_context.owner.lock();
    if (owner != nullptr) {
        owner->request_result_work();
    }
}

void ListenerRuntime::run_result_task(void* context) noexcept
{
    auto& result_context = *static_cast<ResultContext*>(context);
    const std::shared_ptr<ListenerRuntime> owner = result_context.owner.lock();
    if (owner != nullptr) {
        owner->drain_results();
    }
}

void ListenerRuntime::request_result_work() noexcept
{
    std::shared_ptr<RuntimeWorkExecutor> executor;
    std::shared_ptr<ResultContext> context;
    std::shared_ptr<ListenerHandshakeActor> actor;
    {
        std::lock_guard lock(mutex_);
        if (closed_) {
            return;
        }
        result_work_pending_ = true;
        if (result_work_scheduled_) {
            return;
        }
        result_work_scheduled_ = true;
        executor = work_executor_;
        context = result_context_;
        actor = handshake_actor_;
    }
    RuntimeWorkExecutor::SubmitStatus submitted =
        executor != nullptr && context != nullptr
        ? executor->submit({
              .function = run_result_task,
              .context = context,
          })
        : RuntimeWorkExecutor::SubmitStatus::invalid;
    if (submitted == RuntimeWorkExecutor::SubmitStatus::accepted) {
        return;
    }
    if (submitted == RuntimeWorkExecutor::SubmitStatus::full) {
        submitted = executor->submit_coalesced(context->coalesced,
            {
                .function = run_result_task,
                .context = context,
            });
        if (submitted == RuntimeWorkExecutor::SubmitStatus::accepted) {
            bool cancel = false;
            {
                std::lock_guard lock(mutex_);
                cancel = closed_;
            }
            if (cancel && executor->cancel_coalesced(context->coalesced)) {
                std::lock_guard lock(mutex_);
                result_work_scheduled_ = false;
                result_work_pending_ = false;
            }
            return;
        }
    }

    std::vector<ActiveSetup> abandoned_setups;
    {
        std::lock_guard lock(mutex_);
        result_work_scheduled_ = false;
        result_work_pending_ = false;
        closed_ = true;
        admission_paused_ = false;
        abandoned_setups = std::move(active_setups_);
    }
    if (actor != nullptr) {
        actor->clear_result_ready_handler();
        actor->close();
    }
    for (const auto& abandoned : abandoned_setups) {
        abandon_setup_context(abandoned.context);
    }
    const auto listener = listener_.lock();
    accepts_.close(listener != nullptr ? &listener->pending_accepts : nullptr);
    result_idle_.notify_all();
    ReadinessSignal::notify();
}

void ListenerRuntime::drain_results() noexcept
{
    for (;;) {
        std::shared_ptr<ListenerHandshakeActor> actor;
        {
            std::lock_guard lock(mutex_);
            if (closed_) {
                result_work_active_ = false;
                result_work_thread_ = {};
                result_work_scheduled_ = false;
                result_work_pending_ = false;
                result_idle_.notify_all();
                return;
            }
            result_work_active_ = true;
            result_work_thread_ = std::this_thread::get_id();
            result_work_pending_ = false;
            actor = handshake_actor_;
        }

        bool keep_running = actor != nullptr;
        std::array<ActiveSetup, 64> setups {};
        std::size_t setup_count = 0U;
        {
            std::lock_guard lock(mutex_);
            for (const auto& active : active_setups_) {
                if (setup_count < setups.size()) {
                    setups[setup_count++] = active;
                }
            }
        }
        for (std::size_t index = 0U; index < setup_count; ++index) {
            const auto& entry = setups[index];
            if (!keep_running) {
                break;
            }
            if (entry.context == nullptr || entry.actor == nullptr) {
                continue;
            }
            ListenerConnectionSetupActorResult setup_result;
            while (keep_running && entry.actor->try_pop(setup_result)) {
                keep_running =
                    process_setup_result(entry.context, setup_result);
                std::lock_guard lock(mutex_);
                const auto still_active = std::ranges::any_of(
                    active_setups_, [&](const ActiveSetup& active) {
                        return active.context == entry.context;
                    });
                if (!still_active) {
                    break;
                }
            }
        }
        ListenerHandshakeActorResult result;
        while (keep_running && actor->try_pop(result)) {
            keep_running = process_result(result);
        }
        if (!keep_running) {
            finish_result_consumer();
        }

        std::unique_lock lock(mutex_);
        if (!closed_ && result_work_pending_) {
            result_work_pending_ = false;
            lock.unlock();
            continue;
        }
        result_work_active_ = false;
        result_work_thread_ = {};
        result_work_scheduled_ = false;
        result_work_pending_ = false;
        lock.unlock();
        result_idle_.notify_all();
        return;
    }
}

bool ListenerRuntime::process_result(
    const ListenerHandshakeActorResult& result) noexcept
{
    if (result.kind != ListenerHandshakeActorResultKind::step) {
        return false;
    }
    const auto listener = listener_.lock();
    if (listener == nullptr) {
        return false;
    }
    if (result.step.kind == ListenerHandshakeAdmissionStepKind::send) {
        std::shared_ptr<DatagramChannel> channel;
        {
            std::lock_guard lock(listener->mutex);
            if (listener->state != SRTS_LISTENING) {
                return false;
            }
            channel = listener->channel;
        }
        if (channel == nullptr) {
            return false;
        }
        (void)send_action(*channel, result.step.peer, result.step.response,
            result.step.destination_socket_id, Clock::now());
        const auto request =
            static_cast<std::uint32_t>(result.step.response.packet.request);
        if (request >= 1000U
            && request <= static_cast<std::uint32_t>(
                   std::numeric_limits<int>::max())) {
            const int reason =
                static_cast<int>(request < 2000U ? request - 1000U : request);
            log_listener_rejection(*listener, result.step.peer,
                result.step.destination_socket_id, reason);
        }
        return true;
    }
    if (result.step.kind != ListenerHandshakeAdmissionStepKind::admit) {
        return true;
    }

    std::shared_ptr<DatagramChannel> channel;
    {
        std::lock_guard lock(listener->mutex);
        if (listener->state != SRTS_LISTENING) {
            return false;
        }
        channel = listener->channel;
    }
    // Dispatch can select the listener inbox before setup registration, then
    // enqueue after the setup handoff drains it. Recheck the established route
    // before invoking admission policy or allocating another accepted socket.
    if (channel == nullptr
        || channel->replay_established_handshake(
               result.step.admission.conclusion)
            == DatagramChannel::HandshakeReplayResult::no_route) {
        const SRTSOCKET accepted = start_admitted_socket(
            listener, result.step.admission, Clock::now());
        if (accepted != SRT_INVALID_SOCK) {
            bool resume_intake = false;
            std::shared_ptr<ListenerHandshakeActor> actor;
            {
                std::lock_guard lock(mutex_);
                if (!admission_paused_) {
                    resume_intake = true;
                    actor = handshake_actor_;
                }
            }
            if (!resume_intake) {
                return true;
            }
            const bool resumed =
                actor != nullptr && actor->complete_admission();
            std::lock_guard lock(listener->mutex);
            return resumed && listener->state == SRTS_LISTENING;
        }
    }
    std::shared_ptr<ListenerHandshakeActor> actor;
    {
        std::lock_guard lock(mutex_);
        actor = handshake_actor_;
    }
    const bool resumed = actor != nullptr && actor->complete_admission();
    std::lock_guard lock(listener->mutex);
    return resumed && listener->state == SRTS_LISTENING;
}

bool ListenerRuntime::process_setup_result(
    const std::shared_ptr<SetupContext>& context,
    const ListenerConnectionSetupActorResult& result) noexcept
{
    if (context == nullptr || context->actor == nullptr
        || context->listener == nullptr || context->accepted == nullptr
        || context->channel == nullptr || context->setup_inbox == nullptr) {
        return finish_setup_context(context, false, SRT_ECONNSETUP);
    }
    if (result.kind != ListenerConnectionSetupActorResultKind::setup) {
        return finish_setup_context(context, false,
            result.failure == ListenerConnectionSetupDispatchStatus::full
                    || result.failure
                        == ListenerConnectionSetupDispatchStatus::
                            allocation_failed
                ? SRT_ENOBUF
                : SRT_ETHREAD);
    }
    const auto admitted_group =
        GroupRegistry::instance().find(context->group_admission.mirror.group);
    context->origin = group_timestamp_origin(admitted_group, context->origin);
    if (!listener_is_open(*context->listener)
        || socket_was_closed(*context->accepted)) {
        return finish_setup_context(context, false, SRT_ESCLOSED);
    }

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    bool proof_verified = false;
    {
        std::lock_guard lock(mutex_);
        if (result.peer_progress) {
            context->last_progress = Clock::now();
        }
        if (result.peer_proof_verified
            || context->actor->peer_proof_verified()) {
            context->peer_proof_verified.store(true, std::memory_order_release);
        } else if (result.unauthenticated_credit_bytes > 0U
            && context->unauthenticated_offer_credits
                < SetupContext::maximum_unauthenticated_offer_credits) {
            context->unauthenticated_bytes_received +=
                result.unauthenticated_credit_bytes;
            ++context->unauthenticated_offer_credits;
        }
        proof_verified =
            context->peer_proof_verified.load(std::memory_order_acquire);
    }
    {
        std::lock_guard lock(context->accepted->mutex);
        if (context->accepted->peer_setup_fixture
            && context->accepted->state == SRTS_CONNECTING)
            *context->accepted->peer_setup_fixture = result.peer_observation;
    }
    for (std::size_t i = 0; i < result.peer_datagram_count; ++i) {
        const auto view = result.peer_datagrams[i].view();
        if (!proof_verified) {
            const bool reserve_rejection =
                context->unauthenticated_bytes_sent > 0U;
            if (!context->can_send_unauthenticated(
                    view.size(), reserve_rejection)) {
                continue;
            }
            context->note_unauthenticated_sent(view.size());
        }
        const auto sent =
            context->channel->send_datagram(view, context->initial.peer);
        if (!sent)
            return finish_setup_context(
                context, false, SRT_ESOCKFAIL, sent.system_error);
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (result.live_ag1_prepared) {
        if (!context->live_ag1_selection)
            return finish_setup_context(context, false, SRT_ESECFAIL);
        const auto& selection = *context->live_ag1_selection;
        const auto& proof = *result.live_ag1_prepared;
        // SocketRegistry never reissues a child handle.
        const auto child_generation =
            static_cast<std::uint64_t>(context->accepted_handle);
        ag1::PreparedMember::Snapshot snapshot {};
        snapshot.relay_ticket_id = selection.relay_ticket_id;
        snapshot.attempt_id = child_generation;
        snapshot.member_generation = child_generation;
        snapshot.member_socket = context->accepted_handle;
        snapshot.listener_group_socket = SRT_INVALID_SOCK;
        snapshot.caller_group_id = selection.caller_group_id;
        snapshot.listener_group_id = selection.listener_group_id;
        snapshot.operation = selection.operation;
        snapshot.slot = selection.slot;
        std::memcpy(
            snapshot.verified_key_id, proof.key_id.data(), proof.key_id.size());
        std::memcpy(
            snapshot.context, selection.context, sizeof(snapshot.context));
        std::memcpy(snapshot.creation_id, proof.ids.creation.data(),
            proof.ids.creation.size());
        std::memcpy(snapshot.incarnation, proof.ids.incarnation.data(),
            proof.ids.incarnation.size());
        if (ag1::stage_live_ag1_prepared(context->accepted, snapshot,
                context->live_ag1_expiry,
                static_cast<SRTSOCKET>(context->listener->protocol_socket_id),
                proof.crypto)
            != ROBOTWEAX_SRT_PRIVATE_AG1_OK) {
            return finish_setup_context(context, false, SRT_ECONNSETUP);
        }
        const ConnectedNegotiation negotiation {
            .peer_srt_version =
                result.runtime.peer_extension_parameters.srt_version,
            .live_options = negotiate_live_options(context->response_parameters,
                result.runtime.peer_extension_parameters),
            .packet_filter = result.runtime.packet_filter,
            .peer_stream_id = result.runtime.peer_stream_id,
            .has_peer_stream_id = result.runtime.has_peer_stream_id,
            .peer_flow_window = result.runtime.peer_flow_window,
            .peer_identity = result.runtime.peer_identity,
        };
        std::shared_ptr<ag1::PreparedMember> prepared;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        std::shared_ptr<ag1::ReceiveObservations> ag1_observations;
#endif
        {
            std::lock_guard lock(context->accepted->mutex);
            prepared = context->accepted->live_ag1_prepared;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
            ag1_observations = context->accepted->ag1_receive_observations;
#endif
        }
        if (!prepared
            || !stage_connected_transport(*context->accepted,
                context->initial.peer, context->caller_socket_id,
                result.peer_handshake.packet.maximum_transmission_unit,
                negotiation))
            return finish_setup_context(context, false, SRT_ESCLOSED);

        auto receive_readiness =
            GroupRegistry::instance().staged_live_readiness(
                prepared->reservation());
        if (!receive_readiness)
            return finish_setup_context(context, false, SRT_ECONNSETUP);

        // Stop all setup ownership before moving the crypto session into the
        // runtime. The route swap and all failure-capable staging precede offer.
        context->actor->stop();
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (ag1_observations)
            ag1::run_promotion_hook(ag1::PromotionPhase::actor_stopped,
                context->accepted->protocol_socket_id);
#endif
        ConnectionRuntime::LiveAg1 live_member {prepared, proof.initial_request,
            proof.expiry, std::move(receive_readiness)
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
                              ,
            std::move(ag1_observations)
#endif
        };
        live_member.end = ag1::make_live_end_state();
        if (!live_member.end)
            return finish_setup_context(context, false, SRT_ENOBUF);
        {
            std::lock_guard lock(context->accepted->mutex);
            context->accepted->live_ag1_end = live_member.end;
        }
        if (attach_runtime(*context->accepted, context->channel,
                context->origin, microseconds_since(context->origin),
                result.peer_control.timestamp, nullptr, 0, context->setup_inbox,
                {}, {}, false, nullptr, {}, std::move(live_member))
            == SRT_ERROR) {
            const auto error = last_error();
            return finish_setup_context(context, false,
                static_cast<SRT_ERRNO>(error.code), error.system_error);
        }
        const bool resumed = finish_setup_context(context, true);
        if (resumed
            && ag1::offer_live_ag1_prepared(context->accepted)
                != ROBOTWEAX_SRT_PRIVATE_AG1_OK) {
            SocketRegistry::instance().close_failed(context->accepted_handle);
        }
        return resumed;
    }
#endif
    Clock::time_point ignored_retry_deadline = Clock::now();
    if (result.setup.outcome == ListenerConnectionSetupOutcome::connected) {
        if (!result.runtime.has_peer_extension_parameters
            || !result.has_peer_handshake) {
            return finish_setup_context(context, false, SRT_ECONNSETUP);
        }
        if ((!result.runtime.has_peer_group_membership
                || context->group_admission.first_member)
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            && !context->group_admission.deferred
#endif
        ) {
            const auto status =
                context->group_admission.accept_reservation.acquire();
            if (status != ListenerAcceptReserveStatus::reserved)
                return finish_setup_context(context, false,
                    status == ListenerAcceptReserveStatus::closed ? SRT_ESCLOSED
                                                                  : SRT_ENOBUF);
        }
        const ConnectedNegotiation negotiation {
            .peer_srt_version =
                result.runtime.peer_extension_parameters.srt_version,
            .live_options = negotiate_live_options(context->response_parameters,
                result.runtime.peer_extension_parameters),
            .packet_filter = result.runtime.packet_filter,
            .peer_stream_id = result.runtime.peer_stream_id,
            .has_peer_stream_id = result.runtime.has_peer_stream_id,
            .peer_flow_window = result.runtime.peer_flow_window,
            .peer_identity = result.runtime.peer_identity,
        };
        if (!stage_connected_transport(*context->accepted,
                context->initial.peer, context->caller_socket_id,
                result.peer_handshake.packet.maximum_transmission_unit,
                negotiation)) {
            return finish_setup_context(context, false, SRT_ESCLOSED);
        }
        GroupBoundRuntimeConfig group_bound_cfg {};
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        std::optional<std::uint32_t> immediate_group_commit_floor;
        std::shared_ptr<PreparedGroupMember> deferred_prepared_member;
        if (context->peer_authentication) {
            const auto now_time = Clock::now();
            const auto key =
                context->peer_authentication->peer_public_key(now_time);
            const auto agreed_flags =
                context->peer_authentication->agreed_flags(now_time);
            const bool is_ag1 =
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                context->live_ag1_selection.has_value();
#else
                false;
#endif
            const bool is_group_bound = context->peer_auth_group_bound;
            const bool is_deferred =
                is_group_bound && context->group_admission.deferred;
            bool policy_ok = false;
            std::uint32_t member_isn = 0U;
            {
                std::lock_guard lock(context->accepted->mutex);
                policy_ok = verify_peer_publication_policy(
                    context->accepted->native_options, key, agreed_flags, true,
                    is_ag1, is_group_bound);
                member_isn =
                    context->accepted->peer_connection_initial_sequence;
            }
            if (!policy_ok)
                return finish_setup_context(context, false, SRT_ESECFAIL);
            std::array<std::byte, 64> authenticated_peer {};
            std::copy(key.begin(), key.end(), authenticated_peer.begin());
            std::array<std::byte, 32> verified_key_id {};
            if (is_group_bound) {
                if (!result.runtime.has_peer_group_membership
                    || context->group_admission.mirror.group == SRT_INVALID_SOCK
                    || context->group_admission.member_generation == 0U
                    || default_crypto_provider().sha256(key, verified_key_id)
                        != Error::none
                    || !std::equal(verified_key_id.begin(),
                        verified_key_id.end(),
                        context->group_admission.peer_auth_key_id.begin())) {
                    return finish_setup_context(context, false, SRT_ESECFAIL);
                }
            }
            const KeyMaterialBuffer initial_peer_request =
                context->peer_authentication->initial_peer_key_request();
            auto crypto =
                context->peer_authentication->release_crypto(now_time);
            if (!crypto)
                return finish_setup_context(context, false, SRT_ESECFAIL);
            if (is_group_bound && !is_deferred) {
                std::uint32_t committed_floor = member_isn;
                if (!GroupRegistry::instance().commit_group_bound_member(
                        context->group_admission.mirror.group,
                        context->group_admission.mirror.generation,
                        context->accepted_handle,
                        context->group_admission.member_generation, member_isn,
                        verified_key_id, authenticated_peer, committed_floor)) {
                    return finish_setup_context(context, false, SRT_ESECFAIL);
                }
                immediate_group_commit_floor = committed_floor;
                group_bound_cfg.enabled = true;
                group_bound_cfg.caller = false;
                group_bound_cfg.member_id = context->accepted_handle;
                group_bound_cfg.member_generation =
                    context->group_admission.member_generation;
            } else if (is_deferred) {
                if (!context->group_admission_selection
                    || !context->group_admission_watch) {
                    return finish_setup_context(context, false, SRT_ESECFAIL);
                }
                ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1 snapshot {};
                snapshot.relay_ticket_id =
                    context->group_admission_selection->relay_ticket_id;
                snapshot.attempt_id =
                    static_cast<std::uint64_t>(context->accepted_handle);
                snapshot.member_generation =
                    context->group_admission.member_generation;
                snapshot.group_generation =
                    context->group_admission.mirror.generation;
                snapshot.member_socket = context->accepted_handle;
                snapshot.listener_group_socket =
                    context->group_admission.mirror.group;
                snapshot.caller_group_id =
                    context->group_admission.peer.group_id;
                snapshot.listener_group_id = static_cast<std::uint32_t>(
                    context->group_admission.mirror.group);
                snapshot.group_type = static_cast<std::uint32_t>(
                    compatible_group_type(context->group_admission.peer.type));
                snapshot.weight = context->group_admission.peer.weight;
                snapshot.agreed_flags = *agreed_flags;
                snapshot.first_member =
                    context->group_admission.first_member ? 1U : 0U;
                std::memcpy(snapshot.verified_key_id, verified_key_id.data(),
                    verified_key_id.size());
                std::memcpy(snapshot.verified_peer_public_key,
                    authenticated_peer.data(), authenticated_peer.size());
                const auto expiry = Clock::time_point {
                    std::chrono::duration_cast<Clock::duration>(
                        std::chrono::nanoseconds {
                            context->group_admission_selection
                                ->relay_ticket_deadline_ns})};
                deferred_prepared_member =
                    create_prepared_group_member(snapshot, member_isn, expiry,
                        context->group_admission_watch);
                if (!deferred_prepared_member) {
                    return finish_setup_context(context, false, SRT_ENOBUF);
                }
                group_bound_cfg.enabled = true;
                group_bound_cfg.caller = false;
                group_bound_cfg.member_id = context->accepted_handle;
                group_bound_cfg.member_generation =
                    context->group_admission.member_generation;
                group_bound_cfg.prepared_member = deferred_prepared_member;
                group_bound_cfg.initial_peer_key_request = initial_peer_request;
            }
            bool closed = false;
            {
                std::lock_guard lock(context->accepted->mutex);
                closed = context->accepted->state != SRTS_CONNECTING;
                if (!closed) {
                    context->accepted->crypto = std::move(crypto);
                    context->accepted->receiver_key_state =
                        CryptoState::secured;
                    context->accepted->authenticated_peer = authenticated_peer;
                    context->accepted->has_authenticated_peer = true;
                    if (deferred_prepared_member) {
                        context->accepted->group_prepared_member =
                            deferred_prepared_member;
                    }
                }
            }
            if (closed)
                return finish_setup_context(context, false, SRT_ESCLOSED);
            if (is_deferred) {
                if (!context->group_admission.activate(true)) {
                    return finish_setup_context(context, false, SRT_ESCLOSED);
                }
                context->actor->stop();
            }
        }
#endif
        const HandshakeAction* replay_response = nullptr;
        for (std::size_t index = 0; index < result.setup.hsv5_actions.size;
            ++index) {
            if (result.setup.hsv5_actions.values[index].kind
                == HandshakeActionKind::send) {
                replay_response = &result.setup.hsv5_actions.values[index];
            }
        }
        const auto now = microseconds_since(context->origin);
        // The admission origin and the saved CONCLUSION are the same clock sample.
        const auto timestamp = result.used_admitted_conclusion
            ? PacketTimestamp {result.peer_control.timestamp.value()
                  + static_cast<std::uint32_t>(now)}
            : result.peer_control.timestamp;
        if (attach_runtime(*context->accepted, context->channel,
                context->origin, now, timestamp, replay_response, 0U,
                context->setup_inbox, admitted_group,
                result.runtime.standby_rtt_identity, false, nullptr,
                std::move(group_bound_cfg))
            == SRT_ERROR) {
            const ErrorState error = last_error();
            return finish_setup_context(context, false,
                static_cast<SRT_ERRNO>(error.code), error.system_error);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (context->peer_authentication) {
            if (deferred_prepared_member) {
                context->group_admission.detach_for_deferred();
                const bool resumed = finish_setup_context(context, true);
                if (resumed
                    && context->group_admission_watch->enqueue(
                           deferred_prepared_member)
                        != ROBOTWEAX_SRT_GROUP_ADMISSION_OK) {
                    SocketRegistry::instance().close_failed(
                        context->accepted_handle);
                }
                return resumed;
            }
            std::shared_ptr<ConnectionRuntime> runtime;
            {
                std::lock_guard lock(context->accepted->mutex);
                runtime = context->accepted->runtime;
            }
            if (!runtime)
                return finish_setup_context(context, false, SRT_ESCLOSED);
            if (immediate_group_commit_floor.has_value()) {
                runtime->notify_group_bound_committed(
                    SequenceNumber {*immediate_group_commit_floor});
            }
            for (const auto& envelope : result.early_data) {
                const auto packet = decode_packet(
                    std::span {envelope.bytes}.first(envelope.size));
                if (packet)
                    runtime->process_packet(packet.packet, envelope.peer);
            }
            publish_connected_state(*context->accepted, SRTS_CONNECTED);
            if (context->peer_auth_group_bound
                && !context->group_admission.activate()) {
                return finish_setup_context(context, false, SRT_ESCLOSED);
            }
            return finish_setup_context(context, true);
        }
#endif
        publish_connected_state(*context->accepted, SRTS_CONNECTED);
        if (result.runtime.has_peer_group_membership
            && !context->group_admission.activate()) {
            return finish_setup_context(context, false, SRT_ESCLOSED);
        }
        if (admitted_group && context->group_admission.coordinated) {
            // Bonding and uncoordinated dispatch members have no coordinator
            // to join and keep their admission path and error codes.
            // Serialize final ownership with POST setters. After publication
            // only application I/O flags may change on this member.
            std::lock_guard option_lock(context->accepted->option_mutex);
            std::shared_ptr<ConnectionRuntime> runtime;
            {
                std::lock_guard lock(context->accepted->mutex);
                runtime = context->accepted->runtime;
            }
            const auto& admission = context->group_admission;
            if (!GroupRegistry::instance().activate_coordinated_member(
                    admission.mirror.group, admission.mirror.generation,
                    admission.member_handle, admission.member_generation,
                    runtime))
                return finish_setup_context(context, false, SRT_ECONNSETUP);
            std::lock_guard lock(context->accepted->mutex);
            context->accepted->coordinated_member =
                context->accepted->public_options.multicast_coordinated;
        }
        const ActionResult actions = apply_actions(
            *context->channel, context->initial.peer, context->caller_socket_id,
            result.setup.hsv5_actions, context->origin, ignored_retry_deadline
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
            ,
            &context->conclusions
#endif
        );
        if (actions.outcome == ActionOutcome::io_error) {
            return finish_setup_context(
                context, false, SRT_ESOCKFAIL, actions.system_error);
        }
        if (actions.outcome != ActionOutcome::connected) {
            return finish_setup_context(context, false, SRT_ECONNSETUP);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (context->capture_conclusions) {
            auto frozen = context->conclusions.freeze(false,
                context->accepted->protocol_socket_id,
                context->caller_socket_id);
            std::shared_ptr<ConnectionRuntime> runtime;
            {
                std::lock_guard lock(context->accepted->mutex);
                runtime = context->accepted->runtime;
            }
            if (!runtime || !frozen
                || !runtime->publish_hybrid_conclusions(
                    std::move(frozen), false))
                return finish_setup_context(context, false, SRT_ECONNSETUP);
        }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        std::shared_ptr<const hybrid::StartupOptions> startup;
        std::shared_ptr<ConnectionRuntime> startup_runtime;
        SRTSOCKET startup_group = SRT_INVALID_SOCK;
        {
            std::lock_guard lock(context->accepted->mutex);
            startup = context->accepted->hybrid_startup_options;
            startup_runtime = context->accepted->runtime;
            startup_group = context->accepted->group_id;
        }
        if (startup) {
            const auto record = GroupRegistry::instance().find(startup_group);
            std::shared_ptr<GroupSendCoordinator> actor;
            if (record) {
                std::lock_guard lock(record->mutex);
                if (record->dispatch)
                    actor = record->dispatch->coordinator;
            }
            if (!actor)
                return finish_setup_context(context, false, SRT_ECONNSETUP);
            auto session =
                hybrid::StartupSession::start(startup_runtime, startup, actor,
                    hybrid::NativeService::monotonic_now()
                        + startup->admission_timeout_us);
            if (!session)
                return finish_setup_context(context, false, SRT_ECONNSETUP);
            {
                std::lock_guard lock(context->accepted->mutex);
                context->accepted->hybrid_startup_session = std::move(session);
            }
        }
#endif
        return finish_setup_context(context, true);
    }

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    const bool gate_action_budget =
        (context->peer_authentication != nullptr || context->policy_rejected)
        && !proof_verified;
    const auto allow_action_send =
        +[](std::size_t bytes, void* opaque) noexcept -> bool {
        auto* setup = static_cast<SetupContext*>(opaque);
        if (!setup->can_send_unauthenticated(bytes)) {
            return false;
        }
        setup->note_unauthenticated_sent(bytes);
        return true;
    };
#endif
    const ActionResult actions = apply_actions(
        *context->channel, context->initial.peer, context->caller_socket_id,
        result.setup.hsv5_actions, context->origin, ignored_retry_deadline
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        ,
        &context->conclusions
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        ,
        gate_action_budget ? allow_action_send : nullptr,
        gate_action_budget ? context.get() : nullptr
#endif
    );
    if (actions.outcome == ActionOutcome::io_error) {
        return finish_setup_context(
            context, false, SRT_ESOCKFAIL, actions.system_error);
    }
    if (result.setup.outcome == ListenerConnectionSetupOutcome::running) {
        if (actions.outcome == ActionOutcome::failed
            || actions.outcome == ActionOutcome::rejected) {
            return finish_setup_context(context, false, SRT_ECONNSETUP);
        }
        if (!context->actor->complete_result()) {
            return finish_setup_context(context, false, SRT_ETHREAD);
        }
        return true;
    }
    if (result.setup.outcome == ListenerConnectionSetupOutcome::rejected) {
        log_listener_rejection(*context->listener, context->initial.peer,
            context->caller_socket_id, result.setup.rejection_reason);
        return finish_setup_context(context, false,
            context->group_admission.accept_error != SRT_SUCCESS
                ? context->group_admission.accept_error
                : (context->policy_rejected ? context->policy_error
                                            : SRT_ECONNREJ));
    }
    if (result.setup.outcome == ListenerConnectionSetupOutcome::timed_out) {
        return finish_setup_context(context, false, SRT_ENOSERVER);
    }
    if (result.setup.outcome == ListenerConnectionSetupOutcome::closed) {
        return finish_setup_context(context, false, SRT_ESCLOSED);
    }
    return finish_setup_context(context, false,
        result.setup.error == Error::unsupported ? SRT_ECONNREJ
                                                 : SRT_ECONNSETUP);
}

bool ListenerRuntime::finish_setup_context(
    const std::shared_ptr<SetupContext>& context, bool connected,
    SRT_ERRNO error, int system_error) noexcept
{
    if (context == nullptr) {
        return false;
    }
    if (context->actor != nullptr) {
        context->actor->clear_result_ready_handler();
        if (!connected) {
            context->actor->close();
        }
        context->actor->stop();
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (!connected && context->peer_authentication)
        context->peer_authentication->abort();
#endif
    if (context->accepted != nullptr) {
        std::lock_guard lock(context->accepted->mutex);
        if (context->accepted->connect_handshake_operation
            == context->operation) {
            context->accepted->connect_handshake_operation.reset();
        }
    }
    std::shared_ptr<ListenerHandshakeActor> handshake_actor;
    bool listener_closed = false;
    bool resume_intake = false;
    {
        std::lock_guard lock(mutex_);
        const auto found =
            std::ranges::find_if(active_setups_, [&](const ActiveSetup& entry) {
                return entry.context == context;
            });
        if (found == active_setups_.end()) {
            return false;
        }
        active_setups_.erase(found);
        handshake_actor = handshake_actor_;
        listener_closed = closed_;
        if (admission_paused_ && !closed_) {
            const bool can_resume = active_setups_.empty()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                || (active_setups_.size() < maximum_concurrent_peer_auth_setups
                    && std::ranges::all_of(active_setups_,
                        [](const ActiveSetup& entry) {
                            return entry.context != nullptr
                                && entry.context->peer_auth_concurrent;
                        }))
#endif
                ;
            if (can_resume) {
                admission_paused_ = false;
                resume_intake = true;
            }
        }
    }
    context->setup_route.reset();
    if (!connected) {
        SocketRegistry::instance().close(context->accepted_handle);
        context->group_admission.rollback();
        (void)fail_accept(error, system_error);
    }

    const bool resumed = !listener_closed && handshake_actor != nullptr
        && (!resume_intake || handshake_actor->complete_admission());
    const bool listener_open =
        context->listener != nullptr && listener_is_open(*context->listener);
    if (!resumed || !listener_open) {
        if (connected) {
            SocketRegistry::instance().close(context->accepted_handle);
            context->group_admission.rollback();
        }
        return false;
    }
    if (!connected) {
        return true;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (context->live_ag1_selection) {
        context->group_admission.commit();
        return true; // Committed live members use only the private watch.
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (context->group_admission.deferred) {
        return true; // Deferred GROUP_BOUND members publish only via their watch.
    }
#endif

    IpEndpoint peer;
    SRTSOCKET public_handle = context->accepted_handle;
    bool publish_accept = true;
    const auto record =
        SocketRegistry::instance().find(context->accepted_handle);
    if (record == nullptr) {
        context->group_admission.rollback();
        return true;
    }
    context->group_admission.commit();
    {
        std::lock_guard lock(record->mutex);
        peer = record->peer_endpoint;
        if (record->group_id != SRT_INVALID_SOCK) {
            public_handle = record->group_id;
            publish_accept = record->group_accept_result;
        }
    }
    if (!publish_accept) {
        return true;
    }
    const ListenerAcceptPublishStatus published =
        publish(std::move(context->group_admission.accept_reservation),
            {
                .handle = public_handle,
                .peer = peer,
            });
    if (published == ListenerAcceptPublishStatus::published) {
        return true;
    }
    if (is_group_handle(public_handle)) {
        GroupRegistry::instance().close(public_handle);
    } else {
        SocketRegistry::instance().close(public_handle);
    }
    return published != ListenerAcceptPublishStatus::closed;
}

void ListenerRuntime::abandon_setup_context(
    const std::shared_ptr<SetupContext>& context) noexcept
{
    if (context == nullptr) {
        return;
    }
    if (context->actor != nullptr) {
        context->actor->clear_result_ready_handler();
        context->actor->close();
        context->actor->stop();
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (context->peer_authentication)
        context->peer_authentication->abort();
#endif
    if (context->accepted != nullptr) {
        std::lock_guard lock(context->accepted->mutex);
        if (context->accepted->connect_handshake_operation
            == context->operation) {
            context->accepted->connect_handshake_operation.reset();
        }
    }
    context->setup_route.reset();
    SocketRegistry::instance().close(context->accepted_handle);
    context->group_admission.rollback();
}

void ListenerRuntime::finish_result_consumer() noexcept
{
    std::shared_ptr<ListenerHandshakeActor> actor;
    std::shared_ptr<RuntimeWorkExecutor> executor;
    std::shared_ptr<ResultContext> result_context;
    std::vector<ActiveSetup> abandoned_setups;
    {
        std::lock_guard lock(mutex_);
        closed_ = true;
        admission_paused_ = false;
        actor = handshake_actor_;
        executor = work_executor_;
        result_context = result_context_;
        abandoned_setups = std::move(active_setups_);
    }
    if (actor != nullptr) {
        actor->clear_result_ready_handler();
    }
    if (executor != nullptr && result_context != nullptr) {
        (void)executor->cancel_coalesced(result_context->coalesced);
    }
    for (const auto& abandoned : abandoned_setups) {
        abandon_setup_context(abandoned.context);
    }
    const auto listener = listener_.lock();
    accepts_.close(listener != nullptr ? &listener->pending_accepts : nullptr);
    ReadinessSignal::notify();
}

void ListenerRuntime::close() noexcept
{
    std::shared_ptr<ListenerHandshakeActor> actor;
    std::shared_ptr<RuntimeWorkExecutor> executor;
    std::shared_ptr<ResultContext> result_context;
    std::array<ActiveSetup, 64> closing_setups {};
    std::size_t closing_count = 0U;
    {
        std::lock_guard lock(mutex_);
        closed_ = true;
        admission_paused_ = false;
        actor = handshake_actor_;
        executor = work_executor_;
        result_context = result_context_;
        for (const auto& active : active_setups_) {
            if (closing_count < closing_setups.size()) {
                closing_setups[closing_count++] = active;
            }
        }
    }
    if (actor != nullptr) {
        actor->clear_result_ready_handler();
        actor->close();
    }
    if (executor != nullptr && result_context != nullptr
        && executor->cancel_coalesced(result_context->coalesced)) {
        std::lock_guard lock(mutex_);
        result_work_scheduled_ = false;
        result_work_pending_ = false;
    }
    for (std::size_t index = 0U; index < closing_count; ++index) {
        if (closing_setups[index].actor != nullptr) {
            closing_setups[index].actor->close();
        }
    }
    const auto listener = listener_.lock();
    accepts_.close(listener != nullptr ? &listener->pending_accepts : nullptr);
    {
        std::unique_lock lock(mutex_);
        if (result_work_active_
            && result_work_thread_ != std::this_thread::get_id()) {
            result_idle_.wait(lock, [this] {
                return !result_work_active_;
            });
        }
    }
    if (actor != nullptr) {
        actor->stop();
    }
    std::vector<ActiveSetup> abandoned_setups;
    {
        std::lock_guard lock(mutex_);
        if (handshake_actor_ == actor) {
            handshake_actor_.reset();
        }
        abandoned_setups = std::move(active_setups_);
        work_executor_.reset();
        result_context_.reset();
    }
    for (std::size_t index = 0U; index < closing_count; ++index) {
        if (closing_setups[index].actor != nullptr) {
            closing_setups[index].actor->stop();
        }
    }
    for (const auto& abandoned : abandoned_setups) {
        abandon_setup_context(abandoned.context);
    }

    ListenerAcceptedConnection abandoned;
    while (accepts_.pop(false, abandoned,
        listener != nullptr ? &listener->pending_accepts : nullptr)) {
        if (is_group_handle(abandoned.handle)) {
            GroupRegistry::instance().close(abandoned.handle);
        } else {
            SocketRegistry::instance().close(abandoned.handle);
        }
    }
    ReadinessSignal::notify();
}

SRTSOCKET accept_socket(
    std::shared_ptr<SocketRecord> listener,
    sockaddr* peer_name,
    int* peer_name_size) noexcept
{
    if (peer_name != nullptr && peer_name_size == nullptr) {
        return fail_accept(SRT_EINVPARAM);
    }
    if (listener == nullptr) {
        return fail_accept(SRT_EINVSOCK);
    }

    std::shared_ptr<ListenerRuntime> runtime;
    bool blocking = true;
    IpAddressFamily family = IpAddressFamily::ipv4;
    {
        std::lock_guard lock(listener->mutex);
        if (listener->state == SRTS_CLOSED) {
            return fail_accept(SRT_EINVSOCK);
        }
        if (listener->state != SRTS_LISTENING) {
            return fail_accept(SRT_ENOLISTEN);
        }
        runtime = listener->listener_runtime;
        blocking = listener->public_options.receive_synchronous;
        family = listener->local_endpoint.family;
    }
    if (peer_name != nullptr
        && *peer_name_size < socket_address_size(family)) {
        return fail_accept(SRT_EINVPARAM);
    }
    if (runtime == nullptr) {
        return fail_accept(SRT_EUNBOUNDSOCK);
    }

    IpEndpoint peer;
    const SRTSOCKET accepted = runtime->pop(blocking, peer);
    if (accepted == SRT_INVALID_SOCK) {
        std::lock_guard lock(listener->mutex);
        return fail_accept(listener->state == SRTS_LISTENING
                ? SRT_EASYNCRCV
                : SRT_ESCLOSED);
    }
    if (peer_name != nullptr
        && write_ip_endpoint(
            peer, peer_name, peer_name_size) == SRT_ERROR) {
        SocketRegistry::instance().close(accepted);
        return SRT_INVALID_SOCK;
    }
    return accepted;
}

SRTSOCKET accept_bond_sockets(
    const SRTSOCKET* listeners, int listener_count,
    std::int64_t timeout_milliseconds) noexcept
{
    if (listeners == nullptr || listener_count < 1
        || timeout_milliseconds < -1) {
        return fail_accept(SRT_EINVPARAM);
    }

    struct BondListener {
        SRTSOCKET handle = SRT_INVALID_SOCK;
        std::shared_ptr<SocketRecord> socket;
        std::shared_ptr<ListenerRuntime> runtime;
    };

    std::vector<BondListener> bonded;
    try {
        bonded.reserve(static_cast<std::size_t>(listener_count));
        for (int index = 0; index < listener_count; ++index) {
            const SRTSOCKET handle = listeners[index];
            const auto socket =
                SocketRegistry::instance().find(handle);
            if (socket == nullptr || is_group_handle(handle)) {
                return fail_accept(SRT_EINVSOCK);
            }
            std::shared_ptr<ListenerRuntime> runtime;
            {
                std::lock_guard lock(socket->mutex);
                if (listener_count > 1
                    && socket->public_options.multicast_independent)
                    return fail_accept(SRT_EINVOP);
                if (socket->state == SRTS_CLOSING
                    || socket->state == SRTS_CLOSED) {
                    return fail_accept(SRT_EINVSOCK);
                }
                if (socket->state != SRTS_LISTENING) {
                    return fail_accept(SRT_ENOLISTEN);
                }
                runtime = socket->listener_runtime;
            }
            if (runtime == nullptr) {
                return fail_accept(SRT_ENOLISTEN);
            }
            bonded.push_back({handle, socket, std::move(runtime)});
        }
        std::sort(bonded.begin(), bonded.end(),
            [](const BondListener& left, const BondListener& right) {
                return left.handle < right.handle;
            });
        bonded.erase(std::unique(
            bonded.begin(), bonded.end(),
            [](const BondListener& left, const BondListener& right) {
                return left.handle == right.handle;
            }), bonded.end());
    } catch (const std::bad_alloc&) {
        return fail_accept(SRT_ENOBUF);
    } catch (...) {
        return fail_accept(SRT_ESYSOBJ);
    }

    {
        std::lock_guard coordinator_lock(accept_bond_scope_mutex);
        std::uint64_t scope = 0U;
        for (const auto& listener : bonded) {
            std::lock_guard lock(listener.socket->mutex);
            const std::uint64_t current =
                listener.socket->accept_bond_scope;
            if (current == 0U) {
                continue;
            }
            if (scope != 0U && scope != current) {
                // Joining two active domains would make already admitted
                // mirror groups ambiguous. Require an explicit clean
                // listener set instead of silently merging ownership.
                return fail_accept(SRT_EINVOP);
            }
            scope = current;
        }
        if (scope == 0U) {
            scope = allocate_accept_bond_scope();
        }
        // Mirrors admitted before this call joined no bond. Move them into
        // it so members arriving on another bonded listener share them.
        std::vector<SRTSOCKET> handles;
        try {
            handles.reserve(bonded.size());
            for (const auto& listener : bonded)
                handles.push_back(listener.handle);
        } catch (...) {
            return fail_accept(SRT_ENOBUF);
        }
        if (!GroupRegistry::instance().bond_listeners(handles, scope)) {
            return fail_accept(SRT_ENOBUF);
        }
        // Publish coordinator metadata only after admission and migration
        // have committed together under the registry lock.
        for (const auto& listener : bonded) {
            std::lock_guard lock(listener.socket->mutex);
            listener.socket->accept_bond_scope = scope;
        }
    }

    const Clock::time_point deadline = [&] {
        if (timeout_milliseconds < 0) {
            return Clock::time_point::max();
        }
        const Clock::time_point now = Clock::now();
        const auto maximum = std::chrono::duration_cast<
            std::chrono::milliseconds>(
            Clock::time_point::max() - now).count();
        return now
            + std::chrono::milliseconds {
                std::min<std::int64_t>(timeout_milliseconds, maximum)};
    }();

    std::optional<ReadinessObserver> observer;
    std::vector<std::unique_ptr<ReadinessWatch>> watches;
    bool use_legacy_signal = false;
    for (;;) {
        const std::uint64_t generation = use_legacy_signal
            ? ReadinessSignal::generation()
            : (observer.has_value() ? observer->arm_wait() : 0U);
        for (const auto& listener : bonded) {
            {
                std::lock_guard lock(listener.socket->mutex);
                if (listener.socket->state == SRTS_CLOSING
                    || listener.socket->state == SRTS_CLOSED) {
                    return fail_accept(SRT_EINVSOCK);
                }
                if (listener.socket->state != SRTS_LISTENING
                    || listener.socket->listener_runtime
                        != listener.runtime) {
                    return fail_accept(SRT_ENOLISTEN);
                }
            }
            IpEndpoint peer;
            const SRTSOCKET accepted =
                listener.runtime->pop(false, peer);
            if (accepted != SRT_INVALID_SOCK) {
                return accepted;
            }
        }

        if (timeout_milliseconds >= 0
            && Clock::now() >= deadline) {
            return fail_accept(SRT_ETIMEOUT);
        }
        if (use_legacy_signal) {
            ReadinessSignal::wait_until(generation, deadline);
        } else if (!observer.has_value()) {
            try {
                observer.emplace();
                watches.reserve(bonded.size());
                for (const auto& listener : bonded) {
                    auto watch = std::make_unique<ReadinessWatch>(
                        *observer, listener.handle, false);
                    (void)watch->bind(listener.socket->readiness_source);
                    watches.push_back(std::move(watch));
                }
            } catch (...) {
                watches.clear();
                observer.reset();
                use_legacy_signal = true;
            }
        } else {
            observer->wait_until(generation, deadline);
        }
    }
}

int get_peer_name(
    SocketRecord& socket, sockaddr* name, int* name_size) noexcept
{
    if (name == nullptr || name_size == nullptr) {
        return fail(SRT_EINVPARAM);
    }
    std::lock_guard lock(socket.mutex);
    if (socket.state == SRTS_CLOSED) {
        return fail(SRT_EINVSOCK);
    }
    if (socket.state != SRTS_CONNECTED || !socket.has_peer_endpoint) {
        return fail(SRT_ENOCONN);
    }
    return write_ip_endpoint(socket.peer_endpoint, name, name_size);
}

} // namespace robotweax::srt::compat
