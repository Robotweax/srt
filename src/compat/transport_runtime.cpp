#include "compat/group_receive_retention.hpp"
#include "compat/transport_runtime.hpp"
#include "compat/connect_callback_executor.hpp"
#include "compat/group_runtime_admission.hpp"
#include "null_packet_deletion.hpp"
#include "compat/submillisecond_pacing_platform.hpp"

#include "robotweax/srt/parity_policy.hpp"
#include "robotweax/srt/codec.hpp"
#include "compat/readiness.hpp"
#include "compat/group_registry.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "compat/group_prepared_admission.hpp"
#endif
#include "compat/message_io.hpp"
#include "compat/runtime_scheduler_service.hpp"
#include "compat/runtime_work_executor_service.hpp"
#include "sender_drop_trace.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
#include "member_filter.hpp"
#endif

#include <algorithm>
#include <atomic>
#include <limits>
#include <new>
#include <stdexcept>
#include <thread>

namespace robotweax::srt::compat {
namespace {
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
// Set only while process_packet is on this thread's stack for an eligible
// AG1 arrival; the reliability path reports whether the buffer stored it.
thread_local bool* ag1_kept_sink = nullptr;
#endif

[[nodiscard]] std::uint64_t next_channel_affinity() noexcept
{
    // Aligned object addresses would collapse onto one shard under modulo
    // placement. A process-local sequence distributes channel ownership.
    static std::atomic<std::uint64_t> next_affinity {0U};
    return next_affinity.fetch_add(1U, std::memory_order_relaxed);
}

constexpr std::size_t maximum_send_batch = 64;
constexpr std::size_t maximum_connection_polls = 64;
constexpr std::uint64_t maximum_transient_send_retry_microseconds = 5'000'000U;

// The stack refused this datagram for its size, so a retry cannot succeed.
// libsrt 1.5.7 loses such a datagram and keeps the connection; the loss is
// then repaired or dropped like any other.
[[nodiscard]] bool refused_for_size(const UdpIoResult& sent) noexcept
{
    return sent.error == Error::io_error
        && UdpSocket::is_datagram_too_large_error(sent.system_error);
}

[[nodiscard]] bool has_valid_runtime_key_material_payload(
    std::uint16_t subtype, std::span<const std::byte> payload) noexcept
{
    if (subtype == key_material_request_subtype) {
        return static_cast<bool>(decode_key_material(payload));
    }
    if (subtype != key_material_response_subtype) {
        return true;
    }
    if (payload.size() != sizeof(std::uint32_t)) {
        return static_cast<bool>(decode_key_material(payload));
    }
    return decode_key_material_state(payload).has_value();
}

[[nodiscard]] std::size_t effective_receive_capacity(
    const ConnectionRuntime::Configuration& configuration) noexcept
{
    return std::min<std::size_t>(
        configuration.options.receive_buffer_packets(),
        configuration.flow_window_packets);
}

[[nodiscard]] std::size_t effective_peer_flow_window(
    const ConnectionRuntime::Configuration& configuration) noexcept
{
    return configuration.peer_flow_window_packets != 0U
        ? configuration.peer_flow_window_packets
        : configuration.flow_window_packets;
}

[[nodiscard]] std::size_t effective_application_payload_size(
    const ConnectionRuntime::Configuration& configuration) noexcept
{
    const std::size_t configured = configuration.options.maximum_payload_size();
    if (configuration.crypto == nullptr
        || !configuration.crypto->authenticated_data_enabled()) {
        return configured;
    }
    const auto budget = configuration.options.payload_budget(
        configuration.peer.wire_family(), CryptoMode::aes_gcm);
    return budget
        ? std::min(configured,
              configuration.options.maximum_payload_size_limit(
                  configuration.peer.wire_family(), CryptoMode::aes_gcm))
        : configured;
}

[[nodiscard]] std::size_t effective_fec_payload_size(
    const ConnectionRuntime::Configuration& configuration,
    const std::shared_ptr<CryptoSession>& crypto) noexcept
{
    if (crypto == nullptr || !crypto->authenticated_data_enabled()) {
        return configuration.options.maximum_payload_size()
            + (configuration.npd_enabled ? 1U : 0U);
    }
    const auto budget = configuration.options.payload_budget(
        configuration.peer.wire_family(), CryptoMode::aes_gcm);
    if (!budget) {
        return configuration.options.maximum_payload_size()
            + (configuration.npd_enabled ? 1U : 0U);
    }
    const std::size_t plaintext =
        std::min(configuration.options.maximum_payload_size(),
            budget.maximum_plaintext_payload_size);
    return std::min(budget.maximum_wire_payload_size,
        plaintext + (configuration.npd_enabled ? 1U : 0U)
            + budget.authentication_tag_size);
}

[[nodiscard]] std::optional<ControlType> control_type(
    ReliabilityActionKind kind) noexcept
{
    switch (kind) {
    case ReliabilityActionKind::acknowledgement:
        return ControlType::acknowledgement;
    case ReliabilityActionKind::acknowledgement_of_ack:
        return ControlType::acknowledgement_of_ack;
    case ReliabilityActionKind::loss_report:
        return ControlType::negative_acknowledgement;
    case ReliabilityActionKind::drop_request:
        return ControlType::drop_request;
    case ReliabilityActionKind::keepalive:
        return ControlType::keepalive;
    case ReliabilityActionKind::shutdown:
        return ControlType::shutdown;
    }
    return std::nullopt;
}

[[nodiscard]] constexpr std::size_t saturated_multiply(
    std::size_t left, std::size_t right) noexcept
{
    return left != 0U
            && right > std::numeric_limits<std::size_t>::max() / left
        ? std::numeric_limits<std::size_t>::max()
        : left * right;
}

[[nodiscard]] constexpr std::size_t saturated_add(
    std::size_t left, std::size_t right) noexcept
{
    return left > std::numeric_limits<std::size_t>::max() - right
        ? std::numeric_limits<std::size_t>::max()
        : left + right;
}

[[nodiscard]] std::uint64_t elapsed_microseconds(
    ConnectionRuntime::Clock::time_point origin,
    ConnectionRuntime::Clock::time_point at =
        ConnectionRuntime::Clock::now()) noexcept
{
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::microseconds>(at - origin)
            .count();
    return elapsed <= 0 ? 0U : static_cast<std::uint64_t>(elapsed);
}

[[nodiscard]] ConnectionRuntime::Clock::time_point
deadline_from_origin_microseconds(ConnectionRuntime::Clock::time_point origin,
    std::uint64_t target_microseconds) noexcept
{
    const auto remaining =
        std::chrono::duration_cast<std::chrono::microseconds>(
            ConnectionRuntime::Clock::time_point::max() - origin)
            .count();
    const auto bounded = std::min<std::uint64_t>(target_microseconds,
        remaining <= 0 ? 0U : static_cast<std::uint64_t>(remaining));
    return origin + std::chrono::microseconds {bounded};
}

[[nodiscard]] ConnectionRuntime::Clock::time_point
deadline_after_relative_microseconds(
    std::uint64_t now_microseconds,
    std::uint64_t target_microseconds) noexcept
{
    const auto steady_now = ConnectionRuntime::Clock::now();
    if (target_microseconds <= now_microseconds) {
        return steady_now;
    }
    const std::uint64_t requested =
        target_microseconds - now_microseconds;
    const auto remaining = std::chrono::duration_cast<
        std::chrono::microseconds>(
            ConnectionRuntime::Clock::time_point::max()
            - steady_now).count();
    const auto bounded = std::min<std::uint64_t>(
        requested,
        remaining <= 0
            ? 0U
            : static_cast<std::uint64_t>(remaining));
    return steady_now + std::chrono::microseconds{bounded};
}

[[nodiscard]] std::int64_t epoch_microseconds(
    ConnectionRuntime::Clock::time_point time) noexcept
{
    return std::chrono::duration_cast<std::chrono::microseconds>(
        time.time_since_epoch()).count();
}

[[nodiscard]] std::uint64_t message_expiration_microseconds(
    std::uint64_t now_microseconds,
    std::int64_t source_time_microseconds,
    std::int64_t origin_epoch_microseconds,
    std::int32_t ttl_milliseconds) noexcept
{
    if (ttl_milliseconds < 0) {
        return 0;
    }

    std::uint64_t ttl_origin_microseconds = now_microseconds;
    if (source_time_microseconds > 0) {
        const std::int64_t relative_source_time =
            source_time_microseconds - origin_epoch_microseconds;
        // Zero is reserved as the unlimited-TTL sentinel.
        ttl_origin_microseconds = relative_source_time > 0
            ? static_cast<std::uint64_t>(relative_source_time)
            : 1U;
    }

    const std::uint64_t ttl_microseconds =
        static_cast<std::uint64_t>(ttl_milliseconds) * 1'000U;
    if (ttl_origin_microseconds
        > std::numeric_limits<std::uint64_t>::max()
            - ttl_microseconds) {
        return std::numeric_limits<std::uint64_t>::max();
    }
    const std::uint64_t expiration =
        ttl_origin_microseconds + ttl_microseconds;
    return expiration == 0U ? 1U : expiration;
}

} // namespace

std::size_t HandshakeRouteKeyHash::operator()(
    const HandshakeRouteKey& key) const noexcept
{
    std::uint64_t packed_address = key.peer_socket_id;
    for (const std::uint8_t octet : key.peer.address) {
        packed_address = (packed_address * 1'099'511'628'211ULL)
            ^ static_cast<std::uint64_t>(octet);
    }
    packed_address = (packed_address * 1'099'511'628'211ULL)
        ^ static_cast<std::uint64_t>(key.peer.port);
    packed_address = (packed_address * 1'099'511'628'211ULL)
        ^ static_cast<std::uint64_t>(key.peer.scope_id);
    packed_address = (packed_address * 1'099'511'628'211ULL)
        ^ static_cast<std::uint64_t>(key.peer.family);
    return static_cast<std::size_t>(
        packed_address ^ (packed_address >> 32U));
}

HandshakeInbox::HandshakeInbox(std::size_t capacity)
    : capacity_(std::max<std::size_t>(capacity, 1U))
{
}

bool HandshakeInbox::push(const HandshakeEnvelope& envelope) noexcept
{
    ReadyFunction handler = nullptr;
    std::shared_ptr<void> handler_context;
    {
        std::lock_guard lock(mutex_);
        if (closed_ || size_ == capacity_) {
            return false;
        }
        if (size_ == entries_.size()) {
            const std::size_t next_size = entries_.empty()
                ? std::min<std::size_t>(capacity_, 16U)
                : std::min<std::size_t>(capacity_, entries_.size() * 2U);
            try {
                std::vector<HandshakeEnvelope> grown(next_size);
                for (std::size_t i = 0U; i < size_; ++i) {
                    grown[i] =
                        std::move(entries_[(head_ + i) % entries_.size()]);
                }
                entries_ = std::move(grown);
                head_ = 0U;
            } catch (...) {
                return false;
            }
        }
        const bool became_ready = size_ == 0U;
        entries_[(head_ + size_) % entries_.size()] = envelope;
        ++size_;
        if (became_ready && ready_handler_ != nullptr) {
            handler_context = ready_context_.lock();
            if (handler_context != nullptr) {
                handler = ready_handler_;
            }
        }
    }
    ready_.notify_one();
    // Queued handshake input changes no handle's readiness; only blocked
    // accept/connect loops re-check their state.
    ReadinessSignal::notify_waiters();
    if (handler != nullptr) {
        handler(handler_context.get());
    }
    return true;
}

InboxPopStatus HandshakeInbox::pop_for(
    HandshakeEnvelope& envelope,
    std::chrono::milliseconds timeout) noexcept
{
    std::unique_lock lock(mutex_);
    if (!ready_.wait_for(lock, timeout, [this] {
            return size_ != 0U || closed_;
        })) {
        return InboxPopStatus::timeout;
    }
    if (size_ == 0U) {
        return InboxPopStatus::closed;
    }
    envelope = entries_[head_];
    head_ = (head_ + 1U) % entries_.size();
    --size_;
    lock.unlock();
    ReadinessSignal::notify_waiters();
    return InboxPopStatus::received;
}

InboxPopStatus HandshakeInbox::pop_matching(HandshakeEnvelope& envelope,
    IpEndpoint peer, std::uint32_t peer_socket_id) noexcept
{
    std::unique_lock lock(mutex_);
    for (std::size_t offset = 0; offset < size_; ++offset) {
        const std::size_t index = (head_ + offset) % entries_.size();
        if (entries_[index].peer != peer
            || entries_[index].message.packet.socket_id != peer_socket_id) {
            continue;
        }
        envelope = entries_[index];
        for (std::size_t position = offset; position + 1U < size_; ++position) {
            const std::size_t destination =
                (head_ + position) % entries_.size();
            const std::size_t source =
                (head_ + position + 1U) % entries_.size();
            entries_[destination] = std::move(entries_[source]);
        }
        --size_;
        lock.unlock();
        ReadinessSignal::notify_waiters();
        return InboxPopStatus::received;
    }
    return closed_ ? InboxPopStatus::closed : InboxPopStatus::timeout;
}

HandshakeInbox::ExtractionResult HandshakeInbox::extract_matching(
    std::span<HandshakeEnvelope> output, IpEndpoint peer,
    std::uint32_t peer_socket_id) noexcept
{
    ExtractionResult result;
    std::unique_lock lock(mutex_);
    std::size_t retained = 0;
    const std::size_t original_size = size_;
    for (std::size_t offset = 0; offset < original_size; ++offset) {
        ++result.examined;
        auto& entry = entries_[(head_ + offset) % entries_.size()];
        if (entry.peer == peer
            && entry.message.packet.socket_id == peer_socket_id) {
            if (result.copied < output.size()) {
                output[result.copied++] = entry;
            } else {
                ++result.discarded;
            }
            continue;
        }
        if (retained != offset) {
            entries_[(head_ + retained) % entries_.size()] = std::move(entry);
            ++result.moved;
        }
        ++retained;
    }
    size_ = retained;
    lock.unlock();
    if (retained != original_size) {
        ReadinessSignal::notify_waiters();
    }
    return result;
}

bool HandshakeInbox::set_ready_handler(
    ReadyFunction function, std::weak_ptr<void> context) noexcept
{
    if (function == nullptr) {
        return false;
    }
    std::shared_ptr<void> handler_context = context.lock();
    if (handler_context == nullptr) {
        return false;
    }
    bool notify = false;
    {
        std::lock_guard lock(mutex_);
        if (ready_handler_ != nullptr) {
            return false;
        }
        ready_handler_ = function;
        ready_context_ = std::move(context);
        notify = size_ != 0U || closed_;
    }
    if (notify) {
        function(handler_context.get());
    }
    return true;
}

void HandshakeInbox::clear_ready_handler() noexcept
{
    std::lock_guard lock(mutex_);
    ready_handler_ = nullptr;
    ready_context_.reset();
}

bool HandshakeInbox::ready() noexcept
{
    std::lock_guard lock(mutex_);
    return size_ != 0U || closed_;
}

bool HandshakeInbox::empty() noexcept
{
    std::lock_guard lock(mutex_);
    return size_ == 0U;
}

void HandshakeInbox::close() noexcept
{
    ReadyFunction handler = nullptr;
    std::shared_ptr<void> handler_context;
    {
        std::lock_guard lock(mutex_);
        if (closed_) {
            return;
        }
        closed_ = true;
        if (ready_handler_ != nullptr) {
            handler_context = ready_context_.lock();
            if (handler_context != nullptr) {
                handler = ready_handler_;
            }
        }
    }
    ready_.notify_all();
    ReadinessSignal::notify();
    if (handler != nullptr) {
        handler(handler_context.get());
    }
}

DatagramInbox::DatagramInbox(std::size_t capacity)
    : capacity_(std::max<std::size_t>(capacity, 1U))
{
}

bool DatagramInbox::push(
    std::span<const std::byte> datagram,
    IpEndpoint peer) noexcept
{
    if (datagram.empty()
        || datagram.size()
            > DatagramEnvelope::maximum_size) {
        return false;
    }
    ReadyFunction handler = nullptr;
    std::shared_ptr<void> handler_context;
    {
        std::lock_guard lock(mutex_);
        if (closed_ || size_ == capacity_) {
            return false;
        }
        if (size_ == entries_.size()) {
            const std::size_t next_size = entries_.empty()
                ? std::min<std::size_t>(capacity_, 4U)
                : std::min<std::size_t>(capacity_, entries_.size() * 2U);
            try {
                std::vector<DatagramEnvelope> grown(next_size);
                for (std::size_t i = 0U; i < size_; ++i) {
                    grown[i] = entries_[(head_ + i) % entries_.size()];
                }
                entries_ = std::move(grown);
                head_ = 0U;
            } catch (...) {
                return false;
            }
        }
        const bool became_ready = size_ == 0U;
        const std::size_t tail = (head_ + size_) % entries_.size();
        DatagramEnvelope& envelope = entries_[tail];
        std::copy(datagram.begin(), datagram.end(), envelope.bytes.begin());
        envelope.size = datagram.size();
        envelope.peer = peer;
        ++size_;
        if (became_ready && ready_handler_ != nullptr) {
            handler_context = ready_context_.lock();
            if (handler_context != nullptr) {
                handler = ready_handler_;
            }
        }
    }
    ready_.notify_one();
    ReadinessSignal::notify_waiters();
    if (handler != nullptr) {
        handler(handler_context.get());
    }
    return true;
}

InboxPopStatus DatagramInbox::pop_for(
    DatagramEnvelope& envelope,
    std::chrono::milliseconds timeout) noexcept
{
    std::unique_lock lock(mutex_);
    if (!ready_.wait_for(lock, timeout, [this] {
            return size_ != 0U || closed_;
        })) {
        return InboxPopStatus::timeout;
    }
    if (size_ == 0U) {
        return InboxPopStatus::closed;
    }
    envelope = entries_[head_];
    head_ = (head_ + 1U) % entries_.size();
    --size_;
    lock.unlock();
    ReadinessSignal::notify_waiters();
    return InboxPopStatus::received;
}

bool DatagramInbox::set_ready_handler(
    ReadyFunction function, std::weak_ptr<void> context) noexcept
{
    if (function == nullptr) {
        return false;
    }
    std::shared_ptr<void> handler_context = context.lock();
    if (handler_context == nullptr) {
        return false;
    }
    bool notify = false;
    {
        std::lock_guard lock(mutex_);
        if (ready_handler_ != nullptr) {
            return false;
        }
        ready_handler_ = function;
        ready_context_ = std::move(context);
        notify = size_ != 0U || closed_;
    }
    if (notify) {
        function(handler_context.get());
    }
    return true;
}

void DatagramInbox::clear_ready_handler() noexcept
{
    std::lock_guard lock(mutex_);
    ready_handler_ = nullptr;
    ready_context_.reset();
}

bool DatagramInbox::ready() noexcept
{
    std::lock_guard lock(mutex_);
    return size_ != 0U || closed_;
}

void DatagramInbox::close() noexcept
{
    ReadyFunction handler = nullptr;
    std::shared_ptr<void> handler_context;
    {
        std::lock_guard lock(mutex_);
        if (closed_) {
            return;
        }
        closed_ = true;
        if (ready_handler_ != nullptr) {
            handler_context = ready_context_.lock();
            if (handler_context != nullptr) {
                handler = ready_handler_;
            }
        }
    }
    ready_.notify_all();
    ReadinessSignal::notify();
    if (handler != nullptr) {
        handler(handler_context.get());
    }
}

DatagramChannel::DatagramChannel(
    IpAddressFamily family) noexcept
    : socket(family)
{
}

DatagramChannel::DatagramChannel(
    UdpSocket acquired_socket) noexcept
    : socket(std::move(acquired_socket))
{
}

DatagramChannel::~DatagramChannel()
{
    stop();
    std::lock_guard lock(routes_mutex_);
    for (const auto& [id, route] : routes_) {
        if (route.multicast_binding != nullptr)
            route.runtime->revoke_multicast_ingress(route.multicast_binding);
    }
}

UdpIoResult DatagramChannel::send_datagram(
    std::span<const std::byte> bytes,
    IpEndpoint peer) noexcept
{
    std::lock_guard lock(send_mutex_);
    if (send_hook_ != nullptr) {
        return send_hook_(bytes, peer, send_hook_context_);
    }
    return socket.send_to(bytes, peer);
}

UdpIoResult DatagramChannel::try_send_monitoring_datagram(
    std::span<const std::byte> bytes, IpEndpoint peer) noexcept
{
    std::unique_lock lock(send_mutex_, std::try_to_lock);
    if (!lock.owns_lock())
        return {.error = Error::would_block};
    if (send_hook_ != nullptr)
        return send_hook_(bytes, peer, send_hook_context_);
    return socket.send_to(bytes, peer);
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
std::size_t DatagramChannel::send_datagram_batch(
    std::span<const std::span<const std::byte>> datagrams, IpEndpoint peer,
    UdpIoResult& rejection) noexcept
{
    std::lock_guard lock(send_mutex_);
    if (send_hook_ == nullptr) {
        return socket.send_batch(datagrams, peer, rejection);
    }
    rejection = {};
    for (std::size_t index = 0; index < datagrams.size(); ++index) {
        const auto sent =
            send_hook_(datagrams[index], peer, send_hook_context_);
        if (!sent || sent.bytes_transferred != datagrams[index].size()) {
            rejection = sent;
            return index;
        }
    }
    return datagrams.size();
}
#endif

void DatagramChannel::set_send_hook_for_testing(
    SendHook hook, void* context) noexcept
{
    std::lock_guard lock(send_mutex_);
    send_hook_ = hook;
    send_hook_context_ = context;
}

void DatagramChannel::inject_setup_datagram_for_testing(
    std::span<const std::byte> datagram, IpEndpoint peer) noexcept
{
    const auto decoded_packet = decode_packet(datagram);
    if (!decoded_packet) {
        return;
    }
    dispatch(decoded_packet.packet, datagram, peer,
        std::chrono::steady_clock::now(), true);
}

bool DatagramChannel::register_connection(
    std::uint32_t protocol_socket_id,
    std::shared_ptr<ConnectionRuntime> runtime) noexcept
{
    if (protocol_socket_id == 0U || runtime == nullptr) {
        return false;
    }
    try {
        std::unique_lock lock(routes_mutex_);
        const bool registered =
            register_connection_locked(protocol_socket_id, runtime);
        lock.unlock();
        if (registered) {
            notify_send_work();
        }
        return registered;
    } catch (const std::bad_alloc&) {
        return false;
    } catch (...) {
        return false;
    }
}

bool DatagramChannel::register_connection_locked(
    std::uint32_t protocol_socket_id,
    const std::shared_ptr<ConnectionRuntime>& runtime)
{
    const auto replay_key = runtime->handshake_replay_key();
    const auto inserted = routes_.emplace(
        protocol_socket_id, ConnectionRoute {.runtime = runtime});
    if (!inserted.second) {
        return false;
    }
    if (replay_key.has_value()) {
        try {
            if (!handshake_routes_.emplace(
                    *replay_key, runtime).second) {
                routes_.erase(inserted.first);
                return false;
            }
        } catch (...) {
            routes_.erase(inserted.first);
            throw;
        }
    }
    auto& route = inserted.first->second;
    if (next_poll_route_ == nullptr) {
        route.previous = route.next = &route;
        next_poll_route_ = &route;
    } else {
        // Append behind the routes already waiting for their turn.
        route.previous = next_poll_route_->previous;
        route.next = next_poll_route_;
        route.previous->next = &route;
        route.next->previous = &route;
    }
    ++poll_route_count_;
    routes_version_.fetch_add(1U, std::memory_order_release);
    return true;
}

void DatagramChannel::drain_setup_inbox_locked(
    const std::shared_ptr<DatagramInbox>& inbox,
    const std::shared_ptr<ConnectionRuntime>& runtime,
    IpEndpoint peer) noexcept
{
    DatagramEnvelope envelope;
    while (inbox->pop_for(
               envelope, std::chrono::milliseconds{0})
        == InboxPopStatus::received) {
        if (envelope.peer != peer) {
            continue;
        }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (runtime->live_ag1_) {
            // The watch cannot offer this attempt until after the route swap.
            // All queued DATA is pre-commit. Initial KM has already completed,
            // so queued duplicate controls can be retried on the runtime route.
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
            if (const auto& seen = runtime->live_ag1_->observations) {
                const auto queued = decode_packet(
                    std::span {envelope.bytes}.first(envelope.size));
                if (queued && queued.packet.kind == PacketKind::data) {
                    const auto& data = queued.packet.data;
                    seen->count_pre_commit_drop();
                    seen->record({.child = data.destination_socket_id,
                        .sequence = data.sequence.value(),
                        .message = data.message_number,
                        .stage =
                            ag1::ReceiveObservations::Stage::promotion_drain,
                        .boundary = static_cast<std::uint8_t>(data.boundary)});
                }
            }
#endif
            continue;
        }
#endif
        const auto decoded = decode_packet(
            std::span{envelope.bytes}.first(envelope.size));
        if (!decoded) {
            continue;
        }
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type
                == ControlType::handshake) {
            const auto handshake = decode_handshake_datagram(
                std::span{envelope.bytes}.first(envelope.size));
            if (handshake) {
                (void)runtime->process_handshake(
                    handshake.message, peer);
            }
            continue;
        }
        runtime->process_packet(decoded.packet, peer);
    }
}

std::shared_ptr<ConnectionRuntime> DatagramChannel::promote_setup_connection(
    std::uint32_t protocol_socket_id,
    const std::shared_ptr<DatagramInbox>& inbox, RuntimeFactory factory,
    void* context)
{
    if (protocol_socket_id == 0U || inbox == nullptr || factory == nullptr)
        return {};
    std::unique_lock lock(routes_mutex_);
    const auto setup = setup_routes_.find(protocol_socket_id);
    if (setup == setup_routes_.end() || setup->second.inbox != inbox)
        return {};
    // Runtime allocation can outlast a peer's entire initial DATA/FEC flight.
    // Keep ingress in the UDP queue while constructing the runtime, rather
    // than overflowing the smaller temporary handshake inbox.
    auto runtime = factory(context);
    if (runtime == nullptr
        || !register_connection_locked(protocol_socket_id, runtime))
        return {};
    const IpEndpoint peer = setup->second.peer;
    unindex_setup_locked(
        protocol_socket_id, setup->second.peer, setup->second.peer_socket_id);
    setup_routes_.erase(setup);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (runtime->live_ag1_ && runtime->live_ag1_->observations)
        ag1::run_promotion_hook(
            ag1::PromotionPhase::route_swapped, protocol_socket_id);
#endif
    // Keep the routing lock until the bounded setup queue has drained.
    // Newer datagrams must not enter before the queued handshake tail.
    drain_setup_inbox_locked(inbox, runtime, peer);
    lock.unlock();
    notify_send_work();
    return runtime;
}

bool DatagramChannel::register_ingress_route(std::uint32_t protocol_socket_id,
    std::shared_ptr<ConnectionRuntime> runtime, PacketIngress provenance,
    std::optional<MulticastIngressConfiguration> multicast,
    std::shared_ptr<const void> membership) noexcept
{
    if (protocol_socket_id == 0U || runtime == nullptr
        || (provenance != PacketIngress::multicast_data
            && provenance != PacketIngress::unicast_session)
        || ((multicast || membership)
            && provenance != PacketIngress::multicast_data))
        return false;
    try {
        std::shared_ptr<MulticastIngressBinding> binding;
        if (provenance == PacketIngress::multicast_data) {
            if ((protocol_socket_id & group_handle_mask) == 0U)
                return false;
            IpEndpoint source = runtime->peer_;
            if (multicast) {
                const auto& announcement = multicast->source;
                if (!valid_multicast_source(announcement)
                    || announcement.kind != MulticastSourceKind::announcement
                    || announcement.group_id != protocol_socket_id)
                    return false;
                source = announcement.endpoint;
                const bool link_local = source.is_ipv6()
                    && source.address[0] == 0xfeU
                    && (source.address[1] & 0xc0U) == 0x80U;
                if (link_local) {
                    if (multicast->interface_scope_id == 0U)
                        return false;
                    source.scope_id = multicast->interface_scope_id;
                } else if (multicast->interface_scope_id != 0U) {
                    return false;
                }
            }
            binding = std::make_shared<MulticastIngressBinding>();
            binding->destination_socket_id_ = protocol_socket_id;
            binding->source_ = source;
        }
        std::shared_ptr<const MulticastIngressBinding> replaced;
        {
            std::lock_guard lock(routes_mutex_);
            // Registration is transactional: publish the new runtime
            // generation only after map insertion succeeds. The routing lock
            // excludes readers.
            const auto [route, inserted] = routes_.emplace(protocol_socket_id,
                ConnectionRoute {.runtime = runtime,
                    .provenance = provenance,
                    .multicast_binding = binding});
            if (!inserted)
                return false;
            if (binding) {
                binding->owner_ = weak_from_this();
                if (!runtime->activate_multicast_ingress(
                        binding, membership, replaced)) {
                    routes_.erase(route);
                    return false;
                }
            }
            routes_version_.fetch_add(1U, std::memory_order_release);
        }
        // The identity this registration superseded still has a route on the
        // channel that published it. Retire it now, after this channel's
        // routing lock is released, so two channels are never locked
        // together. The runtime's current identity is already the new one,
        // so the former channel's revocation leaves it alone. Only the route
        // that still carries the superseded identity is retired: the former
        // channel may have registered the runtime again since this channel's
        // lock was released, and that route is not this registration's to
        // remove.
        if (replaced) {
            if (const auto former = replaced->owner_.lock();
                former && former.get() != this)
                former->unregister_connection(
                    protocol_socket_id, runtime.get(), replaced.get());
        }
        return true;
    } catch (...) {
        return false;
    }
}

bool ConnectionRuntime::activate_multicast_ingress(
    const std::shared_ptr<MulticastIngressBinding>& binding,
    const std::shared_ptr<const void>& membership,
    std::shared_ptr<const MulticastIngressBinding>& replaced) noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_ || broken_ || peer_closed_
        || multicast_ingress_generation_
            == std::numeric_limits<std::uint64_t>::max())
        return false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (membership != hybrid_membership_
        || (membership
            && (!hybrid_membership_live_ || multicast_ingress_binding_)))
        return false;
#else
    if (membership)
        return false;
#endif
    binding->generation_ = ++multicast_ingress_generation_;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (membership)
        hybrid_receive_route_ = multicast_ingress_generation_;
#endif
    replaced = std::move(multicast_ingress_binding_);
    multicast_ingress_binding_ = binding;
    return true;
}

bool ConnectionRuntime::lose_multicast_ingress(
    const std::shared_ptr<const MulticastIngressBinding>& binding) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    std::lock_guard lock(mutex_);
    if (!binding || multicast_ingress_binding_ != binding || !hybrid_membership_
        || !hybrid_membership_live_ || !hybrid_membership_recoverable_
        || hybrid_membership_loss_ || locally_closed_ || broken_ || peer_closed_
        || peer_error_pending_ || multicast_ingress_generation_ == UINT64_MAX)
        return false;
    multicast_ingress_binding_.reset();
    hybrid_membership_loss_ = true;
    hybrid_membership_loss_at_ = hybrid_service_ ? hybrid_service_->now() : 0;
    hybrid_receive_route_ = ++multicast_ingress_generation_;
    if (hybrid_receive_)
        hybrid_receive_->invalidate_multicast_coverage();
    return true;
#else
    (void)binding;
    return false;
#endif
}
void ConnectionRuntime::revoke_multicast_ingress(
    const std::shared_ptr<const MulticastIngressBinding>& binding) noexcept
{
    std::lock_guard lock(mutex_);
    if (multicast_ingress_binding_ == binding) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (hybrid_membership_)
            hybrid_membership_live_ = false;
#endif
        multicast_ingress_binding_.reset();
    }
}

bool DatagramChannel::has_ingress_route(std::uint32_t id,
    const ConnectionRuntime* runtime, PacketIngress provenance) noexcept
{
    std::lock_guard lock(routes_mutex_);
    const auto found = routes_.find(id);
    return found != routes_.end() && found->second.runtime.get() == runtime
        && found->second.provenance == provenance;
}
void DatagramChannel::unregister_connection(std::uint32_t protocol_socket_id,
    const ConnectionRuntime* expected,
    const MulticastIngressBinding* expected_binding) noexcept
{
    std::lock_guard lock(routes_mutex_);
    const auto route = routes_.find(protocol_socket_id);
    if (route == routes_.end()) {
        return;
    }
    auto& node = route->second;
    if (expected && node.runtime.get() != expected)
        return;
    if (expected_binding && node.multicast_binding.get() != expected_binding)
        return;
    if (node.multicast_binding != nullptr)
        node.runtime->revoke_multicast_ingress(node.multicast_binding);
    if (node.next == nullptr) {
        // Ingress-only route: never in the poll ring, no replay key.
        routes_.erase(route);
        routes_version_.fetch_add(1U, std::memory_order_release);
        return;
    }
    const auto replay_key = route->second.runtime->handshake_replay_key();
    if (replay_key.has_value()) {
        handshake_routes_.erase(*replay_key);
    }
    if (node.next == &node) {
        next_poll_route_ = nullptr;
    } else {
        node.previous->next = node.next;
        node.next->previous = node.previous;
        if (next_poll_route_ == &node) {
            next_poll_route_ = node.next;
        }
    }
    --poll_route_count_;
    routes_.erase(route);
    routes_version_.fetch_add(1U, std::memory_order_release);
}

DatagramChannel::HandshakeReplayResult
DatagramChannel::replay_established_handshake(
    const HandshakeEnvelope& envelope) noexcept
{
    if (envelope.message.packet.request != HandshakeRequest::conclusion)
        return HandshakeReplayResult::no_route;
    std::shared_ptr<ConnectionRuntime> runtime;
    {
        std::lock_guard lock(routes_mutex_);
        const auto replay = handshake_routes_.find({
            .peer = envelope.peer,
            .peer_socket_id = envelope.message.packet.socket_id,
        });
        if (replay != handshake_routes_.end()) {
            runtime = replay->second;
        }
    }
    if (runtime == nullptr)
        return HandshakeReplayResult::no_route;
    return runtime->process_handshake(envelope.message, envelope.peer)
        ? HandshakeReplayResult::replayed
        : HandshakeReplayResult::declined;
}

bool DatagramChannel::register_setup_inbox(
    std::uint32_t protocol_socket_id, IpEndpoint peer,
    std::shared_ptr<DatagramInbox> inbox, std::uint32_t peer_socket_id
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    ,
    bool live_ag1
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    ,
    std::shared_ptr<ag1::ReceiveObservations> ag1_observations
#endif
#endif
    ) noexcept
{
    if (protocol_socket_id == 0U || inbox == nullptr)
        return false;
    std::lock_guard lock(routes_mutex_);
    constexpr std::size_t maximum_setup_routes = 4096;
    if (setup_routes_.size() >= maximum_setup_routes
        || setup_routes_.contains(protocol_socket_id))
        return false;
    const HandshakeRouteKey endpoint {peer, 0};
    const HandshakeRouteKey exact {peer, peer_socket_id};
    try {
        setup_index_.try_emplace(endpoint);
        if (peer_socket_id != 0U)
            setup_index_.try_emplace(exact);
        setup_routes_.emplace(protocol_socket_id,
            SetupRoute {
                .peer = peer,
                .inbox = std::move(inbox),
                .peer_socket_id = peer_socket_id,
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                .live_ag1 = live_ag1,
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
                .ag1_observations = std::move(ag1_observations),
#endif
#endif
            });
        const auto add = [&](const HandshakeRouteKey& key) {
            auto& selected = setup_index_.at(key);
            ++selected.count;
            selected.socket_xor ^= protocol_socket_id;
        };
        add(endpoint);
        if (peer_socket_id != 0U)
            add(exact);
        return true;
    } catch (...) {
        for (const auto& key : {endpoint, exact}) {
            const auto entry = setup_index_.find(key);
            if (entry != setup_index_.end() && entry->second.count == 0U)
                setup_index_.erase(entry);
        }
        return false;
    }
}

void DatagramChannel::unindex_setup_locked(std::uint32_t socket_id,
    IpEndpoint peer, std::uint32_t peer_socket_id) noexcept
{
    const auto remove = [&](std::uint32_t id) {
        const auto found = setup_index_.find({peer, id});
        if (found == setup_index_.end())
            return;
        found->second.socket_xor ^= socket_id;
        if (--found->second.count == 0U)
            setup_index_.erase(found);
    };
    remove(0);
    if (peer_socket_id != 0U)
        remove(peer_socket_id);
}

void DatagramChannel::unregister_setup_inbox(
    std::uint32_t protocol_socket_id,
    const std::shared_ptr<DatagramInbox>& inbox) noexcept
{
    std::lock_guard lock(routes_mutex_);
    const auto route =
        setup_routes_.find(protocol_socket_id);
    if (route != setup_routes_.end()
        && route->second.inbox == inbox) {
        unindex_setup_locked(protocol_socket_id, route->second.peer,
            route->second.peer_socket_id);
        setup_routes_.erase(route);
    }
}

bool DatagramChannel::set_listener_inbox(
    std::shared_ptr<HandshakeInbox> inbox) noexcept
{
    if (inbox == nullptr) {
        return false;
    }
    std::lock_guard lock(routes_mutex_);
    if (!listener_inbox_.expired()) {
        return false;
    }
    listener_inbox_ = std::move(inbox);
    return true;
}

void DatagramChannel::clear_listener_inbox(
    const std::shared_ptr<HandshakeInbox>& inbox) noexcept
{
    std::lock_guard lock(routes_mutex_);
    if (listener_inbox_.lock() == inbox) {
        listener_inbox_.reset();
    }
}

bool DatagramChannel::start() noexcept
{
    return start_with_affinity(acquire_runtime_scheduler(), std::nullopt);
}

bool DatagramChannel::start(std::shared_ptr<RuntimeScheduler> scheduler,
    std::uint64_t affinity) noexcept
{
    return start_with_affinity(std::move(scheduler), affinity);
}

bool DatagramChannel::start_with_affinity(
    std::shared_ptr<RuntimeScheduler> scheduler,
    std::optional<std::uint64_t> affinity) noexcept
{
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
    ag1_start_attempted_.store(true, std::memory_order_release);
#endif
    std::shared_ptr<ScheduledWorkContext> context;
    try {
        context = std::make_shared<ScheduledWorkContext>();
        context->owner = shared_from_this();
    } catch (...) {
        return false;
    }

    bool use_readiness = false;
    {
        std::lock_guard lock(lifecycle_mutex_);
        use_readiness = !force_timer_polling_for_testing_;
    }
    auto readiness = use_readiness && scheduler != nullptr
        ? scheduler->acquire_socket_readiness()
        : nullptr;
    std::lock_guard lifecycle_lock(lifecycle_mutex_);
    if (running()) {
        return true;
    }
    if (scheduler == nullptr || !scheduler->accepting()) {
        return false;
    }
    scheduler_ = std::move(scheduler);
    scheduled_work_context_ = std::move(context);
    socket_readiness_ = std::move(readiness);
    if (socket_readiness_ != nullptr) {
        socket_watch_ = socket_readiness_->watch(socket.native_handle(),
            {.function = socket_readable, .context = scheduled_work_context_});
    }
    readiness_available_.store(
        socket_watch_.valid(), std::memory_order_release);
    readiness_parked_ = false;
    // Setup and established-runtime installation can start the same channel.
    // Allocate a default placement only after the running check, under this
    // lifecycle lock. Consuming it for no-op starts collapses even-stride
    // connection creation onto one of the two scheduler shards.
    affinity_ = affinity.has_value() ? *affinity : next_channel_affinity();
    scheduled_timer_ = {};
    scheduled_coarse_timer_probe_ = false;
    coarse_timer_probe_wakes_.store(0, std::memory_order_relaxed);
    task_active_ = false;
    send_work_notification_pending_ = false;
    receive_release_pending_ = false;
    active_thread_ = {};
    running_.store(true, std::memory_order_release);
    if (schedule_next_locked(true, std::chrono::microseconds {0})) {
        return true;
    }
    running_.store(false, std::memory_order_release);
    readiness_available_.store(false, std::memory_order_release);
    if (socket_readiness_ != nullptr) {
        socket_readiness_->cancel(socket_watch_);
    }
    socket_watch_ = {};
    socket_readiness_.reset();
    scheduler_.reset();
    scheduled_work_context_.reset();
    return false;
}

void DatagramChannel::notify_send_work() noexcept
{
    notify_work(false);
}

void DatagramChannel::notify_receive_release() noexcept
{
    notify_work(true);
}

void DatagramChannel::notify_work(bool receive_release) noexcept
{
    bool scheduling_failed = false;
    {
        std::lock_guard lifecycle_lock(lifecycle_mutex_);
        if (!running_.load(std::memory_order_relaxed)
            || scheduler_ == nullptr) {
            return;
        }
        bool& pending = receive_release ? receive_release_pending_
                                        : send_work_notification_pending_;
        // Application reads may share the existing short poll. Do not cancel
        // and resubmit it per packet, or move its deadline on every read.
        if (receive_release && scheduled_timer_.valid()
            && scheduled_deadline_
                <= std::chrono::steady_clock::now() + idle_wait_) {
            return;
        }
        // A probe is a bounded sub-millisecond wait. Preserve it even when
        // the producer keeps enqueueing packets, or recovery can starve.
        if (scheduled_timer_.valid() && scheduled_coarse_timer_probe_) {
            pending = true;
            return;
        }
        if (!scheduled_timer_.valid()) {
            if (task_active_) {
                pending = true;
                return;
            }
            if (!readiness_parked_) {
                return;
            }
            readiness_parked_ = false;
        } else if (!scheduler_->cancel_timer(scheduled_timer_)) {
            // The worker already owns the continuation. Record a follow-up in
            // case it passed this connection before the enqueue completed.
            pending = true;
            return;
        }
        scheduled_timer_ = {};
        scheduled_coarse_timer_probe_ = false;
        send_work_notification_pending_ = false;
        receive_release_pending_ = false;
        if (!schedule_next_locked(true, std::chrono::microseconds {0})
            && !schedule_next_locked(false, std::chrono::microseconds {0})) {
            running_.store(false, std::memory_order_release);
            scheduling_failed = true;
        }
    }
    if (scheduling_failed) {
        mark_connections_broken(0);
    }
}

void DatagramChannel::set_idle_wait_for_testing(
    std::chrono::milliseconds timeout) noexcept
{
    std::lock_guard lifecycle_lock(lifecycle_mutex_);
    if (!running_.load(std::memory_order_relaxed)) {
        force_timer_polling_for_testing_ = true;
        idle_wait_ = std::clamp(timeout, std::chrono::milliseconds {1},
            std::chrono::milliseconds {std::numeric_limits<int>::max()});
    }
}

void DatagramChannel::stop() noexcept
{
    // Stop takes D below and waits for this channel's active task. It may
    // run under the deferred-close service lock, and, for a channel that was
    // never started, under the binding registry lock and a socket mutex,
    // where bind discards a channel it has just created. Every other lock
    // is refused; lks::channel_stop_boundary holds the list.
#ifdef ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
    lks::channel_stop_boundary(
        !ag1_start_attempted_.load(std::memory_order_acquire));
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    // Retire the lease authority before cancellation/wait; a sender already
    // holding D completes first.
    {
        std::lock_guard send_lock(send_mutex_);
        ag1_sends_retired_ = true;
    }
#endif
    std::shared_ptr<RuntimeScheduler> scheduler;
    std::shared_ptr<SocketReadiness> readiness;
    SocketReadiness::Token watch;
    RuntimeScheduler::TimerToken timer;
    {
        std::lock_guard lifecycle_lock(lifecycle_mutex_);
        running_.store(false, std::memory_order_release);
        scheduler = scheduler_;
        readiness_available_.store(false, std::memory_order_release);
        readiness_parked_ = false;
        readiness = std::move(socket_readiness_);
        watch = socket_watch_;
        socket_watch_ = {};
        timer = scheduled_timer_;
        scheduled_timer_ = {};
        scheduled_coarse_timer_probe_ = false;
    }
    if (readiness != nullptr) {
        readiness->cancel(watch);
    }
    if (scheduler != nullptr && timer.valid()) {
        (void)scheduler->cancel_timer(timer);
    }
    {
        std::unique_lock lifecycle_lock(lifecycle_mutex_);
        if (task_active_ && active_thread_ != std::this_thread::get_id()) {
            ++stop_waiters_;
            lifecycle_idle_.wait(lifecycle_lock, [this] {
                return !task_active_;
            });
            --stop_waiters_;
        }
        scheduler_.reset();
        scheduled_work_context_.reset();
    }
}

bool DatagramChannel::schedule_next_locked(bool immediate,
    std::chrono::microseconds delay, bool coarse_timer_probe,
    std::optional<std::chrono::steady_clock::time_point>
        absolute_deadline) noexcept
{
    if (!running_.load(std::memory_order_relaxed) || scheduler_ == nullptr
        || scheduled_work_context_ == nullptr) {
        return false;
    }
    RuntimeScheduler::Task task {
        .function = run_scheduled,
        .context = scheduled_work_context_,
        .timer_function = run_scheduled_timer,
    };
    if (immediate) {
        const RuntimeScheduler::SubmitStatus status =
            scheduler_->submit(affinity_, std::move(task));
        if (status != RuntimeScheduler::SubmitStatus::accepted) {
            return false;
        }
        scheduled_timer_ = {};
        scheduled_coarse_timer_probe_ = false;
        return true;
    }
    const auto deadline = absolute_deadline.has_value()
        ? *absolute_deadline
        : std::chrono::steady_clock::now() + delay;
    const RuntimeScheduler::ScheduleResult scheduled =
        scheduler_->schedule_at(affinity_, deadline, std::move(task));
    if (scheduled.status != RuntimeScheduler::SubmitStatus::accepted) {
        return false;
    }
    scheduled_timer_ = scheduled.token;
    scheduled_deadline_ = deadline;
    scheduled_coarse_timer_probe_ = coarse_timer_probe;
    return true;
}

void DatagramChannel::observe_timer_wake_locked(
    std::optional<std::uint64_t> lateness_microseconds,
    std::chrono::steady_clock::time_point now) noexcept
{
    const bool was_coarse = timer_wake_monitor_.coarse();
    if (lateness_microseconds.has_value()) {
        timer_wake_monitor_.observe(*lateness_microseconds);
    } else {
        // A busy shard benefits from yielding to its deadlines, even if the
        // host clock was previously coarse. Do not feed callback/queue delay
        // back into a mode that adds more immediate work to that same shard.
        timer_wake_monitor_ = {};
    }
    const bool is_coarse = timer_wake_monitor_.coarse();
    const auto now_microseconds = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(
            now.time_since_epoch())
            .count());
    if (was_coarse != is_coarse) {
        if (is_coarse) {
            coarse_timer_probe_spacing_.on_enter(now_microseconds);
            next_coarse_timer_probe_ = now
                + std::chrono::microseconds {
                    coarse_timer_probe_spacing_.interval_microseconds()};
        } else {
            coarse_timer_probe_spacing_.on_leave(now_microseconds);
            next_coarse_timer_probe_ = {};
        }
    } else if (is_coarse && lateness_microseconds.has_value()) {
        coarse_timer_probe_spacing_.on_wake(*lateness_microseconds);
    }
    coarse_timer_mode_.store(is_coarse, std::memory_order_relaxed);
}

void DatagramChannel::observe_timer_wake_for_testing(
    std::optional<std::uint64_t> lateness_microseconds) noexcept
{
    std::lock_guard lifecycle_lock(lifecycle_mutex_);
    observe_timer_wake_locked(
        lateness_microseconds, std::chrono::steady_clock::now());
}

void DatagramChannel::socket_readable(void* context) noexcept
{
    const auto& work = *static_cast<ScheduledWorkContext*>(context);
    if (const auto owner = work.owner.lock()) {
        owner->notify_send_work();
    }
}

void DatagramChannel::run_scheduled(void* context) noexcept
{
    const auto& work = *static_cast<ScheduledWorkContext*>(context);
    const std::shared_ptr<DatagramChannel> owner = work.owner.lock();
    if (owner != nullptr) {
        owner->run_scheduled(&work);
    }
}

void DatagramChannel::run_scheduled_timer(void* context,
    std::optional<std::chrono::steady_clock::time_point> idle_wake) noexcept
{
    const auto& work = *static_cast<ScheduledWorkContext*>(context);
    if (const auto owner = work.owner.lock()) {
        owner->run_scheduled(&work, idle_wake);
    }
}

void DatagramChannel::run_scheduled(const ScheduledWorkContext* context,
    std::optional<std::chrono::steady_clock::time_point> idle_wake) noexcept
{
    {
        std::lock_guard lifecycle_lock(lifecycle_mutex_);
        if (context == nullptr || scheduled_work_context_.get() != context
            || !running_.load(std::memory_order_relaxed)) {
            return;
        }
        if (scheduled_timer_.valid()) {
            // Measure the scheduler's actual idle wake, before other timer
            // callbacks or this channel's lifecycle lock delayed dispatch.
            const auto now = std::chrono::steady_clock::now();
            std::optional<std::uint64_t> lateness;
            if (idle_wake.has_value()) {
                const auto delay = *idle_wake > scheduled_deadline_
                    ? std::chrono::duration_cast<std::chrono::microseconds>(
                          *idle_wake - scheduled_deadline_)
                    : std::chrono::microseconds::zero();
                lateness = static_cast<std::uint64_t>(delay.count());
            }
            observe_timer_wake_locked(lateness, now);
            if (scheduled_coarse_timer_probe_) {
                coarse_timer_probe_wakes_.fetch_add(
                    1, std::memory_order_relaxed);
            }
        }
        scheduled_timer_ = {};
        scheduled_coarse_timer_probe_ = false;
        task_active_ = true;
        active_thread_ = std::this_thread::get_id();
    }

    RuntimePollResult result;
    {
        std::lock_guard slice_lock(receive_mutex);
        result = run_once();
    }
    bool scheduling_failed = false;
    bool notify_idle = false;
    {
        std::lock_guard lifecycle_lock(lifecycle_mutex_);
        task_active_ = false;
        active_thread_ = {};
        notify_idle = stop_waiters_ != 0U;
        if (running_.load(std::memory_order_relaxed)
            && scheduled_work_context_.get() == context) {
            const bool send_work_notification_pending =
                send_work_notification_pending_;
            send_work_notification_pending_ = false;
            const bool receive_release_pending = receive_release_pending_;
            receive_release_pending_ = false;
            const bool immediate = result.immediate_work
                || (send_work_notification_pending
                    && !result.coarse_timer_probe);
            bool armed = false;
            if (!immediate && result.receive_wait_safe
                && socket_readiness_ != nullptr && socket_watch_.valid()) {
                armed = socket_readiness_->arm(socket_watch_);
                // A registration failure can be transient. Keep the valid
                // watch eligible for the next slice; below we retain the
                // bounded timer fallback until arming succeeds again.
            }
            if (armed && !result.next_work_delay.has_value()
                && !receive_release_pending) {
                readiness_parked_ = true;
            } else {
                auto delay = result.next_work_delay.value_or(idle_wait_);
                auto deadline = result.next_work_deadline;
                // A read can follow this runtime's poll while the channel is
                // still active. Keep a bounded follow-up instead of parking
                // or waiting for a distant keepalive in that race.
                if (receive_release_pending
                    || (!armed && result.receive_wait_safe)) {
                    delay = std::min(delay,
                        std::chrono::duration_cast<std::chrono::microseconds>(
                            idle_wait_));
                    if (deadline.has_value()) {
                        deadline = std::min(*deadline,
                            std::chrono::steady_clock::now() + delay);
                    }
                }
                if (!schedule_next_locked(immediate, delay,
                        result.coarse_timer_probe && !immediate, deadline)) {
                    running_.store(false, std::memory_order_release);
                    scheduling_failed = true;
                }
            }
        }
    }
    if (notify_idle) {
        lifecycle_idle_.notify_all();
    }
    if (scheduling_failed) {
        mark_connections_broken(0);
    }
}

void DatagramChannel::dispatch(const PacketView& packet,
    std::span<const std::byte> datagram, IpEndpoint peer,
    std::chrono::steady_clock::time_point ingress, bool setup_only) noexcept
{
    if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::handshake) {
        const auto decoded = decode_handshake_datagram(datagram);
        if (!decoded) {
            return;
        }
        std::shared_ptr<ConnectionRuntime> replay_runtime;
        std::shared_ptr<DatagramInbox> setup_inbox;
        std::shared_ptr<HandshakeInbox> inbox;
        {
            std::lock_guard lock(routes_mutex_);
            const auto replay = handshake_routes_.find({
                .peer = peer,
                .peer_socket_id = decoded.message.packet.socket_id,
            });
            if (replay != handshake_routes_.end()) {
                replay_runtime = replay->second;
            }
            const std::uint32_t destination_socket_id =
                packet.control.destination_socket_id;
            if (destination_socket_id != 0U) {
                const auto setup =
                    setup_routes_.find(destination_socket_id);
                if (setup != setup_routes_.end() && setup->second.peer == peer
                    && (setup->second.peer_socket_id == 0U
                        || setup->second.peer_socket_id
                            == decoded.message.packet.socket_id)) {
                    setup_inbox = setup->second.inbox;
                }
            }
            const auto select = [&](std::uint32_t peer_id, bool& ambiguous) {
                const auto found = setup_index_.find({peer, peer_id});
                if (found == setup_index_.end())
                    return;
                ambiguous = found->second.count != 1U;
                if (!ambiguous)
                    setup_inbox =
                        setup_routes_.at(found->second.socket_xor).inbox;
            };
            bool exact_setup_ambiguous = false;
            if (setup_inbox == nullptr
                && decoded.message.packet.socket_id != 0U)
                select(decoded.message.packet.socket_id, exact_setup_ambiguous);
            if (setup_inbox == nullptr && !exact_setup_ambiguous
                && destination_socket_id == 0U) {
                const auto matching_socket =
                    setup_routes_.find(decoded.message.packet.socket_id);
                if (matching_socket != setup_routes_.end()
                    && matching_socket->second.peer == peer) {
                    setup_inbox = matching_socket->second.inbox;
                } else {
                    bool ambiguous = false;
                    select(0, ambiguous);
                }
            }
            inbox = listener_inbox_.lock();
        }
        if (replay_runtime != nullptr
            && decoded.message.packet.request == HandshakeRequest::conclusion) {
            // The established route owns this conclusion even when replay
            // validation declines it. Do not send it to listener admission.
            (void)replay_runtime->process_handshake(decoded.message, peer);
            return;
        }
        if (setup_inbox != nullptr) {
            (void)setup_inbox->push(datagram, peer);
            return;
        }
        if (inbox != nullptr) {
            HandshakeEnvelope envelope {
                .message = decoded.message,
                .control = decoded.control,
                .peer = peer,
            };
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
            if (datagram.size() <= envelope.raw_datagram.size()) {
                std::copy(datagram.begin(), datagram.end(),
                    envelope.raw_datagram.begin());
                envelope.raw_size = datagram.size();
            }
#endif
            (void)inbox->push(envelope);
        }
        return;
    }

    const std::uint32_t destination_socket_id =
        packet.kind == PacketKind::data
        ? packet.data.destination_socket_id
        : packet.control.destination_socket_id;
    const std::shared_ptr<ConnectionRuntime>* runtime_slot = nullptr;
    const std::shared_ptr<const MulticastIngressBinding>* binding_slot =
        nullptr;
    std::shared_ptr<ConnectionRuntime> owned_runtime;
    std::shared_ptr<const MulticastIngressBinding> owned_binding;
    std::shared_ptr<DatagramInbox> setup_inbox;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    bool live_setup = false;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    std::shared_ptr<ag1::ReceiveObservations> setup_observations;
#endif
#endif
    bool ingress_only = false;
    PacketIngress provenance = PacketIngress::unicast_session;
    if (!setup_only && slice_route_cache_.runtime != nullptr
        && slice_route_cache_.destination_socket_id == destination_socket_id
        && routes_version_.load(std::memory_order_acquire)
            == slice_route_cache_.version) {
        runtime_slot = &slice_route_cache_.runtime;
        ingress_only = slice_route_cache_.ingress_only;
        provenance = slice_route_cache_.provenance;
        binding_slot = &slice_route_cache_.multicast_binding;
    } else {
        std::lock_guard lock(routes_mutex_);
        const auto version = routes_version_.load(std::memory_order_relaxed);
        const auto route = routes_.find(destination_socket_id);
        if (route != routes_.end()) {
            if (!setup_only) {
                slice_route_cache_.version = version;
                slice_route_cache_.destination_socket_id =
                    destination_socket_id;
                slice_route_cache_.runtime = route->second.runtime;
                slice_route_cache_.ingress_only = route->second.next == nullptr;
                slice_route_cache_.provenance = route->second.provenance;
                slice_route_cache_.multicast_binding =
                    route->second.multicast_binding;
                runtime_slot = &slice_route_cache_.runtime;
                ingress_only = slice_route_cache_.ingress_only;
                provenance = slice_route_cache_.provenance;
                binding_slot = &slice_route_cache_.multicast_binding;
            } else {
                owned_runtime = route->second.runtime;
                ingress_only = route->second.next == nullptr;
                provenance = route->second.provenance;
                owned_binding = route->second.multicast_binding;
                runtime_slot = &owned_runtime;
                binding_slot = &owned_binding;
            }
        } else {
            const auto setup = setup_routes_.find(destination_socket_id);
            if (setup != setup_routes_.end()
                && setup->second.peer == peer) {
                setup_inbox = setup->second.inbox;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                live_setup = setup->second.live_ag1;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
                setup_observations = setup->second.ag1_observations;
#endif
#endif
            }
        }
    }
    if (runtime_slot != nullptr && *runtime_slot != nullptr) {
        if (setup_only) {
            return;
        }
        const auto& runtime = *runtime_slot;
        routed_datagrams_.fetch_add(1U, std::memory_order_relaxed);
        bool recheck = false;
        runtime->process_packet(packet, peer, ingress, provenance,
            *binding_slot,
            ingress_only || gap_runtime_
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                    || runtime->live_ag1_
#endif
                ? nullptr
                : &recheck,
            ingress_only ? nullptr : this);
        if (recheck) {
            gap_runtime_ = runtime;
            gap_destination_ = destination_socket_id;
            gap_sequence_ = packet.data.sequence.advanced(SequenceNumber::mask);
        }
        if (ingress_only) {
            // Multicast ingress does not poll this runtime. Coalesce owner
            // channel wakes across the receive slice so newly armed ACK/NAK
            // deadlines are serviced without per-packet lifecycle locking.
            if (auto owner = runtime->channel_.lock();
                owner != nullptr && owner.get() != this) {
                bool recorded = false;
                for (std::size_t i = 0; i < pending_ingress_wake_count_; ++i) {
                    if (pending_ingress_wakes_[i].get() == owner.get()) {
                        recorded = true;
                        break;
                    }
                }
                if (!recorded) {
                    if (pending_ingress_wake_count_
                        < pending_ingress_wakes_.size()) {
                        pending_ingress_wakes_[pending_ingress_wake_count_++] =
                            std::move(owner);
                    } else {
                        owner->notify_send_work();
                    }
                }
            }
        }
    } else if (setup_inbox != nullptr) {
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (live_setup && packet.kind == PacketKind::data) {
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
            if (setup_observations
                && ag1_queue_setup_data_.load(std::memory_order_acquire)) {
                // Counted and recorded once, by the promotion drain.
                (void)setup_inbox->push(datagram, peer);
                ag1_setup_data_queued_.fetch_add(1U, std::memory_order_release);
                return;
            }
            if (setup_observations) {
                setup_observations->count_pre_commit_drop();
                setup_observations->record(
                    {.child = packet.data.destination_socket_id,
                        .sequence = packet.data.sequence.value(),
                        .message = packet.data.message_number,
                        .ingress_ns = ag1::ReceiveObservations::stamp(ingress),
                        .stage = ag1::ReceiveObservations::Stage::setup_route,
                        .boundary =
                            static_cast<std::uint8_t>(packet.data.boundary)});
            }
#endif
            return;
        }
#endif
        (void)setup_inbox->push(datagram, peer);
    } else {
        unrouted_datagrams_.fetch_add(1U, std::memory_order_relaxed);
    }
}

void DatagramChannel::mark_connections_broken(int system_error) noexcept
{
    std::lock_guard lock(routes_mutex_);
    bool erased = false;
    for (auto route = routes_.begin(); route != routes_.end();) {
        if (route->second.multicast_binding
            && route->second.runtime->lose_multicast_ingress(
                route->second.multicast_binding)) {
            route = routes_.erase(route);
            erased = true;
        } else {
            route->second.runtime->mark_broken(system_error);
            ++route;
        }
    }
    if (erased) {
        routes_version_.fetch_add(1U, std::memory_order_release);
    }
}

bool DatagramChannel::accept_received(
    const UdpIoResult& received, std::span<const std::byte> datagram) noexcept
{
    // Reuse the next nonblocking receive already budgeted for this slice.
    // An empty read, discarded datagram or unrelated packet ends the recheck.
    if (!received && gap_runtime_)
        flush_gap_recheck();
    if (received.error == Error::would_block) {
        return false;
    }
    if (received.error == Error::buffer_too_small) {
        return true;
    }
    if (received.error == Error::io_error
        && UdpSocket::is_transient_receive_error(received.system_error)) {
        // A queued ICMP report or interrupted call for one peer is not a
        // fault of the shared socket.
        return true;
    }
    if (!received) {
        mark_connections_broken(received.system_error);
        return false;
    }
    const auto ingress = std::chrono::steady_clock::now();
    last_datagram_time_ = ingress;
    received_valid_datagram_in_slice_ = true;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    ag1_stamped_.fetch_add(1U, std::memory_order_release);
#endif
    const auto bytes = datagram.first(received.bytes_transferred);
    const auto decoded = decode_packet(bytes);
    const bool possible_repair = gap_runtime_ && decoded
        && decoded.packet.kind == PacketKind::data
        && decoded.packet.data.destination_socket_id == gap_destination_
        && decoded.packet.data.sequence == gap_sequence_
        && received.peer == gap_runtime_->peer_;
    if (gap_runtime_ && !possible_repair)
        flush_gap_recheck();
    if (decoded)
        dispatch(decoded.packet, bytes, received.peer, ingress);
    // Even a matching header may have failed authentication or admission.
    if (possible_repair)
        flush_gap_recheck();
    return true;
}

void DatagramChannel::flush_gap_recheck() noexcept
{
    auto runtime = std::move(gap_runtime_);
    runtime->flush_receive_loss_report();
}

void ConnectionRuntime::flush_receive_loss_report() noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_ || broken_)
        return;
    const auto now = now_microseconds();
    ReliabilityActions actions;
    session_.append_pending_loss_report(actions, true, now);
    (void)send_actions(actions, now);
}

RuntimePollResult DatagramChannel::finish_receive_slice(
    std::size_t received_count) noexcept
{
    slice_route_cache_.clear();
    if (gap_runtime_)
        flush_gap_recheck();
    for (std::size_t i = 0; i < pending_ingress_wake_count_; ++i) {
        auto owner = std::move(pending_ingress_wakes_[i]);
        if (owner != nullptr) {
            owner->notify_send_work();
        }
    }
    pending_ingress_wake_count_ = 0U;
    // Sparse traffic: no datagram for several short-poll intervals. A
    // readiness wake costs two thread hops, so it only beats the poll when
    // datagrams are far apart; denser traffic keeps the poll, which
    // coalesces datagrams into one wake.
    if (received_valid_datagram_in_slice_) {
        received_valid_datagram_in_slice_ = false;
        slice_quiet_ = false;
    } else {
        slice_quiet_ = std::chrono::steady_clock::now() - last_datagram_time_
            >= quiet_traffic_intervals * idle_wait_;
    }
    auto result = poll_connections();
    // A full slice can leave UDP input unread. After would_block, however,
    // the receive queue is drained: preserve the connection poll deadline
    // instead of forcing another empty receive and complete route sweep.
    if (received_count == maximum_receive_batch) {
        result.immediate_work = true;
        result.next_work_delay.reset();
    }
    return result;
}

RuntimePollResult DatagramChannel::run_once() noexcept
{
#if defined(ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING)
    if (receive_batch_storage_ == nullptr) {
        receive_batch_storage_.reset(new (std::nothrow)
                std::byte[maximum_receive_batch * receive_slot_size]);
    }
    if (receive_batch_storage_ != nullptr) {
        const std::span storage {receive_batch_storage_.get(),
            maximum_receive_batch * receive_slot_size};
        std::array<UdpIoResult, maximum_receive_batch> results;
        std::size_t received_count = 0;
        // As on the single-datagram path, the slice ends at its budget or
        // at would_block, so a drained socket is always observed as such.
        while (received_count < maximum_receive_batch) {
            UdpIoResult terminal;
            const std::size_t count =
                socket.receive_batch(storage, receive_slot_size,
                    std::span {results}.first(
                        maximum_receive_batch - received_count),
                    terminal);
            if (count == 0U) {
                if (!accept_received(terminal, {})) {
                    break;
                }
                ++received_count;
                continue;
            }
            for (std::size_t index = 0; index < count; ++index) {
                // A consumed datagram never ends the slice.
                (void)accept_received(results[index],
                    storage.subspan(
                        index * receive_slot_size, receive_slot_size));
            }
            received_count += count;
        }
        return finish_receive_slice(received_count);
    }
#endif
    return run_receive_slice([this](std::span<std::byte> datagram) noexcept {
        return socket.receive_from(datagram);
    });
}

RuntimePollResult DatagramChannel::poll_connections(
    std::optional<std::chrono::steady_clock::time_point> injected_now,
    std::chrono::steady_clock::time_point (*clock)(void*) noexcept,
    void* clock_context) noexcept
{
    const auto current_time = [&] {
        return clock != nullptr        ? clock(clock_context)
            : injected_now.has_value() ? *injected_now
                                       : std::chrono::steady_clock::now();
    };
    std::size_t remaining_send_attempts = maximum_send_batch;
    std::shared_ptr<ConnectionRuntime> first_runtime;
    {
        std::lock_guard lock(routes_mutex_);
        if (poll_round_remaining_ == 0U) {
            poll_round_remaining_ = poll_route_count_;
            poll_round_immediate_ = false;
            poll_round_receive_wait_safe_ = true;
            poll_round_deadline_.reset();
        }
        if (next_poll_route_ == nullptr) {
            poll_round_remaining_ = 0U;
        } else if (poll_round_remaining_ != 0U && maximum_connection_polls != 0U
            && remaining_send_attempts != 0U) {
            first_runtime = next_poll_route_->runtime;
            next_poll_route_ = next_poll_route_->next;
            --poll_round_remaining_;
        }
    }
    for (std::size_t visited = 0;
        visited < maximum_connection_polls && remaining_send_attempts != 0U;
        ++visited) {
        std::shared_ptr<ConnectionRuntime> runtime;
        if (visited == 0U) {
            runtime = std::move(first_runtime);
            if (runtime == nullptr) {
                break;
            }
        } else {
            std::lock_guard lock(routes_mutex_);
            if (next_poll_route_ == nullptr) {
                poll_round_remaining_ = 0U;
            }
            if (poll_round_remaining_ == 0U) {
                break;
            }
            runtime = next_poll_route_->runtime;
            next_poll_route_ = next_poll_route_->next;
            --poll_round_remaining_;
        }
        // Keep the runtime alive through a concurrent unregister, without
        // holding the route table across protocol work or nonblocking sends.
        const auto result = runtime->poll(remaining_send_attempts, this);
        poll_round_immediate_ |= result.immediate_work;
        const bool quiet_wait = slice_quiet_ && !result.receive_wait_safe
            && result.quiet_receive_wait.has_value()
            && readiness_available_.load(std::memory_order_acquire);
        const bool can_wait = quiet_wait
            || (readiness_available_.load(std::memory_order_acquire)
                && result.receive_wait_safe);
        poll_round_receive_wait_safe_ &= can_wait;
        if (can_wait && !quiet_wait && !result.next_work_delay.has_value()) {
            continue;
        }
        const auto delay = quiet_wait
            ? (result.next_work_delay.has_value()
                      ? std::min(
                            *result.next_work_delay, *result.quiet_receive_wait)
                      : *result.quiet_receive_wait)
            : can_wait
            ? *result.next_work_delay
            : std::min(result.next_work_delay.value_or(idle_wait_),
                  std::chrono::duration_cast<std::chrono::microseconds>(
                      idle_wait_));
        // Store an absolute deadline: each continuation must not restart an
        // earlier connection's pacing/backpressure/idle wait. Avoid reading the
        // clock when an exact absolute deadline is already available.
        const bool has_exact_deadline = !quiet_wait && !injected_now.has_value()
            && clock == nullptr && result.next_work_deadline.has_value();
        const auto deadline = has_exact_deadline && can_wait
            ? *result.next_work_deadline
            : has_exact_deadline
            ? std::min(*result.next_work_deadline, current_time() + delay)
            : current_time() + delay;
        if (!poll_round_deadline_.has_value()
            || deadline < *poll_round_deadline_) {
            poll_round_deadline_ = deadline;
        }
    }
    if (poll_round_remaining_ != 0U || poll_round_immediate_) {
        return {.immediate_work = true};
    }
    const bool can_wait = poll_round_receive_wait_safe_
        && readiness_available_.load(std::memory_order_acquire);
    if (can_wait && !poll_round_deadline_.has_value()) {
        return {.receive_wait_safe = true};
    }
    std::optional<std::chrono::steady_clock::time_point> end_now;
    const auto delay = poll_round_deadline_.has_value()
        ? std::chrono::duration_cast<std::chrono::microseconds>(
              *poll_round_deadline_ - *(end_now = current_time()))
        : std::chrono::duration_cast<std::chrono::microseconds>(idle_wait_);
#if ROBOTWEAX_SRT_SUBMILLISECOND_TIMER_PACING
    if (delay <= std::chrono::microseconds::zero()) {
        return {.immediate_work = true};
    }
    // A sub-millisecond deadline (a pacing slot above ~11 Mbit/s at
    // 1316-byte payloads) is normally a timer wait: resubmitting until the
    // slot arrived kept a shard busy with an empty recvmsg and a route
    // sweep per pass. The pacer's schedule credit absorbs the timer's
    // wake-up latency. On desktop, when timer wakes have proven coarser
    // than that credit, the channel resubmits as before to preserve rate.
    // The experimental mobile policy below keeps waiting instead.
#if !ROBOTWEAX_SRT_MOBILE_TIMER_PACING
    if (coarse_timer_mode_.load(std::memory_order_relaxed)
        && delay < std::chrono::milliseconds {1}) {
        const auto now =
            end_now.has_value() && !injected_now.has_value() && clock == nullptr
            ? *end_now
            : std::chrono::steady_clock::now();
        std::lock_guard lifecycle_lock(lifecycle_mutex_);
        if (now < next_coarse_timer_probe_) {
            return {.immediate_work = true};
        }
        next_coarse_timer_probe_ = now
            + std::chrono::microseconds {
                coarse_timer_probe_spacing_.interval_microseconds()};
        return {.next_work_delay = delay,
            .receive_wait_safe = can_wait,
            .coarse_timer_probe = true,
            .next_work_deadline = poll_round_deadline_};
    }
#endif
    // Mobile's opt-in mode accepts coarse wake-up latency rather than
    // reverting to an empty immediate-resubmission loop. Ready work and
    // already-due deadlines still use the bounded immediate continuation.
    return {.next_work_delay = delay,
        .receive_wait_safe = can_wait,
        .next_work_deadline = poll_round_deadline_};
#else
    // Keep the pre-CR-12 cooperative pacing behavior on Windows and other
    // platforms, including the immediate continuation for due deadlines.
    if (delay < std::chrono::milliseconds {1}) {
        return {.immediate_work = true};
    }
    return {.next_work_delay = delay,
        .receive_wait_safe = can_wait,
        .next_work_deadline = poll_round_deadline_};
#endif
}

ConnectionRuntime::ConnectionRuntime(Configuration configuration)
    : channel_(std::move(configuration.channel))
    , channel_raw_(channel_.lock().get())
    , peer_(configuration.peer)
    , peer_socket_id_(configuration.peer_socket_id)
    , npd_enabled_(configuration.npd_enabled)
    , session_({
          .local_initial_sequence = configuration.initial_sequence,
          .peer_initial_sequence =
              configuration.has_distinct_peer_initial_sequence
              ? configuration.peer_initial_sequence
              : configuration.initial_sequence,
          .peer_socket_id = configuration.peer_socket_id,
          .send_capacity_packets = configuration.options.send_buffer_packets(),
          .receive_capacity_packets = effective_receive_capacity(configuration),
          .maximum_payload_size =
              effective_application_payload_size(configuration)
              + (configuration.npd_enabled ? 1U : 0U),
          .start_microseconds = configuration.now_function != nullptr
              ? configuration.now_function(configuration.now_context)
              : elapsed_microseconds(configuration.origin),
          // Group delivery may retire a prefix this member never received.
          // Backup and Broadcast members ACK only what they observed.
          .member_receive_initial_sequence = configuration.group
                  && (configuration.group->type == SRT_GTYPE_BACKUP
                      || configuration.group->type == SRT_GTYPE_BROADCAST)
              ? std::optional {configuration.peer_wire_initial_sequence
                        .value_or(
                            configuration.has_distinct_peer_initial_sequence
                                ? configuration.peer_initial_sequence
                                : configuration.initial_sequence)}
              : std::nullopt,
          .npd_enabled = configuration.npd_enabled,
      })
    , pacer_(100'000'000U, effective_peer_flow_window(configuration))
    , pacing_coalesce_microseconds_(configuration.pacing_coalesce_microseconds)
    , options_(configuration.options)
    , statistics_(configuration.handshake_arrival_microseconds,
          configuration.peer.wire_family() == IpAddressFamily::ipv6
              ? ipv6_statistics_packet_header_bytes
              : ipv4_statistics_packet_header_bytes)
    , origin_(configuration.origin)
    , origin_epoch_microseconds_(epoch_microseconds(configuration.origin))
    , peer_idle_timeout_microseconds_(
          static_cast<std::uint64_t>(
              configuration.peer_idle_timeout_milliseconds)
          * 1'000U)
    , last_peer_activity_microseconds_(
          configuration.handshake_arrival_microseconds)
    , handshake_replay_response_(configuration.handshake_replay_enabled
              ? configuration.handshake_replay_response
              : HandshakeAction {})
    , handshake_replay_peer_isn_(
          configuration.peer_wire_initial_sequence.value_or(
              configuration.has_distinct_peer_initial_sequence
                  ? configuration.peer_initial_sequence
                  : configuration.initial_sequence))
    , handshake_replay_peer_cookie_(configuration.handshake_replay_peer_cookie)
    , acp1_caller_transcript_(configuration.acp1_caller_transcript.size != 0U
              ? std::make_unique<Acp1CallerTranscript>(
                    configuration.acp1_caller_transcript)
              : nullptr)
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    , live_ag1_(std::move(configuration.live_ag1))
#endif
    , crypto_(std::move(configuration.crypto))
    , receiver_key_state_(configuration.receiver_key_state)
    , now_function_(configuration.now_function)
    , now_context_(configuration.now_context)
    , receive_pop_hook_for_testing_(configuration.receive_pop_hook_for_testing)
    , receive_pop_context_for_testing_(
          configuration.receive_pop_context_for_testing)
    , close_retry_hook_for_testing_(configuration.close_retry_hook_for_testing)
    , close_retry_context_for_testing_(
          configuration.close_retry_context_for_testing)
    , fec_packet_hook_for_testing_(configuration.fec_packet_hook_for_testing)
    , fec_packet_context_for_testing_(
          configuration.fec_packet_context_for_testing)
    , peer_flow_window_ceiling_(effective_peer_flow_window(configuration))
    , effective_application_payload_size_(
          effective_application_payload_size(configuration))
    , flow_window_packets_(peer_flow_window_ceiling_)
{
    if (crypto_ != nullptr)
        options_.forget_passphrase();
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    const SequenceNumber ag1_applied =
        configuration.has_distinct_peer_initial_sequence
        ? configuration.peer_initial_sequence
        : configuration.initial_sequence;
    ag1_receive_alignment_.applied = ag1_applied.value();
    ag1_receive_alignment_.wire =
        configuration.peer_wire_initial_sequence.value_or(ag1_applied).value();
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    hybrid_local_socket_id_ = configuration.local_socket_id;
#endif
    // Leave three further heartbeat opportunities inside a short local idle
    // budget. The peer timeout itself is unchanged. Keep the usual one-second
    // cadence for budgets of four seconds or longer, and cap idle heartbeat
    // traffic at 100 controls/s for unusually small configured timeouts.
    session_.configure_keepalive_interval(std::clamp<std::uint64_t>(
        peer_idle_budget_microseconds() / 4U, 10'000U, 1'000'000U));
    const std::size_t receive_capacity =
        effective_receive_capacity(configuration);
    session_.configure_efficient_retransmission(
        configuration.efficient_retransmission,
        configuration.negotiated_options.peer_periodic_nak
            || configuration.negotiated_options.periodic_nak);
    if (uses_file_congestion_control(
            configuration.options.congestion_controller())) {
        const auto maximum_bandwidth = configuration.options.get(
            SocketOption::maximum_bandwidth_bytes_per_second);
        session_.configure_file(configuration.options.message_api(),
            {
                .maximum_congestion_window_packets =
                    configuration.flow_window_packets,
                .packet_size_bytes =
                    configuration.options.maximum_segment_size(),
                .maximum_bandwidth_bytes_per_second =
                    maximum_bandwidth.value > 0
                    ? static_cast<std::uint64_t>(maximum_bandwidth.value)
                    : 0U,
                .rate_control_interval_microseconds = 10'000,
                .start_microseconds = now_microseconds(),
            },
            configuration.negotiated_options.retransmit_flag);
    } else {
        auto delivery_clock_arrival =
            configuration.handshake_arrival_microseconds;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (live_ag1_ && live_ag1_->member)
            delivery_clock_arrival +=
                ag1_r6::key_lifetime_test_release_hold_us.load(
                    std::memory_order_acquire);
#endif
        session_.configure_live(configuration.negotiated_options,
            delivery_clock_arrival, configuration.peer_handshake_timestamp,
            configuration.options.live_rate_configuration());
        session_.set_message_api(configuration.options.message_api());
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        if (live_ag1_) {
            group_readiness_source_ = live_ag1_->receive_readiness;
            // Position base on each side: the ISN that M1 carried.
            ag1_send_base_ = configuration.initial_sequence.value();
            ag1_receive_base_ =
                (configuration.has_distinct_peer_initial_sequence
                        ? configuration.peer_initial_sequence
                        : configuration.initial_sequence)
                    .value();
            const auto limits = ag1::key_lifetime_limits();
            if (crypto_)
                crypto_->set_single_key_limit(limits.positions);
            if (live_ag1_->end)
                live_ag1_->end->limit.store(
                    limits.positions, std::memory_order_release);
        }
#endif
        if (configuration.group) {
            group_readiness_source_ = configuration.group->readiness_source;
        }
        if (configuration.group && session_.tsbpd_clock_) {
            std::lock_guard lock(configuration.group->mutex);
            if (!configuration.group->closed) {
                session_.tsbpd_clock_->share_group_clock(
                    configuration.group->receive_clock);
            }
        }
    }
    standby_rtt_negotiated_ = configuration.standby_rtt_identity.is_pair();
    if (standby_rtt_negotiated_) {
        auto service = configuration.standby_rtt_service_for_testing
            ? configuration.standby_rtt_service_for_testing
            : acquire_standby_rtt_service();
        if (const auto lease = service->admit()) {
            try {
                standby_rtt_ = std::make_unique<StandbyRttState>();
            } catch (...) {
                service->release(*lease);
                throw;
            }
            standby_rtt_->service = std::move(service);
            standby_rtt_->group = configuration.group;
            standby_rtt_->lease = *lease;
            standby_rtt_->local_socket_id = configuration.local_socket_id;
            (void)standby_rtt_->measurement.configure(
                configuration.standby_rtt_identity, lease->generation,
                now_microseconds(), 1, configuration.standby_rtt_caller);
        }
    }
    const auto& filter = configuration.options
        .packet_filter_configuration();
    const bool row_only_fec =
        configuration.options.congestion_controller()
            == CongestionController::live
        && supports_row_only_fec(filter);
    const bool column_only_fec =
        configuration.options.congestion_controller()
            == CongestionController::live
        && supports_column_only_fec(filter);
    const bool matrix_fec =
        configuration.options.congestion_controller()
            == CongestionController::live
        && supports_matrix_fec(filter);
    const SequenceNumber peer_initial_sequence =
        configuration.has_distinct_peer_initial_sequence
        ? configuration.peer_initial_sequence
        : configuration.initial_sequence;
    outbound_data_requested_ = configuration.data_sender;
    if (crypto_ != nullptr && crypto_->enabled()) {
        crypto_->note_accepted_receive_sequence(EncryptionKey::none,
            peer_initial_sequence.advanced(SequenceNumber::mask));
    }
    const std::size_t fec_payload_size =
        effective_fec_payload_size(configuration, crypto_);
    if (row_only_fec) {
        row_fec_encoder_ = std::make_unique<RowFecEncoder>(
            filter, configuration.initial_sequence, fec_payload_size);
        if (filter.columns <= receive_capacity) {
            row_fec_decoder_ = std::make_unique<RowFecDecoder>(filter,
                peer_initial_sequence, receive_capacity, fec_payload_size);
        }
    } else if (column_only_fec) {
        column_fec_encoder_ = std::make_unique<ColumnFecEncoder>(
            filter, configuration.initial_sequence, fec_payload_size);
        const std::uint64_t rows =
            static_cast<std::uint64_t>(
                -static_cast<std::int64_t>(
                    filter.rows));
        const std::uint64_t matrix_size =
            static_cast<std::uint64_t>(
                filter.columns)
            * rows;
        if (matrix_size <= receive_capacity) {
            column_fec_decoder_ = std::make_unique<ColumnFecDecoder>(filter,
                peer_initial_sequence, receive_capacity, fec_payload_size);
        }
    } else if (matrix_fec) {
        matrix_fec_encoder_ = std::make_unique<MatrixFecEncoder>(
            filter, configuration.initial_sequence, fec_payload_size);
        const std::uint64_t matrix_size =
            static_cast<std::uint64_t>(
                filter.columns)
            * static_cast<std::uint64_t>(
                filter.rows);
        if (matrix_size <= receive_capacity) {
            matrix_fec_decoder_ = std::make_unique<MatrixFecDecoder>(filter,
                peer_initial_sequence, receive_capacity, fec_payload_size);
        }
    }
    if (crypto_ != nullptr && crypto_->authenticated_data_enabled()) {
        const FecRecoveryValidator validator {
            .function =
                [](void* context, const PacketView& packet) noexcept {
                    return static_cast<ConnectionRuntime*>(context)
                        ->authenticate_fec_recovery(packet);
                },
            .context = this,
        };
        if (row_fec_decoder_)
            row_fec_decoder_->set_recovery_validator(validator);
        if (column_fec_decoder_)
            column_fec_decoder_->set_recovery_validator(validator);
        if (matrix_fec_decoder_)
            matrix_fec_decoder_->set_recovery_validator(validator);
    }
    session_.configure_packet_filter(filter,
        static_cast<bool>(row_fec_decoder_)
            || static_cast<bool>(column_fec_decoder_)
            || static_cast<bool>(matrix_fec_decoder_));
    // ARQ-first FEC is re-checked against the negotiated filter and the
    // final connection shape: live, TSBPD, a matrix encoder with arq:always,
    // no group and no rendezvous. Anything else fails setup, as the
    // experimental profiles do.
    if (configuration.options.fec_policy() == FecPolicy::arqfirst
        && (configuration.group || configuration.options.rendezvous()
            || !configuration.options.supports_arqfirst_fec()
            || !matrix_fec_encoder_
            || !configuration.negotiated_options.send_tsbpd)) {
        throw std::runtime_error("unsupported ARQ-first FEC profile");
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    if (filter.experimental()) {
        const auto* selected = extensions::compiled_filter(filter.view());
        if (!selected || configuration.group
            || configuration.options.rendezvous()
            || configuration.options.transmission_type()
                != TransmissionType::live
            || configuration.options.congestion_controller()
                != CongestionController::live
            || !configuration.options.message_api()
            || configuration.options.get(SocketOption::tsbpd_mode).value == 0
            || configuration.options.encryption_enabled()
            || configuration.options.requires_authenticated_data()
            || configuration.options.effective_session_authentication()
            || (crypto_ && crypto_->enabled()))
            throw std::runtime_error("unsupported experimental filter profile");
        experimental_filter_ =
            std::make_unique<extensions::MemberFilterRuntime>();
        if (experimental_filter_->start(*selected,
                configuration.local_socket_id, configuration.peer_socket_id,
                configuration.initial_sequence, peer_initial_sequence,
                session_.send_buffer().capacity(), receive_capacity,
                configuration.options.maximum_payload_size_limit(
                    configuration.peer.wire_family()))
            != Error::none)
            throw std::runtime_error("experimental filter setup failed");
    }
#endif
    (void)session_.apply_dynamic_options(configuration.options);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (is_experimental_congestion_controller(
            configuration.options.congestion_controller())) {
        if (configuration.group || configuration.options.rendezvous()
            || (crypto_ != nullptr && crypto_->authenticated_data_enabled())
            || configuration.options.transmission_type()
                != TransmissionType::live
            || !configuration.options.message_api()
            || configuration.options.get(SocketOption::tsbpd_mode).value == 0
            || configuration.options.packet_filter_configuration().enabled)
            throw std::runtime_error(
                "unsupported experimental controller profile");
        const auto maximum =
            configuration.options
                .get(SocketOption::maximum_bandwidth_bytes_per_second)
                .value;
        const auto cap = maximum > 0
            ? static_cast<std::uint64_t>(maximum)
            : (std::numeric_limits<std::uint64_t>::max)();
        if (session_.configure_experimental_controller(
                configuration.options.congestion_controller(), cap,
                static_cast<std::uint32_t>(std::min<std::size_t>(
                    configuration.flow_window_packets, UINT32_MAX)),
                now_microseconds())
            != Error::none)
            throw std::runtime_error("experimental controller setup failed");
    }
#endif
#ifdef ENABLE_MAXREXMITBW
    retransmission_budget_.configure(
        configuration.options
            .get(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second)
            .value,
        now_microseconds());
#endif
    statistics_.update_reorder_state(
        session_.reorder_distance_packets(),
        session_.reorder_tolerance_packets());
    if (configuration.group_bound_peer_auth) {
        group_bound_peer_auth_ = true;
        backup_group_ = configuration.group;
        backup_member_id_ = configuration.group_member_id;
        backup_member_generation_ = configuration.group_member_generation;
        session_.enable_group_ack_tracking();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        group_bound_caller_ = configuration.group_bound_caller;
        prepared_group_member_ = std::move(configuration.prepared_group_member);
        initial_peer_key_request_ = configuration.initial_peer_key_request;
        if (group_bound_caller_) {
            caller_committed_ = false;
            if (crypto_ != nullptr && crypto_->enabled()
                && crypto_->anchor_group_bound_pre_ack(0U) != Error::none) {
                break_locked(0);
            }
            const std::uint64_t timeout_us =
                static_cast<std::uint64_t>(std::clamp<std::int32_t>(
                    configuration.group_commit_timeout_milliseconds, 1'000,
                    30'000))
                * 1'000U;
            group_commit_deadline_us_ = now_microseconds() + timeout_us;
        } else {
            caller_committed_ = true;
        }
#else
        caller_committed_ = !configuration.group_bound_caller;
#endif
    }
}

ConnectionRuntime::~ConnectionRuntime()
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_service_)
        hybrid_service_->close(hybrid::NativeService::Failure::lifetime);
#endif
}

std::uint64_t ConnectionRuntime::now_microseconds() const noexcept
{
    if (now_function_ != nullptr) {
        return now_function_(now_context_);
    }
    return elapsed_microseconds(origin_);
}

PacketTimestamp ConnectionRuntime::packet_timestamp(
    std::int64_t source_time_microseconds,
    std::uint64_t now_microseconds) const noexcept
{
    const std::int64_t relative = source_time_microseconds == 0
        ? static_cast<std::int64_t>(now_microseconds)
        : source_time_microseconds - origin_epoch_microseconds_;
    // A source time at or before the connection origin must not wrap to a large
    // 32-bit timestamp: the peer would read it as a value almost a full period
    // in the future and stall delivery of every later packet. Clamp it to the
    // origin instead.
    const std::int64_t bounded = relative < 0 ? 0 : relative;
    return PacketTimestamp {static_cast<std::uint32_t>(bounded)};
}

void ConnectionRuntime::sample_sender_buffer_statistics(
    std::uint64_t now) noexcept
{
    if (!statistics_.should_sample_sender_buffer(now)) {
        return;
    }
    const auto& sender = session_.send_buffer();
    statistics_.sample_sender_buffer(
        now, sender.size(),
        sender.buffered_payload_bytes(),
        sender.buffered_span_milliseconds());
}

void ConnectionRuntime::sample_receiver_buffer_statistics(
    std::uint64_t now) noexcept
{
    if (!statistics_.should_sample_receiver_buffer(now)) {
        return;
    }
    const auto& receiver = session_.receive_buffer();
    statistics_.sample_receiver_buffer(
        now, receiver.occupied(),
        receiver.buffered_payload_bytes(),
        receiver.buffered_span_milliseconds());
}

MessageIoResult ConnectionRuntime::queue_message(
    std::span<const std::byte> message,
    std::int64_t source_time_microseconds,
    bool in_order,
    bool blocking,
    std::int32_t timeout_milliseconds,
    std::int32_t ttl_milliseconds) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_ && live_ag1_->member)
        return {.status = MessageIoStatus::invalid_state};
#endif
    std::unique_lock lock(mutex_.state);
    if (group_send_state_ && !locally_closed_ && !peer_closed_ && !broken_)
        return {.status = MessageIoStatus::invalid_state};
    if (options_.control_profile() && ttl_milliseconds >= 0) {
        return {.status = MessageIoStatus::invalid_state};
    }
    in_order = in_order || options_.control_profile();
    const bool has_deadline = timeout_milliseconds >= 0;
    const Clock::time_point deadline = has_deadline
        ? Clock::now() + std::chrono::milliseconds{timeout_milliseconds}
        : Clock::time_point{};
    for (;;) {
        const bool had_unsent = session_.send_buffer().has_ordinary_unsent();
        const auto previous_retirement = had_unsent
            ? session_.next_sender_retirement_deadline()
            : std::nullopt;
        const auto result = try_queue_message_locked(
            message, source_time_microseconds, in_order, ttl_milliseconds);
        if (result.status == MessageIoStatus::success) {
            outbound_data_requested_ = true;
            const bool became_full = session_.send_buffer().available() == 0U;
            const auto updated_retirement = had_unsent
                ? session_.next_sender_retirement_deadline()
                : std::nullopt;
            const bool earlier_retirement = updated_retirement.has_value()
                && (!previous_retirement.has_value()
                    || *updated_retirement < *previous_retirement);
            lock.unlock();
            if (!had_unsent || earlier_retirement) {
                notify_channel_send_work();
            }
            if (became_full) {
                notify_readiness();
            }
            return result;
        }
        if (result.status != MessageIoStatus::would_block) {
            return result;
        }
        if (!blocking) {
            note_not_ready(SRT_EPOLL_OUT);
            return {.status = MessageIoStatus::would_block};
        }
        if (has_deadline) {
            if (Clock::now() >= deadline
                || send_ready_.wait_until(lock, deadline)
                    == std::cv_status::timeout) {
                return {.status = MessageIoStatus::timeout};
            }
        } else {
            send_ready_.wait(lock);
        }
    }
}

std::size_t ConnectionRuntime::live_input_framing_per_packet() const noexcept
{
    if (options_.transmission_type() != TransmissionType::live
        || options_.congestion_controller() != CongestionController::live
        || options_.packet_filter_configuration().enabled || npd_enabled_) {
        return 0U;
    }
    // The pacer charges the SRT datagram, excluding IP and UDP headers.
    const auto tag = crypto_ != nullptr && crypto_->authenticated_data_enabled()
        ? srt_gcm_authentication_tag_size
        : 0U;
    return packet_header_size + tag;
}

MessageIoResult ConnectionRuntime::try_queue_message_locked(
    std::span<const std::byte> message, std::int64_t source_time_microseconds,
    bool in_order, std::int32_t ttl_milliseconds) noexcept
{
    if (locally_closed_) {
        return {.status = MessageIoStatus::local_closed};
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (ag1_send_ended_ && !peer_closed_ && !broken_) {
        // The key lifetime is used up; only the drain is left.
        return {.status = MessageIoStatus::broken};
    }
    if (live_ag1_ && !live_ag1_->member && !peer_closed_ && !broken_
        && !message.empty()) {
        const std::size_t max_payload =
            session_.send_buffer().maximum_payload_size();
        if (ag1_enforces_send_limit() && max_payload != 0U) {
            const auto limits = ag1::key_lifetime_limits();
            const std::size_t packet_count =
                (message.size() + max_payload - 1U) / max_payload;
            const std::uint64_t first_pos = ag1::key_lifetime_position(
                session_.send_buffer().next_sequence().value(), ag1_send_base_);
            if (packet_count > limits.positions
                || first_pos + (packet_count - 1U) > limits.positions) {
                return {.status = MessageIoStatus::broken};
            }
        }
    }
#endif
    if (peer_closed_) {
        return {.status = MessageIoStatus::peer_closed};
    }
    if (broken_) {
        return {
            .status = MessageIoStatus::broken,
            .system_error = system_error_,
        };
    }
    if (peer_error_pending_) {
        peer_error_pending_ = false;
        if (session_.send_buffer().available() == 0U) {
            note_not_ready(SRT_EPOLL_OUT);
        }
        notify_readiness();
        return {.status = MessageIoStatus::peer_error};
    }

    const std::uint64_t now = now_microseconds();
    statistics_.update_send_duration(now, session_.send_buffer().size() != 0U);
    const std::uint64_t expiration_microseconds =
        message_expiration_microseconds(now, source_time_microseconds,
            origin_epoch_microseconds_, ttl_milliseconds);
    const std::uint32_t message_number = session_.next_message_number();
    const SequenceNumber first_sequence =
        session_.send_buffer().next_sequence();
    const Error queued = session_.queue_message(message,
        packet_timestamp(source_time_microseconds, now), in_order, now,
        expiration_microseconds, live_input_framing_per_packet());
    if (queued == Error::none) {
        statistics_.update_send_duration(now, true);
        sample_sender_buffer_statistics(now);
        if (session_.send_buffer().available() == 0U) {
            note_not_ready(SRT_EPOLL_OUT);
        }
        const MessageIoResult result {
            .status = MessageIoStatus::success,
            .bytes = message.size(),
            .message_number = message_number,
            .first_sequence = first_sequence,
            .next_sequence = session_.send_buffer().next_sequence(),
        };
        return result;
    }
    if (queued != Error::buffer_too_small) {
        return {.status = MessageIoStatus::invalid_state};
    }
    return {.status = MessageIoStatus::would_block};
}

MessageIoResult ConnectionRuntime::queue_group_message(
    std::span<const std::byte> message,
    SequenceNumber first_sequence,
    std::uint32_t message_number,
    std::int64_t source_time_microseconds,
    bool in_order,
    std::int32_t ttl_milliseconds) noexcept
{
    std::unique_lock lock(mutex_);
    if (group_send_state_ && !locally_closed_ && !peer_closed_ && !broken_)
        return {.status = MessageIoStatus::invalid_state};
    if (options_.control_profile() && ttl_milliseconds >= 0) {
        return {.status = MessageIoStatus::invalid_state};
    }
    in_order = in_order || options_.control_profile();
    if (locally_closed_) {
        return {.status = MessageIoStatus::local_closed};
    }
    if (peer_closed_) {
        return {.status = MessageIoStatus::peer_closed};
    }
    if (broken_) {
        return {
            .status = MessageIoStatus::broken,
            .system_error = system_error_,
        };
    }
    if (peer_error_pending_) {
        peer_error_pending_ = false;
        if (session_.send_buffer().available() == 0U) {
            note_not_ready(SRT_EPOLL_OUT);
        }
        notify_readiness();
        return {.status = MessageIoStatus::peer_error};
    }

    const std::uint64_t now = now_microseconds();
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
    const std::uint64_t expiration_microseconds =
        message_expiration_microseconds(
            now, source_time_microseconds,
            origin_epoch_microseconds_, ttl_milliseconds);
    const bool had_unsent = session_.send_buffer().has_ordinary_unsent();
    const auto previous_retirement =
        had_unsent ? session_.next_sender_retirement_deadline() : std::nullopt;
    const Error queued =
        session_.queue_group_message(message, first_sequence, message_number,
            packet_timestamp(source_time_microseconds, now), in_order, now,
            expiration_microseconds, live_input_framing_per_packet());
    if (queued == Error::buffer_too_small) {
        note_not_ready(SRT_EPOLL_OUT);
        return {.status = MessageIoStatus::would_block};
    }
    if (queued != Error::none) {
        return {.status = MessageIoStatus::invalid_state};
    }
    outbound_data_requested_ = true;
    statistics_.update_send_duration(now, true);
    sample_sender_buffer_statistics(now);
    const bool became_full = session_.send_buffer().available() == 0U;
    if (became_full) {
        note_not_ready(SRT_EPOLL_OUT);
    }
    const auto updated_retirement =
        had_unsent ? session_.next_sender_retirement_deadline() : std::nullopt;
    const bool earlier_retirement = updated_retirement.has_value()
        && (!previous_retirement.has_value()
            || *updated_retirement < *previous_retirement);
    const MessageIoResult result {
        .status = MessageIoStatus::success,
        .bytes = message.size(),
        .message_number = message_number,
        .first_sequence = first_sequence,
        .next_sequence = session_.send_buffer().next_sequence(),
    };
    lock.unlock();
    if (!had_unsent || earlier_retirement) {
        notify_channel_send_work();
    }
    if (became_full) {
        notify_readiness();
    }
    return result;
}

MessageIoResult ConnectionRuntime::skip_group_sequences(
    SequenceNumber next_sequence) noexcept
{
    std::unique_lock lock(mutex_);
    if (locally_closed_) {
        return {.status = MessageIoStatus::local_closed};
    }
    if (peer_closed_) {
        return {.status = MessageIoStatus::peer_closed};
    }
    if (broken_) {
        return {
            .status = MessageIoStatus::broken,
            .system_error = system_error_,
        };
    }
    const auto previous = session_.send_buffer().next_sequence();
    const Error skipped = session_.skip_group_sequences(next_sequence);
    if (skipped == Error::buffer_too_small) {
        return {.status = MessageIoStatus::would_block};
    }
    if (skipped != Error::none) {
        return {.status = MessageIoStatus::invalid_state};
    }
    lock.unlock();
    if (next_sequence != previous)
        notify_channel_send_work();
    return {
        .status = MessageIoStatus::success,
        .next_sequence = next_sequence,
    };
}

MessageIoResult ConnectionRuntime::retire_group_prefix(
    SequenceNumber confirmed_sequence) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
    std::unique_lock lock(mutex_);
    if (locally_closed_) {
        return {.status = MessageIoStatus::local_closed};
    }
    if (peer_closed_) {
        return {.status = MessageIoStatus::peer_closed};
    }
    if (broken_) {
        return {
            .status = MessageIoStatus::broken, .system_error = system_error_};
    }
    const std::int32_t advance = confirmed_sequence.distance_from(
        session_.send_buffer().next_sequence());
    if (advance > 0 && group_bound_peer_auth_ && crypto_ != nullptr
        && crypto_->enabled() && !crypto_->has_shared_transmit_schedule()) {
        const std::uint64_t target_position =
            session_.send_buffer().next_sequence_position()
            + static_cast<std::uint64_t>(advance);
        if (!crypto_->can_skip_to_position(target_position)) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            note_group_prepared_end_locked(
                ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT);
#endif
            notify_idle_expiry_locked(now_microseconds());
            break_locked(0);
            return {.status = MessageIoStatus::broken};
        }
    }
    const auto retired = session_.retire_group_prefix(confirmed_sequence);
    if (retired == Error::buffer_too_small) {
        return {.status = MessageIoStatus::would_block};
    }
    if (retired != Error::none) {
        return {.status = MessageIoStatus::invalid_state};
    }
    if (advance > 0 && group_bound_peer_auth_ && crypto_ != nullptr
        && crypto_->enabled() && !crypto_->has_shared_transmit_schedule()) {
        const std::uint64_t position =
            session_.send_buffer().next_sequence_position();
        const std::uint64_t now = now_microseconds();
        observe_key_sequence_position(position, now);
        if (crypto_->note_idle_sequence_skip(position) != Error::none) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            note_group_prepared_end_locked(
                ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT);
#endif
            notify_idle_expiry_locked(now);
            break_locked(0);
            return {.status = MessageIoStatus::broken};
        }
    }
    lock.unlock();
    notify_channel_send_work();
    notify_readiness();
    return {.status = MessageIoStatus::success,
        .next_sequence = confirmed_sequence};
}

void ConnectionRuntime::sync_backup_standby(
    SequenceNumber confirmed_sequence) noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
    std::unique_lock lock(mutex_);
    if (locally_closed_ || peer_closed_ || broken_) {
        return;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_) {
        return;
    }
#endif
    if (session_.send_buffer().size() != 0U) {
        return;
    }
    const std::int32_t lag = confirmed_sequence.distance_from(
        session_.send_buffer().next_sequence());
    if (lag <= 0) {
        return;
    }
    // Keep idle standby anchors far below the 2^29 DROPREQ horizon (and safe
    // across 2^31 rollover), and step earlier when an active key on this path
    // approaches its pre-announcement or refresh boundary.
    constexpr std::uint32_t max_standby_lag = 1U << 23U;
    std::uint32_t watermark = max_standby_lag;
    if (crypto_ != nullptr) {
        if (const auto threshold = crypto_->idle_skip_rotation_threshold()) {
            watermark = static_cast<std::uint32_t>(std::min<std::uint64_t>(
                max_standby_lag, std::max<std::uint64_t>(1U, *threshold)));
        }
    }
    if (static_cast<std::uint32_t>(lag) < watermark) {
        return;
    }
    if (group_bound_peer_auth_ && crypto_ != nullptr && crypto_->enabled()
        && !crypto_->has_shared_transmit_schedule()) {
        const std::uint64_t target_position =
            session_.send_buffer().next_sequence_position()
            + static_cast<std::uint64_t>(lag);
        if (!crypto_->can_skip_to_position(target_position)) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            note_group_prepared_end_locked(
                ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT);
#endif
            notify_idle_expiry_locked(now_microseconds());
            break_locked(0);
            return;
        }
    }
    const Error retired = session_.retire_group_prefix(confirmed_sequence);
    if (retired == Error::buffer_too_small) {
        lock.unlock();
        notify_channel_send_work();
        return;
    }
    if (retired != Error::none) {
        return;
    }
    if (crypto_ != nullptr && crypto_->enabled()
        && !crypto_->has_shared_transmit_schedule()) {
        const std::uint64_t position =
            session_.send_buffer().next_sequence_position();
        const std::uint64_t now = now_microseconds();
        observe_key_sequence_position(position, now);
        if (crypto_->note_idle_sequence_skip(position) != Error::none) {
            if (group_bound_peer_auth_) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                note_group_prepared_end_locked(
                    ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT);
#endif
                notify_idle_expiry_locked(now);
            }
            break_locked(0);
            return;
        }
    }
    lock.unlock();
    notify_channel_send_work();
}

MessageIoResult ConnectionRuntime::receive_message(
    std::span<std::byte> destination, bool blocking,
    std::int32_t timeout_milliseconds, ShortMessageBuffer short_buffer) noexcept
{
    std::unique_lock lock(mutex_);
    const bool has_deadline = timeout_milliseconds >= 0;
    const Clock::time_point deadline = has_deadline
        ? Clock::now() + std::chrono::milliseconds{timeout_milliseconds}
        : Clock::time_point{};
    for (;;) {
        const std::uint64_t now = now_microseconds();
        bool wake_channel = false;
        bool became_not_ready = false;
        const auto result = try_receive_message_locked(
            destination, now, wake_channel, became_not_ready, short_buffer);
        if (result.status == MessageIoStatus::success) {
            lock.unlock();
            if (wake_channel) {
                notify_channel_receive_release();
            }
            if (became_not_ready) {
                notify_readiness();
            }
            return result;
        }
        if (result.status != MessageIoStatus::would_block) {
            return result;
        }
        if (!blocking) {
            return {.status = MessageIoStatus::would_block};
        }
        if (has_deadline && Clock::now() >= deadline) {
            return {.status = MessageIoStatus::timeout};
        }
        const auto delivery_wakeup =
            next_receive_wakeup_locked(now);
        if (delivery_wakeup.has_value()) {
            const auto next_check = has_deadline
                ? std::min(deadline, *delivery_wakeup)
                : *delivery_wakeup;
            (void)receive_ready_.wait_until(lock, next_check);
        } else if (has_deadline) {
            (void)receive_ready_.wait_until(lock, deadline);
        } else {
            receive_ready_.wait(lock);
        }
    }
}

MessageIoResult ConnectionRuntime::try_receive_message_locked(
    std::span<std::byte> destination, std::uint64_t now, bool& wake_channel,
    bool& became_not_ready, ShortMessageBuffer short_buffer) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_
        && (!live_ag1_->member
            || live_ag1_->member->published_generation() == 0))
        return {.status = MessageIoStatus::invalid_state};
#endif
    if (!service_receiver_tlpktdrop_locked(now)) {
        return {
            .status = MessageIoStatus::broken,
            .system_error = system_error_,
        };
    }
    const auto received =
        session_.pop_message_at(destination, now, short_buffer);
    if (received) {
        if (receive_pop_hook_for_testing_ != nullptr) {
            receive_pop_hook_for_testing_(receive_pop_context_for_testing_);
        }
        wake_channel = session_.note_receive_buffer_released_needs_wakeup(now)
            || peer_closed_;
        sample_receiver_buffer_statistics(now);
        became_not_ready = !session_.data_ready_at(now);
        if (became_not_ready) {
            readiness_source_->note_not_ready(SRT_EPOLL_IN);
        }
        std::int64_t source_time = 0;
        const auto delivery = received.delivery_time_microseconds;
        if (delivery.has_value()
            && *delivery <= static_cast<std::uint64_t>(
                   std::numeric_limits<std::int64_t>::max())) {
            source_time = origin_epoch_microseconds_
                + static_cast<std::int64_t>(*delivery);
        }
        const MessageIoResult result {
            .status = MessageIoStatus::success,
            .bytes = received.bytes_written,
            .message_number = received.message_number,
            .first_sequence = received.first_sequence,
            .next_sequence = session_.receive_buffer().first_stored_sequence(),
            .source_time_microseconds = source_time,
        };
        return result;
    }
    if (received.error == Error::buffer_too_small) {
        return {.status = MessageIoStatus::buffer_too_small};
    }
    if (locally_closed_) {
        return {.status = MessageIoStatus::local_closed};
    }
    // SHUTDOWN ends the peer's send side, but complete messages already
    // in the receive buffer still have to pass through the TSBPD gate.
    const bool delivery_pending =
        session_.receive_buffer().has_complete_message()
        || session_.next_receive_delivery_time().has_value();
    if (peer_closed_ && !delivery_pending) {
        return {.status = MessageIoStatus::peer_closed};
    }
    if (broken_ && !peer_closed_) {
        return {
            .status = MessageIoStatus::broken,
            .system_error = system_error_,
        };
    }
    if (received.error != Error::would_block) {
        return {.status = MessageIoStatus::invalid_state};
    }
    return {.status = MessageIoStatus::would_block};
}

std::optional<SequenceNumber>
ConnectionRuntime::next_readable_message_sequence() noexcept
{
    std::lock_guard lock(mutex_);
    const std::uint64_t now = now_microseconds();
    if (!service_receiver_tlpktdrop_locked(now)) {
        return std::nullopt;
    }
    if (!session_.message_ready_at(now)) {
        return std::nullopt;
    }
    const auto message = session_.receive_buffer().first_complete_message();
    return message.has_value()
        ? std::optional<SequenceNumber> {message->first_sequence}
        : std::nullopt;
}

SequenceNumber ConnectionRuntime::receive_floor_sequence() noexcept
{
    std::lock_guard lock(mutex_);
    return session_.receive_buffer().first_stored_sequence();
}

bool ConnectionRuntime::has_complete_buffered_message_at(
    SequenceNumber sequence) noexcept
{
    std::lock_guard lock(mutex_);
    const auto& buffer = session_.receive_buffer();
    return buffer.first_stored_sequence() == sequence
        && buffer.has_complete_message();
}

bool ConnectionRuntime::has_buffered_receive_data() noexcept
{
    std::lock_guard lock(mutex_);
    return session_.receive_buffer().occupied() != 0U;
}

RuntimeReceiveSnapshot ConnectionRuntime::receive_snapshot(
    SequenceNumber expected, bool retire_consumed_prefix) noexcept
{
    std::lock_guard lock(mutex_);
    if (retire_consumed_prefix) {
        (void)discard_received_before_locked(expected);
    }
    const auto now = now_microseconds();
    const bool serviced = service_receiver_tlpktdrop_locked(now);
    const auto& buffer = session_.receive_buffer();
    RuntimeReceiveSnapshot result {
        .floor_sequence = buffer.first_stored_sequence(),
        .complete_expected = buffer.first_stored_sequence() == expected
            && buffer.has_complete_message(),
        .buffered = buffer.occupied() != 0U,
        .terminal = broken_ || peer_closed_ || locally_closed_,
    };
    if (serviced && session_.message_ready_at(now)) {
        result.readable_sequence = buffer.first_stored_sequence();
    }
    if (!result.readable_sequence.has_value() && !locally_closed_) {
        result.next_delivery = session_.data_ready_at(now)
            ? std::optional<Clock::time_point> {Clock::now()}
            : next_receive_wakeup_locked(now);
    }
    return result;
}

RetainedGroupReceiveBatch
ConnectionRuntime::copy_group_receive_prefix() noexcept
{
    std::lock_guard lock(mutex_);
    return {
        .copies = session_.receive_buffer().copy_complete_messages(
            GroupReceiveRetention::maximum_packets,
            GroupReceiveRetention::maximum_bytes),
        .clock = session_.receive_clock_snapshot(),
        .origin = origin_,
        .origin_epoch_microseconds = origin_epoch_microseconds_,
        .retired_at_microseconds = now_microseconds(),
        .now_function = now_function_,
        .now_context = now_context_,
    };
}

bool ConnectionRuntime::discard_received_before(
    SequenceNumber next_sequence) noexcept
{
    std::lock_guard lock(mutex_);
    return discard_received_before_locked(next_sequence);
}

bool ConnectionRuntime::discard_received_before_locked(
    SequenceNumber next_sequence) noexcept
{
    const std::uint64_t now = now_microseconds();
    const SequenceNumber previous_sequence =
        session_.receive_buffer().first_stored_sequence();
    const Error result = session_.discard_received_before(next_sequence, now);
    if (result != Error::none) {
        return false;
    }
    const SequenceNumber current_sequence =
        session_.receive_buffer().first_stored_sequence();
    if (current_sequence == previous_sequence) {
        return true;
    }
    if (crypto_ != nullptr && crypto_->enabled()) {
        crypto_->note_accepted_receive_sequence(EncryptionKey::none,
            current_sequence.advanced(SequenceNumber::mask));
    }
    sample_receiver_buffer_statistics(now);
    if (!session_.data_ready_at(now)) {
        readiness_source_->note_not_ready(SRT_EPOLL_IN);
    }
    notify_readiness();
    return true;
}

MessageIoResult ConnectionRuntime::queue_stream(
    std::span<const std::byte> bytes,
    bool blocking,
    std::int32_t timeout_milliseconds) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_)
        return {.status = MessageIoStatus::invalid_state};
#endif
    std::unique_lock lock(mutex_);
    if (group_send_state_ && !locally_closed_ && !peer_closed_ && !broken_)
        return {.status = MessageIoStatus::invalid_state};
    const bool has_deadline = timeout_milliseconds >= 0;
    const Clock::time_point deadline = has_deadline
        ? Clock::now() + std::chrono::milliseconds{timeout_milliseconds}
        : Clock::time_point{};
    for (;;) {
        if (locally_closed_) {
            return {.status = MessageIoStatus::local_closed};
        }
        if (peer_closed_) {
            return {.status = MessageIoStatus::peer_closed};
        }
        if (broken_) {
            return {
                .status = MessageIoStatus::broken,
                .system_error = system_error_,
            };
        }
        if (peer_error_pending_) {
            peer_error_pending_ = false;
            if (session_.send_buffer().available() == 0U) {
                note_not_ready(SRT_EPOLL_OUT);
            }
            notify_readiness();
            return {.status = MessageIoStatus::peer_error};
        }

        const std::uint64_t now = now_microseconds();
        statistics_.update_send_duration(
            now, session_.send_buffer().size() != 0U);
        const std::uint32_t message_number =
            session_.next_message_number();
        const bool had_unsent = session_.send_buffer().has_ordinary_unsent();
        const auto previous_retirement = had_unsent
            ? session_.next_sender_retirement_deadline()
            : std::nullopt;
        const auto queued = session_.queue_stream(bytes,
            packet_timestamp(0, now), now, live_input_framing_per_packet());
        if (queued) {
            outbound_data_requested_ = true;
            statistics_.update_send_duration(now, true);
            sample_sender_buffer_statistics(now);
            const bool became_full = session_.send_buffer().available() == 0U;
            if (became_full) {
                note_not_ready(SRT_EPOLL_OUT);
            }
            const auto updated_retirement = had_unsent
                ? session_.next_sender_retirement_deadline()
                : std::nullopt;
            const bool earlier_retirement = updated_retirement.has_value()
                && (!previous_retirement.has_value()
                    || *updated_retirement < *previous_retirement);
            const MessageIoResult result {
                .status = MessageIoStatus::success,
                .bytes = queued.bytes_accepted,
                .message_number = message_number,
            };
            lock.unlock();
            if (!had_unsent || earlier_retirement) {
                notify_channel_send_work();
            }
            if (became_full) {
                notify_readiness();
            }
            return result;
        }
        if (queued.error != Error::buffer_too_small) {
            return {.status = MessageIoStatus::invalid_state};
        }
        if (!blocking) {
            note_not_ready(SRT_EPOLL_OUT);
            return {.status = MessageIoStatus::would_block};
        }
        if (has_deadline) {
            if (Clock::now() >= deadline
                || send_ready_.wait_until(lock, deadline)
                    == std::cv_status::timeout) {
                return {.status = MessageIoStatus::timeout};
            }
        } else {
            send_ready_.wait(lock);
        }
    }
}

MessageIoResult ConnectionRuntime::receive_stream(
    std::span<std::byte> destination,
    bool blocking,
    std::int32_t timeout_milliseconds) noexcept
{
    std::unique_lock lock(mutex_);
    const bool has_deadline = timeout_milliseconds >= 0;
    const Clock::time_point deadline = has_deadline
        ? Clock::now() + std::chrono::milliseconds{timeout_milliseconds}
        : Clock::time_point{};
    for (;;) {
        const std::uint64_t now = now_microseconds();
        // A gap ahead of due bytes is dropped here as well, so a stream
        // reader is not held behind a loss whose deadline has passed.
        if (!service_receiver_tlpktdrop_locked(now)) {
            return {
                .status = MessageIoStatus::broken,
                .system_error = system_error_,
            };
        }
        const auto received = session_.pop_stream_at(destination, now);
        if (received) {
            const bool wake_channel =
                session_.note_receive_buffer_released_needs_wakeup(now)
                || peer_closed_;
            sample_receiver_buffer_statistics(now);
            const bool became_not_ready = !session_.data_ready_at(now);
            if (became_not_ready) {
                readiness_source_->note_not_ready(SRT_EPOLL_IN);
            }
            const MessageIoResult result {
                .status = MessageIoStatus::success,
                .bytes = received.bytes_written,
                .message_number = received.message_number,
                .first_sequence = received.first_sequence,
            };
            lock.unlock();
            if (wake_channel) {
                notify_channel_receive_release();
            }
            if (became_not_ready) {
                notify_readiness();
            }
            return result;
        }
        if (locally_closed_) {
            return {.status = MessageIoStatus::local_closed};
        }
        // SHUTDOWN ends the peer's send side, but buffered stream packets
        // still have to pass through the TSBPD gate before end-of-stream.
        const bool delivery_pending =
            session_.receive_buffer().has_stream_data()
            || session_.next_receive_delivery_time().has_value();
        if (peer_closed_ && !delivery_pending) {
            return {
                .status = MessageIoStatus::success,
                .bytes = 0,
            };
        }
        if (broken_ && !peer_closed_) {
            return {
                .status = MessageIoStatus::broken,
                .system_error = system_error_,
            };
        }
        if (received.error != Error::would_block) {
            return {.status = MessageIoStatus::invalid_state};
        }
        if (!blocking) {
            return {.status = MessageIoStatus::would_block};
        }
        if (has_deadline && Clock::now() >= deadline) {
            return {.status = MessageIoStatus::timeout};
        }
        const auto delivery_wakeup = next_receive_wakeup_locked(now);
        if (delivery_wakeup.has_value()) {
            const auto next_check = has_deadline
                ? std::min(deadline, *delivery_wakeup)
                : *delivery_wakeup;
            (void)receive_ready_.wait_until(lock, next_check);
        } else if (has_deadline) {
            (void)receive_ready_.wait_until(lock, deadline);
        } else {
            receive_ready_.wait(lock);
        }
    }
}

bool ConnectionRuntime::service_receiver_tlpktdrop_locked(
    std::uint64_t now) noexcept
{
    const auto expired_sensor_gaps = session_.expire_sensor_receive_gaps(now);
    if (!expired_sensor_gaps) {
        break_locked(0);
        return false;
    }
    if (expired_sensor_gaps.receiver_drop_packets != 0U) {
        std::size_t average_payload =
            statistics_.average_received_payload_bytes();
        if (average_payload == 0U) {
            average_payload = options_.maximum_payload_size();
        }
        statistics_.note_receiver_drop(
            expired_sensor_gaps.receiver_drop_packets,
            saturated_multiply(
                expired_sensor_gaps.receiver_drop_packets, average_payload));
        sample_receiver_buffer_statistics(now);
        if (!send_actions(expired_sensor_gaps.actions, now)) {
            return false;
        }
        receive_ready_.notify_all();
        notify_readiness();
    }

    const auto dropped =
        session_.drop_too_late_receiver(now);
    if (!dropped) {
        break_locked(0);
        return false;
    }
    if (dropped.receiver_drop_packets == 0U) {
        return true;
    }

    std::size_t average_payload =
        statistics_.average_received_payload_bytes();
    if (average_payload == 0U) {
        average_payload = options_.maximum_payload_size();
    }
    statistics_.note_receiver_drop(
        dropped.receiver_drop_packets,
        saturated_multiply(
            dropped.receiver_drop_packets,
            average_payload));
    sample_receiver_buffer_statistics(now);
    if (!session_.data_ready_at(now)) {
        readiness_source_->note_not_ready(SRT_EPOLL_IN);
    }
    // Buffered receive data may still be inspected after local close, but
    // cannot append controls to the FIFO owned by the close drain.
    if (!locally_closed_ && !send_actions(dropped.actions, now)) {
        return false;
    }
    receive_ready_.notify_all();
    notify_readiness();
    return true;
}

std::optional<ConnectionRuntime::Clock::time_point>
ConnectionRuntime::next_receive_wakeup_locked(
    std::uint64_t now) noexcept
{
    const auto delivery =
        session_.next_receive_delivery_time();
    if (!delivery.has_value()) {
        return std::nullopt;
    }
    // The default protocol clock is defined relative to origin_. Rebuilding
    // its steady-clock deadline from a second Clock::now() sample adds any
    // preemption between the samples to the TSBPD delay. Preserve the exact
    // protocol deadline instead. Injected clocks have no steady-clock origin
    // mapping and therefore retain relative conversion.
    return now_function_ == nullptr
        ? std::optional<Clock::time_point> {deadline_from_origin_microseconds(
              origin_, *delivery)}
        : std::optional<Clock::time_point> {
              deadline_after_relative_microseconds(now, *delivery)};
}

bool ConnectionRuntime::retransmission_ready(std::uint64_t now) noexcept
{
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (ag1_never_resend_.load(std::memory_order_acquire))
        return false;
#endif
    // Examine each queued repair once, across as many bounded polls as
    // needed. A refused unicast repair rotates to the tail; it must not
    // prevent later multicast/skip decisions, nor start another busy pass.
    if (group_data_egress_.transmit
        && group_data_egress_.transmit->unicast_repeat_limited()) {
        const auto& buffer = session_.send_buffer();
        const bool credit_ready = unicast_repeat_wait_
            && group_data_egress_.transmit->unicast_repeat_ready(
                unicast_repeat_wait_->second,
                DispatchTransmitState::unicast_repeat_clock());
        if (credit_ready)
            unicast_repeat_wait_.reset();
        if (!unicast_repeat_scan_revision_
            || *unicast_repeat_scan_revision_
                != buffer.retransmission_revision()
            || credit_ready) {
            unicast_repeat_scan_revision_ = buffer.retransmission_revision();
            unicast_repeat_scan_remaining_ =
                buffer.pending_retransmission_count();
        }
        if (unicast_repeat_wait_ && unicast_repeat_scan_remaining_ == 0U)
            return false;
    } else {
        unicast_repeat_wait_.reset();
        unicast_repeat_scan_revision_.reset();
    }
#ifdef ENABLE_MAXREXMITBW
    const auto packet = session_.peek_retransmission_packet();
    return packet.has_value()
        && retransmission_budget_.ready(
            packet_header_size + packet->payload.size(), now);
#else
    (void)now;
    return session_.has_pending_retransmission();
#endif
}

std::span<const std::byte> ConnectionRuntime::queued_control_payload(
    std::span<const std::byte> bytes) const noexcept
{
    if (acp1_controls_active()) {
        constexpr auto prefix =
            authenticated_control_inner_offset + packet_header_size;
        if (bytes.size() < prefix + 32U)
            return {};
        return bytes.subspan(prefix, bytes.size() - prefix - 32U);
    }
    return bytes.subspan(packet_header_size);
}

UdpIoResult ConnectionRuntime::send_budgeted_datagram(DatagramChannel& channel,
    std::span<const std::byte> bytes, const DatagramCompletion& completion,
    bool& budget_wait, bool writer_may_enter) noexcept
{
    const auto send = [&]() noexcept {
        UdpIoResult sent;
        if (writer_may_enter) {
            // The caller owns the wire image. The poll retains protocol
            // ownership through UDP submission and completion.
            const auto destination = peer_;
            mutex_.state.unlock();
            sent = channel.send_datagram(bytes, destination);
            mutex_.state.lock();
        } else {
            sent = channel.send_datagram(bytes, peer_);
        }
        if (refused_for_size(sent)) {
            record_oversize_send_drop(bytes.size(), sent.system_error);
            sent = {.bytes_transferred = bytes.size()};
        }
        return sent;
    };
    if (completion.unicast_repeat_state) {
        UdpIoResult sent {.error = Error::would_block};
        budget_wait = !completion.unicast_repeat_state->submit_unicast_repeat(
            bytes.size(), DispatchTransmitState::unicast_repeat_clock(), [&] {
                sent = send();
                return sent && sent.bytes_transferred == bytes.size();
            });
        return sent;
    }
    if (!completion.group_binding || !completion.group_binding->unicast_budget_)
        return send();
    auto permit =
        completion.group_binding->unicast_budget_->acquire(bytes.size());
    if (!permit) {
        budget_wait = true;
        return {.error = Error::would_block};
    }
    const auto sent = send();
    permit.finish(
        sent && sent.bytes_transferred != 0U, completion.data.retransmitted);
    return sent;
}

bool ConnectionRuntime::current_group_datagram(
    const DatagramCompletion& completion) const noexcept
{
    const auto token = session_.send_buffer().group_original_submission(
        completion.data.sequence);
    return group_send_state_
        && group_send_state_->binding == completion.group_binding && token
        && token->sequence_position == completion.group_position;
}

bool ConnectionRuntime::hold_group_budget_datagram(
    std::span<const std::byte> bytes,
    const DatagramCompletion& completion) noexcept
{
    if (group_budget_pending_) {
        break_locked(0);
        return false;
    }
    group_budget_pending_.reset(new (std::nothrow) PendingDatagram {});
    if (!group_budget_pending_) {
        break_locked(0);
        return false;
    }
    std::copy(bytes.begin(), bytes.end(), group_budget_pending_->bytes.begin());
    group_budget_pending_->size = bytes.size();
    group_budget_pending_->completion = completion;
    return true;
}

bool ConnectionRuntime::flush_group_budget_datagram(std::uint64_t now) noexcept
{
    if (!group_budget_pending_)
        return true;
    const auto& pending = *group_budget_pending_;
    if (!current_group_datagram(pending.completion)) {
        group_budget_pending_.reset();
        send_ready_.notify_all();
        return true;
    }
#ifdef ENABLE_MAXREXMITBW
    if (pending.completion.data.retransmitted
        && !retransmission_budget_.ready(pending.size, now)) {
        session_.requeue_prepared_retransmission(
            pending.completion.data.sequence);
        group_budget_pending_.reset();
        return true;
    }
#endif
    if (pending_datagram_size_ || (poll_send_budget_ && !*poll_send_budget_))
        return true;
    const auto channel = pin_channel_locked();
    if (!channel) {
        break_locked(0);
        return false;
    }
    bool wait = false;
    const auto bytes = std::span {pending.bytes}.first(pending.size);
    const auto sent =
        send_budgeted_datagram(*channel, bytes, pending.completion, wait);
    if (wait)
        return true;
    if (poll_send_budget_)
        --*poll_send_budget_;
    if (!sent) {
        if (!defer_send_error(sent, now))
            return false;
        // A real native error returns to the existing bounded retry FIFO.
        pending_datagram_head_ = std::move(group_budget_pending_);
        pending_datagram_tail_ = pending_datagram_head_.get();
        pending_datagram_size_ = 1;
        return true;
    }
    if (sent.bytes_transferred != pending.size) {
        break_locked(0);
        return false;
    }
    const auto completed = complete_datagram(bytes, pending.completion, now);
    group_budget_pending_.reset();
    send_ready_.notify_all();
    return completed;
}

std::optional<std::chrono::microseconds> ConnectionRuntime::quiet_receive_wait(
    std::uint64_t now) noexcept
{
    // Buffered DATA normally keeps the channel on its short poll. When every
    // remaining deadline lies in the future the channel can instead sleep
    // until the earliest one and let socket readiness report new input. A
    // deadline that is already due, or a pending key exchange, keeps the
    // short poll: its completion depends on work this bound does not model.
    // The cap bounds the wait for anything the list below does not cover.
    constexpr std::uint64_t maximum_quiet_wait_microseconds = 10'000;
    if (crypto_ != nullptr && !crypto_->pending_key_material().empty()
        && !key_exchange_deferred_locked()) {
        return std::nullopt;
    }
    std::uint64_t wait = maximum_quiet_wait_microseconds;
    bool due = false;
    const auto bound = [&](std::uint64_t deadline) noexcept {
        if (deadline <= now) {
            due = true;
        } else {
            wait = std::min(wait, deadline - now);
        }
    };
    bound(session_.next_control_deadline(now));
    const auto remaining = (std::numeric_limits<std::uint64_t>::max)()
        - last_peer_activity_microseconds_;
    bound(last_peer_activity_microseconds_
        + std::min(remaining, peer_idle_expiry_microseconds() + 1U));
    if (const auto deadline = session_.next_sender_retirement_deadline()) {
        bound(*deadline);
    }
    if (const auto deadline = session_.next_sensor_receive_gap_deadline()) {
        bound(*deadline);
    }
    if (const auto deadline = session_.next_receive_delivery_time()) {
        bound(*deadline);
    }
    if (const auto deadline = session_.next_tail_probe_due()) {
        bound(*deadline);
    }
    if (due) {
        return std::nullopt;
    }
    return std::chrono::microseconds {wait};
}

RuntimePollResult ConnectionRuntime::group_budget_poll_result(
    std::uint64_t now) noexcept
{
    auto delay = std::chrono::microseconds {1'000};
    if (group_budget_pending_->completion.group_binding->unicast_budget_)
        delay = group_budget_pending_->completion.group_binding->unicast_budget_
                    ->delay(group_budget_pending_->size);
    // Fairness/contention polling is bounded; protocol controls, sender TTL,
    // and receive delivery must keep their earlier existing deadlines.
    delay = std::min(delay, std::chrono::microseconds {1'000'000});
    if (crypto_ && !crypto_->pending_key_material().empty()
        && !key_exchange_deferred_locked())
        delay = std::min(delay, std::chrono::microseconds {1'000});
    const auto bound = [&](std::uint64_t deadline) {
        delay = std::min(delay,
            std::chrono::microseconds {deadline > now ? deadline - now : 0U});
    };
    bound(session_.next_control_deadline(now));
    const auto remaining = std::numeric_limits<std::uint64_t>::max()
        - last_peer_activity_microseconds_;
    bound(last_peer_activity_microseconds_
        + std::min(remaining, peer_idle_expiry_microseconds() + 1U));
    if (const auto deadline = session_.next_sender_retirement_deadline())
        bound(*deadline);
    if (const auto deadline = session_.next_receive_delivery_time()) {
        // A delivery that is already due stays due until the application
        // reads it, and nothing here advances that. Keep the short poll, as
        // quiet_receive_wait does, instead of reporting immediate work for
        // as long as the budget holds the datagram.
        if (*deadline > now)
            bound(*deadline);
        else
            delay = std::min(delay, std::chrono::microseconds {1'000});
    }
    if (const auto deadline = session_.next_tail_probe_due())
        bound(*deadline);
    return {.immediate_work = delay.count() == 0, .next_work_delay = delay};
}

bool ConnectionRuntime::submit_datagram(std::span<const std::byte> bytes,
    DatagramCompletion completion, std::uint64_t now,
    bool writer_may_enter) noexcept
{
    if (pending_datagram_size_ != 0U && completion.kind == DatagramKind::control
        && completion.control == ControlType::keepalive) {
        return true;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    // Kept uninitialized unless seal_control() writes [0, written).
    std::array<std::byte, DatagramEnvelope::maximum_size> protected_control;
    if (acp1_controls_active()) {
        const auto decoded = decode_packet(bytes);
        if (!decoded) {
            break_locked(0);
            return false;
        }
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type != ControlType::handshake) {
            std::size_t written = 0;
            if (crypto_ == nullptr
                || crypto_->session_authentication() == nullptr
                || crypto_->session_authentication()->seal_control(
                       bytes, protected_control, written)
                    != Error::none
                || written > options_.maximum_segment_size() - 48U) {
                break_locked(0);
                return false;
            }
            bytes = std::span {protected_control}.first(written);
        }
    }
#endif
    const auto channel = pin_channel_locked();
    if (!channel || bytes.empty()
        || bytes.size() > DatagramEnvelope::maximum_size) {
        break_locked(0);
        return false;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
    if (send_stage_open_ && pending_datagram_size_ == 0U
        && send_budget_beyond_stage() && stageable_datagram(completion)) {
        return stage_datagram(bytes, completion, now);
    }
    // Anything else leaves after the staged DATA that was submitted first.
    if (!flush_send_stage()) {
        return false;
    }
#endif
    if (pending_datagram_size_ == 0U
        && (poll_send_budget_ == nullptr || *poll_send_budget_ != 0U)) {
        bool budget_wait = false;
        const auto sent = send_budgeted_datagram(
            *channel, bytes, completion, budget_wait, writer_may_enter);
        if (budget_wait) {
            if (completion.unicast_repeat_state) {
                if (!unicast_repeat_wait_
                    || bytes.size() < unicast_repeat_wait_->second)
                    unicast_repeat_wait_ = {
                        completion.data.sequence, bytes.size()};
                session_.requeue_prepared_retransmission(
                    completion.data.sequence);
                return true;
            }
            return hold_group_budget_datagram(bytes, completion);
        }
        if (poll_send_budget_ != nullptr)
            --*poll_send_budget_;
        if (sent) {
            if (sent.bytes_transferred != bytes.size()) {
                break_locked(0);
                return false;
            }
            return complete_datagram(bytes, completion, now);
        }
        if (!defer_send_error(sent, now)) {
            return false;
        }
    }
    if (pending_datagram_size_ != 0U
        && completion.kind == DatagramKind::control) {
        // Bound periodic controls during both EAGAIN and route retries.
        // ACKs are cumulative; NAKs contain only newly due ranges, so restore
        // the superseded report to the loss list before replacing its marker.
        if (completion.control == ControlType::keepalive) {
            return true;
        }
        if (completion.control == ControlType::acknowledgement
            || completion.control == ControlType::negative_acknowledgement
            || completion.control == ControlType::acknowledgement_of_ack) {
            PendingDatagram* previous = nullptr;
            for (auto* pending = pending_datagram_head_.get();
                pending != nullptr;
                previous = pending, pending = pending->next.get()) {
                if (pending->completion.kind == DatagramKind::control
                    && pending->completion.control == completion.control) {
                    if (completion.control
                        == ControlType::negative_acknowledgement) {
                        session_.rearm_loss_report(queued_control_payload(
                            std::span {pending->bytes}.first(pending->size)));
                    }
                    if (acp1_controls_active()
                        && pending != pending_datagram_tail_) {
                        // ACP1 sealed these bytes with the newest control
                        // counter. Replacing an earlier node in place would
                        // emit that counter before older queued controls,
                        // and the peer's replay window could then refuse
                        // a queued DROPREQ, PEERERROR or KMREQ. Move the
                        // superseded report to the tail instead.
                        auto& link = previous != nullptr
                            ? previous->next
                            : pending_datagram_head_;
                        auto moved = std::move(link);
                        link = std::move(moved->next);
                        pending = moved.get();
                        pending_datagram_tail_->next = std::move(moved);
                        pending_datagram_tail_ = pending;
                    }
                    std::copy(
                        bytes.begin(), bytes.end(), pending->bytes.begin());
                    pending->size = bytes.size();
                    pending->completion = completion;
                    return true;
                }
            }
        }
    }
    if (pending_datagram_size_ == pending_datagram_capacity) {
        break_locked(transient_send_system_error_);
        return false;
    }
    auto pending = std::unique_ptr<PendingDatagram> {
        new (std::nothrow) PendingDatagram {}};
    if (pending == nullptr) {
        break_locked(0);
        return false;
    }
    std::copy(bytes.begin(), bytes.end(), pending->bytes.begin());
    pending->size = bytes.size();
    pending->completion = completion;
    auto* tail = pending.get();
    if (pending_datagram_tail_ != nullptr) {
        pending_datagram_tail_->next = std::move(pending);
    } else {
        pending_datagram_head_ = std::move(pending);
    }
    pending_datagram_tail_ = tail;
    ++pending_datagram_size_;
    return true;
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
bool ConnectionRuntime::stageable_datagram(
    const DatagramCompletion& completion) const noexcept
{
    // Only DATA whose completion leaves the choice and the bytes of the next
    // datagram untouched may wait for a batch. FEC and filters emit repair
    // after a source packet, and group members share budgets, positions and
    // key schedules: all of those keep the direct path.
    if (completion.kind != DatagramKind::data || completion.group_binding
        || completion.unicast_repeat_state || group_send_state_
        || group_data_egress_.mode != GroupDataEgress::Mode::normal
        || fec_encoder_active() || acp1_controls_active()) {
        return false;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    if (experimental_filter_) {
        return false;
    }
#endif
#ifdef ENABLE_MAXREXMITBW
    // The retransmission budget is consumed at completion.
    if (completion.data.retransmitted) {
        return false;
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    // A controller may read what completion advances before the next pick.
    return !session_.has_experimental_controller();
#else
    return true;
#endif
}

bool ConnectionRuntime::stage_datagram(std::span<const std::byte> bytes,
    const DatagramCompletion& completion, std::uint64_t now) noexcept
{
    constexpr auto slot = DatagramEnvelope::maximum_size;
    if (!send_stage_) {
        send_stage_.reset(new (std::nothrow) SendStage {});
        if (send_stage_) {
            send_stage_->bytes.reset(
                new (std::nothrow) std::byte[SendStage::capacity * slot]);
        }
        if (!send_stage_ || !send_stage_->bytes) {
            send_stage_.reset();
            break_locked(0);
            return false;
        }
    }
    if (send_stage_->size == SendStage::capacity && !flush_send_stage()) {
        return false;
    }
    if (pending_datagram_size_ != 0U) {
        // The flush met backpressure: this datagram joins the FIFO behind it.
        send_stage_open_ = false;
        return submit_datagram(bytes, completion, now);
    }
    auto& entry = send_stage_->entries[send_stage_->size];
    std::copy(bytes.begin(), bytes.end(),
        send_stage_->bytes.get() + send_stage_->size * slot);
    entry.size = bytes.size();
    entry.now = now;
    entry.completion = completion;
    entry.pacer_before = pacer_;
    ++send_stage_->size;
    pacer_.on_packet_sent(bytes.size(), now);
    if (crypto_ != nullptr && !completion.data.retransmitted) {
        const std::uint64_t overrun_before =
            crypto_->refresh_overrun_positions();
        if (crypto_->note_data_packet_sent() != Error::none) {
            break_locked(0);
            return false;
        }
        statistics_.note_key_refresh_overrun(
            crypto_->refresh_overrun_positions() - overrun_before);
        entry.completion.key_use_counted = true;
    }
    return true;
}

bool ConnectionRuntime::send_budget_beyond_stage() const noexcept
{
    // The budget counts UDP attempts and is charged when the stage is
    // submitted. Until then every staged datagram reserves one attempt.
    return poll_send_budget_ == nullptr
        || *poll_send_budget_ > (send_stage_ ? send_stage_->size : 0U);
}

bool ConnectionRuntime::flush_send_stage() noexcept
{
    if (!send_stage_ || send_stage_->size == 0U) {
        return true;
    }
    constexpr auto slot = DatagramEnvelope::maximum_size;
    auto& stage = *send_stage_;
    const std::size_t count = std::exchange(stage.size, 0U);
    const auto datagram = [&](std::size_t index) noexcept {
        return std::span<const std::byte> {
            stage.bytes.get() + index * slot, stage.entries[index].size};
    };
    const auto release = [&]() noexcept {
        for (std::size_t index = 0; index < count; ++index) {
            stage.entries[index].completion = {};
        }
    };
    const auto channel = pin_channel_locked();
    if (!channel) {
        release();
        break_locked(0);
        return false;
    }
    std::array<std::span<const std::byte>, SendStage::capacity> datagrams;
    for (std::size_t index = 0; index < count; ++index) {
        datagrams[index] = datagram(index);
    }
    UdpIoResult rejection;
    const std::size_t accepted = channel->send_datagram_batch(
        std::span {datagrams}.first(count), peer_, rejection);
    if (poll_send_budget_ != nullptr) {
        // Each accepted datagram and the refused one were UDP attempts; what
        // was staged behind a refusal was never offered.
        const std::size_t attempts = accepted + (accepted < count ? 1U : 0U);
        *poll_send_budget_ -= std::min(*poll_send_budget_, attempts);
    }
    // Exactly the accepted prefix completes, in submission order. A datagram
    // refused for its size counts as lost on the path and completes with it.
    const bool refused = accepted < count && refused_for_size(rejection);
    if (refused) {
        record_oversize_send_drop(
            datagram(accepted).size(), rejection.system_error);
    }
    const std::size_t completed = accepted + (refused ? 1U : 0U);
    completing_staged_datagram_ = true;
    for (std::size_t index = 0; index < completed; ++index) {
        const auto& entry = stage.entries[index];
        if (!complete_datagram(datagram(index), entry.completion, entry.now)) {
            completing_staged_datagram_ = false;
            release();
            return false;
        }
    }
    completing_staged_datagram_ = false;
    if (completed == count) {
        release();
        return true;
    }
    // UDP did not take the rest, so its pacing has not happened either.
    pacer_ = stage.entries[completed].pacer_before;
    if (rejection) {
        // A short submission stays terminal.
        release();
        break_locked(0);
        return false;
    }
    if (refused) {
        // Nothing failed for the rest; offer it again at the next flush.
        next_datagram_retry_microseconds_ = 0;
    } else if (!defer_send_error(rejection, stage.entries[count - 1U].now)) {
        release();
        return false;
    }
    // The existing retry FIFO is empty whenever DATA is staged. It keeps the
    // unaccepted rest in order and completes each datagram when UDP takes it.
    for (std::size_t index = completed; index < count; ++index) {
        auto pending = std::unique_ptr<PendingDatagram> {
            new (std::nothrow) PendingDatagram {}};
        if (pending == nullptr
            || pending_datagram_size_ == pending_datagram_capacity) {
            release();
            break_locked(0);
            return false;
        }
        const auto bytes = datagram(index);
        std::copy(bytes.begin(), bytes.end(), pending->bytes.begin());
        pending->size = bytes.size();
        pending->completion = std::move(stage.entries[index].completion);
        auto* tail = pending.get();
        if (pending_datagram_tail_ != nullptr) {
            pending_datagram_tail_->next = std::move(pending);
        } else {
            pending_datagram_head_ = std::move(pending);
        }
        pending_datagram_tail_ = tail;
        ++pending_datagram_size_;
    }
    release();
    return true;
}
#endif

bool ConnectionRuntime::complete_datagram(std::span<const std::byte> bytes,
    const DatagramCompletion& completion, std::uint64_t now) noexcept
{
    if (completion.group_binding)
        now =
            now_microseconds(); // Observe complete UDP acceptance, not selection.
    transient_send_failure_since_.reset();
    transient_send_system_error_ = 0;
    if (completion.kind == DatagramKind::data) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (completion.group_binding && !completion.data.retransmitted
            && group_send_state_
            && group_send_state_->binding == completion.group_binding
            && group_send_state_->generation
                == completion.group_binding->member_generation_
            && completion.group_position
                >= completion.group_binding->runtime_position_origin_) {
            const auto base =
                std::chrono::duration_cast<std::chrono::microseconds>(
                    origin_.time_since_epoch())
                    .count();
            if (base >= 0
                && now <= UINT64_MAX - static_cast<std::uint64_t>(base))
                (void)group_send_state_->unicast_originals.note(
                    completion.group_position
                        - completion.group_binding->runtime_position_origin_,
                    static_cast<std::uint64_t>(base) + now);
        }
#endif
        if (completion.group_binding && !completion.data.retransmitted)
            (void)session_.note_group_unicast_submitted(
                {completion.data.sequence, completion.group_position}, now);
        else
            session_.note_packet_submitted(completion.data.sequence);
        if (standby_rtt_) {
            standby_rtt_->last_data = now;
            standby_rtt_->measurement.pause();
            (void)standby_rtt_->service->request(standby_rtt_->lease, false);
        }
        if (fec_encoder_active() && !completion.data.retransmitted) {
            const PacketView wire_packet {
                .kind = PacketKind::data,
                .data = completion.data,
                .payload = bytes.subspan(packet_header_size),
            };
            if (feed_fec_source(wire_packet) != Error::none) {
                break_locked(0);
                return false;
            }
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
        if (experimental_filter_ && !completion.data.retransmitted
            && experimental_filter_->source_sent(
                   {.kind = PacketKind::data,
                       .data = completion.data,
                       .payload = bytes.subspan(packet_header_size)},
                   session_.send_buffer().first_sequence(), now)
                != Error::none) {
            break_locked(0);
            return false;
        }
#endif
        statistics_.note_data_sent(
            completion.payload_size, completion.data.retransmitted);
        const auto& live = session_.live_options();
        if (live.send_tsbpd && live.peer_receive_delay_milliseconds != 0U) {
            // Compare wrapped DATA timestamps with the connection-relative
            // send time. An earlier source time cannot shorten the grace
            // window, and a later packet cannot erase a future playout time.
            const auto future_source_microseconds = std::max<std::int64_t>(0,
                completion.data.timestamp.distance_from(
                    PacketTimestamp {static_cast<std::uint32_t>(now)}));
            // Give the peer's playout thread time to release the tail before
            // SHUTDOWN. The configured linger deadline still caps the wait.
            constexpr std::uint64_t peer_playout_grace_microseconds = 20'000U;
            const auto deadline = deadline_after_relative_microseconds(0U,
                static_cast<std::uint64_t>(future_source_microseconds)
                    + live.peer_receive_delay_milliseconds * 1'000ULL
                    + peer_playout_grace_microseconds);
            if (!linger_playout_deadline_
                || deadline > *linger_playout_deadline_)
                linger_playout_deadline_ = deadline;
        }
        diagnostics::trace_udp_submit(now, completion.data.sequence.value(),
            completion.data.retransmitted, completion.payload_size,
            session_.send_buffer().size(),
            session_.send_buffer().packets_in_flight());
        if (!completion.group_binding || completion.data.retransmitted)
            session_.note_data_packet_sent(now, completion.data.retransmitted);
        else
            session_.note_packet_sent(now);
        if (completion.data.retransmitted) {
#ifdef ENABLE_MAXREXMITBW
            retransmission_budget_.consume(bytes.size(), now);
#endif
            session_.note_retransmission_sent(completion.data.sequence, now);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
        if (!completing_staged_datagram_)
#endif
            pacer_.on_packet_sent(bytes.size(), now);
        bool count_key_use = crypto_ != nullptr
            && !completion.data.retransmitted && !completion.group_binding;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
        count_key_use = count_key_use && !completion.key_use_counted;
#endif
        if (count_key_use) {
            const std::uint64_t overrun_before =
                crypto_->refresh_overrun_positions();
            if (crypto_->note_data_packet_sent() != Error::none) {
                break_locked(0);
                return false;
            }
            statistics_.note_key_refresh_overrun(
                crypto_->refresh_overrun_positions() - overrun_before);
        }
    } else {
        if (completion.kind == DatagramKind::filter) {
            statistics_.note_sender_filter_extra(completion.payload_size);
            consume_fec_control();
            pacer_.on_packet_sent(bytes.size(), now);
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
        else if (completion.kind == DatagramKind::experimental_filter) {
            statistics_.note_sender_filter_extra(completion.payload_size);
            experimental_filter_->consume();
            pacer_.on_packet_sent(bytes.size(), now);
        }
#endif
        else if (completion.kind == DatagramKind::control) {
            statistics_.note_control_sent(completion.control);
        } else if (completion.kind == DatagramKind::key_request) {
            last_key_material_send_microseconds_ = now;
        }
        session_.note_packet_sent(now);
    }
    return true;
}

bool ConnectionRuntime::defer_send_error(
    const UdpIoResult& failure, std::uint64_t now) noexcept
{
    const bool transient_system_error = failure.error == Error::io_error
        && UdpSocket::is_transient_send_error(failure.system_error);
    if (failure.error != Error::would_block && !transient_system_error) {
        break_locked(failure.system_error);
        return false;
    }
    if (transient_system_error) {
        if (!transient_send_failure_since_.has_value()) {
            transient_send_failure_since_ = now;
        }
        transient_send_system_error_ = failure.system_error;
    }
    if (transient_send_failure_since_.has_value()) {
        // A route can recover without replacing the UDP socket. Keep its
        // datagram in the FIFO, but do not retry a persistent failure forever
        // while inbound traffic continues to refresh the peer idle timer.
        const auto retry_window = std::min(peer_idle_budget_microseconds(),
            maximum_transient_send_retry_microseconds);
        if (now >= *transient_send_failure_since_
            && now - *transient_send_failure_since_ >= retry_window) {
            break_locked(transient_send_system_error_);
            return false;
        }
    }
    next_datagram_retry_microseconds_ = now
        + std::min<std::uint64_t>(
            1'000U, std::numeric_limits<std::uint64_t>::max() - now);
    return true;
}

bool ConnectionRuntime::flush_pending_datagrams(std::uint64_t now) noexcept
{
    if (pending_datagram_size_ == 0U
        || now < next_datagram_retry_microseconds_) {
        return true;
    }
    const auto channel = pin_channel_locked();
    if (!channel) {
        break_locked(0);
        return false;
    }
    for (std::size_t count = 0;
        count < maximum_send_batch && pending_datagram_size_ != 0U; ++count) {
        auto& pending = *pending_datagram_head_;
        const auto bytes = std::span {pending.bytes}.first(pending.size);
        bool current = true;
        if (pending.completion.kind == DatagramKind::control
            && pending.completion.control
                == ControlType::negative_acknowledgement) {
            // Rebuild from surviving losses in poll_timers, rather than send
            // stale bytes for DATA that arrived or was dropped during retry.
            session_.rearm_loss_report(queued_control_payload(bytes));
            current = false;
        } else if (pending.completion.kind == DatagramKind::data) {
            // ACK/TTL/TLPKTDROP can retire a prepared packet during the wait.
            current = session_.send_buffer().retains_packet(
                pending.completion.data.sequence);
            if (pending.completion.group_binding) {
                current = current && current_group_datagram(pending.completion);
            }
        } else if (pending.completion.kind == DatagramKind::key_request) {
            // An earlier copy may have been acknowledged while this retry
            // waited. Never let its completion timestamp delay a new rotation.
            const auto material = crypto_ != nullptr
                ? crypto_->pending_key_material()
                : std::span<const std::byte> {};
            auto queued_material = queued_control_payload(bytes);
            if (crypto_ != nullptr
                && crypto_->session_authentication() != nullptr) {
                // Locally serialized controls include the counter and tag.
                // Compare only the KM body without advancing replay state.
                if (queued_material.size() <= authenticated_key_overhead) {
                    queued_material = {};
                } else {
                    queued_material = queued_material.subspan(
                        8, queued_material.size() - authenticated_key_overhead);
                }
            }
            current = !material.empty()
                && material.size() == queued_material.size()
                && std::equal(
                    material.begin(), material.end(), queued_material.begin());
        }
#ifdef ENABLE_MAXREXMITBW
        if (current && pending.completion.kind == DatagramKind::data
            && pending.completion.data.retransmitted
            && !retransmission_budget_.ready(pending.size, now)) {
            // A changed budget must not hold controls behind this DATA retry.
            // Restore loss work; the main scheduler will wait for its budget.
            session_.requeue_prepared_retransmission(
                pending.completion.data.sequence);
            current = false;
        }
#endif
        if (current) {
            if (poll_send_budget_ != nullptr) {
                if (*poll_send_budget_ == 0U) {
                    return true;
                }
            }
            bool budget_wait = false;
            const auto sent = send_budgeted_datagram(
                *channel, bytes, pending.completion, budget_wait);
            if (budget_wait && pending.completion.unicast_repeat_state) {
                if (!unicast_repeat_wait_
                    || pending.size < unicast_repeat_wait_->second)
                    unicast_repeat_wait_ = {
                        pending.completion.data.sequence, pending.size};
                session_.requeue_prepared_retransmission(
                    pending.completion.data.sequence);
                auto retired = std::move(pending_datagram_head_);
                pending_datagram_head_ = std::move(retired->next);
                if (!pending_datagram_head_)
                    pending_datagram_tail_ = nullptr;
                --pending_datagram_size_;
                next_datagram_retry_microseconds_ = 0;
                continue;
            }
            if (budget_wait) {
                if (group_budget_pending_) {
                    break_locked(0);
                    return false;
                }
                auto held = std::move(pending_datagram_head_);
                pending_datagram_head_ = std::move(held->next);
                if (!pending_datagram_head_)
                    pending_datagram_tail_ = nullptr;
                --pending_datagram_size_;
                group_budget_pending_ = std::move(held);
                next_datagram_retry_microseconds_ = 0;
                transient_send_failure_since_.reset();
                transient_send_system_error_ = 0;
                continue;
            }
            if (poll_send_budget_)
                --*poll_send_budget_;
            if (!sent) {
                return defer_send_error(sent, now);
            }
            if (sent.bytes_transferred != pending.size) {
                break_locked(0);
                return false;
            }
            if (!complete_datagram(bytes, pending.completion, now)) {
                return false;
            }
        }
        auto completed = std::move(pending_datagram_head_);
        pending_datagram_head_ = std::move(completed->next);
        if (pending_datagram_head_ == nullptr) {
            pending_datagram_tail_ = nullptr;
        }
        --pending_datagram_size_;
        next_datagram_retry_microseconds_ = 0;
    }
    if (pending_datagram_size_ == 0U) {
        transient_send_failure_since_.reset();
        transient_send_system_error_ = 0;
        send_ready_.notify_all();
    }
    return true;
}

RuntimePollResult ConnectionRuntime::pending_send_poll_result(
    std::uint64_t now) const noexcept
{
    if (now >= next_datagram_retry_microseconds_) {
        return {.immediate_work = true};
    }
    // A receive-heavy channel may poll repeatedly before the retry deadline;
    // do not issue another syscall or request sub-millisecond busy polling.
    return {.next_work_delay = std::chrono::milliseconds {1}};
}

bool ConnectionRuntime::send_actions(
    const ReliabilityActions& actions,
    std::uint64_t now) noexcept
{
    for (std::size_t index = 0; index < actions.size; ++index) {
        const auto& action = actions.values[index];
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        // Sender drops consume sequence positions even if the DATA was
        // never selected. In particular a drop can retire the final position.
        if (action.sender_drop_reason != SenderDropReason::none)
            (void)note_ag1_sender_position_locked(
                action.drop.sequences.last, now);
#endif
        switch (action.sender_drop_reason) {
        case SenderDropReason::message_ttl:
            statistics_.note_sender_message_ttl_drop(
                action.dropped_packets, action.dropped_bytes);
            break;
        case SenderDropReason::too_late_packet_drop:
            statistics_.note_sender_tlpktdrop(
                action.dropped_packets, action.dropped_bytes);
            diagnostics::trace_tlpktdrop_counter(now,
                action.drop.sequences.first.value(),
                action.drop.sequences.last.value(), action.dropped_packets,
                action.dropped_bytes, session_.send_buffer().size(),
                session_.send_buffer().packets_in_flight());
            break;
        case SenderDropReason::none:
            break;
        }
    }

    if (acp1_controls_active() && options_.maximum_segment_size() < 256U) {
        break_locked(0);
        return false;
    }
    for (std::size_t index = 0; index < actions.size; ++index) {
        const auto& action = actions.values[index];
        auto losses = actions.loss_ranges(action);
        const auto maximum_ranges = acp1_controls_active()
            ? (options_.maximum_segment_size() - 48U
                  - authenticated_control_overhead - packet_header_size)
                / 8U
            : maximum_loss_ranges_for_segment_size();
        do {
            const auto count = std::min(losses.size(), maximum_ranges);
            // Only the encoded prefix is submitted.
            std::array<std::byte, 1500> datagram;
            const auto encoded =
                encode_reliability_action(action, losses.first(count),
                    PacketTimestamp {static_cast<std::uint32_t>(now)},
                    peer_socket_id_, datagram);
            if (!encoded) {
                break_locked(0);
                return false;
            }
            const auto type = control_type(actions.values[index].kind);
            if (!type.has_value()) {
                break_locked(0);
                return false;
            }
            if (!submit_datagram(
                    std::span {datagram}.first(encoded.bytes_written),
                    {.kind = DatagramKind::control, .control = *type}, now)) {
                return false;
            }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            if (commit_ack_pending_
                && action.kind == ReliabilityActionKind::acknowledgement
                && action.acknowledgement.kind == AcknowledgementKind::full
                && action.acknowledgement.acknowledgement_number != 0U) {
                commit_ack_last_number_ =
                    action.acknowledgement.acknowledgement_number;
                if (action.acknowledgement.next_sequence.distance_from(
                        listener_committed_floor_)
                    > 0) {
                    listener_committed_floor_ =
                        action.acknowledgement.next_sequence;
                }
            }
#endif
            losses = losses.subspan(count);
        } while (!losses.empty());
    }
    return true;
}

void ConnectionRuntime::set_group_data_egress(
    const GroupDataEgress& egress) noexcept
{
    std::lock_guard lock(mutex_);
    if (group_send_state_) {
        // External ownership is exclusive for this runtime. A legacy election
        // cannot rewrite retained canonical identity or create another producer.
        group_send_state_->binding.reset();
        return;
    }
    group_data_egress_ = egress;
}

ConnectionRuntime::GroupDataEgress
ConnectionRuntime::group_data_egress() const noexcept
{
    std::lock_guard lock(mutex_);
    return group_data_egress_;
}

bool ConnectionRuntime::send_data(
    const OutboundPacket& packet,
    std::uint64_t now) noexcept
{
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (ag1_never_resend_.load(std::memory_order_acquire)
        && packet.header.retransmitted)
        std::abort(); // Final fixture assertion: no retransmission reaches UDP.
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_ && live_ag1_->member)
        return false;
#endif
    if (packet.canonical_group) {
        // Policy is captured in the history slot. Never consult mutable egress
        // delivery, prepare another key, rewrite its destination or reseal.
        if (!group_send_state_ || !group_send_state_->binding)
            return true;
        const auto frame =
            session_.mutable_datagram_storage(packet.header.sequence);
        if (frame.size() != srt::detail::PayloadPool::slot_stride
            || packet.payload.size() > maximum_data_payload_size
            || (!packet.payload.empty()
                && packet.payload.data()
                    != frame.data() + packet_header_size)) {
            break_locked(0);
            return false;
        }
        const auto encoded =
            encode_packet({.kind = PacketKind::data, .data = packet.header},
                frame.first(packet_header_size));
        if (!encoded || encoded.bytes_written != packet_header_size) {
            break_locked(0);
            return false;
        }
        return submit_datagram(
            frame.first(packet_header_size + packet.payload.size()),
            {.kind = DatagramKind::data,
                .data = packet.header,
                .payload_size = packet.plaintext_size,
                .group_binding = group_send_state_->binding,
                .group_position = packet.sequence_position},
            now);
    }
    if (!packet.header.retransmitted
        && group_data_egress_.mode == GroupDataEgress::Mode::suppress) {
        // Another member transmits this original to the multicast group.
        // Record it as sent so the receiver's ACK can retire it and a NAK
        // can select it for unicast retransmission from this buffer.
        session_.note_packet_submitted(packet.header.sequence);
        return true;
    }
    MutablePacketView view;
    view.kind = PacketKind::data;
    view.data = packet.header;
    if (group_data_egress_.mode != GroupDataEgress::Mode::normal) {
        // Every DATA packet of a dispatch member, original or repeat, names
        // the dispatch group as its destination: receivers route that ID on
        // both of their sockets, and an authenticated header stays
        // identical whichever path carries the packet.
        view.data.destination_socket_id =
            group_data_egress_.destination_socket_id;
    }
    const bool encrypted_retransmission =
        packet.header.retransmitted
        && packet.header.encryption_key != EncryptionKey::none;
    const bool authenticated_data =
        crypto_ != nullptr && crypto_->authenticated_data_enabled();
    if (fec_encoder_active() && !packet.header.retransmitted
        && authenticated_data
        && packet.header.boundary != MessageBoundary::solo) {
        break_locked(0);
        return false;
    }
    if (crypto_ != nullptr && crypto_->enabled()
        && !encrypted_retransmission) {
        view.data.encryption_key =
            crypto_->sender_key_for(packet.header.sequence);
    }
    // Frame directly inside the SendBuffer slot's 16-byte header headroom and
    // encrypt/seal in place to avoid staging copies and preserve copy-backs.
    // Every failure breaks the connection immediately without submitting.
    const auto frame =
        session_.mutable_datagram_storage(packet.header.sequence);
    if (frame.size() != srt::detail::PayloadPool::slot_stride
        || packet.payload.size() > maximum_data_payload_size
        || (!packet.payload.empty()
            && packet.payload.data() != frame.data() + packet_header_size)) {
        break_locked(0);
        return false;
    }
    const auto header_bytes = frame.first(packet_header_size);
    const auto payload_storage = frame.subspan(packet_header_size);
    std::size_t datagram_size = 0U;
    if (authenticated_data && !encrypted_retransmission) {
        const auto budget =
            options_.payload_budget(peer_.wire_family(), CryptoMode::aes_gcm);
        const auto prepared = prepare_protected_payload(
            payload_storage, packet.payload.size(), budget);
        if (!prepared) {
            break_locked(0);
            return false;
        }
        // Encode the exact header before sealing because all canonical header
        // bytes except the retransmission flag are authenticated as AAD.
        const auto encoded_header = encode_packet(view, header_bytes);
        EncryptionKey key = EncryptionKey::none;
        if (!encoded_header
            || encoded_header.bytes_written != packet_header_size
            || crypto_->seal(view.data, packet.payload,
                   prepared.payload.ciphertext,
                   prepared.payload.authentication_tag, key)
                != Error::none
            || key != view.data.encryption_key) {
            break_locked(0);
            return false;
        }
        const auto protected_payload =
            payload_storage.first(prepared.bytes_written);
        if (session_.preserve_protected_payload(packet.header.sequence, key,
                CryptoMode::aes_gcm, protected_payload)
            != Error::none) {
            break_locked(0);
            return false;
        }
        datagram_size = packet_header_size + prepared.bytes_written;
    } else if (crypto_ != nullptr && crypto_->enabled()
        && !encrypted_retransmission) {
        const auto encoded_header = encode_packet(view, header_bytes);
        const auto payload = payload_storage.first(packet.payload.size());
        EncryptionKey key = EncryptionKey::none;
        if (!encoded_header
            || encoded_header.bytes_written != packet_header_size
            || crypto_->encrypt(
                   packet.header.sequence, packet.payload, payload, key)
                != Error::none
            || key != view.data.encryption_key) {
            break_locked(0);
            return false;
        }
        if (session_.preserve_encrypted_payload(
                packet.header.sequence, key, payload)
            != Error::none) {
            break_locked(0);
            return false;
        }
        datagram_size = packet_header_size + packet.payload.size();
    } else {
        const auto encoded_header = encode_packet(view, header_bytes);
        if (!encoded_header
            || encoded_header.bytes_written != packet_header_size) {
            break_locked(0);
            return false;
        }
        datagram_size = packet_header_size + packet.payload.size();
    }
    const std::size_t application_payload_size = authenticated_data
            && encrypted_retransmission
            && packet.payload.size() >= srt_gcm_authentication_tag_size
        ? packet.payload.size() - srt_gcm_authentication_tag_size
        : packet.payload.size();
    DatagramCompletion completion {.kind = DatagramKind::data,
        .data = view.data,
        .payload_size = npd_enabled_ ? datagram_size - packet_header_size
                                     : application_payload_size};
    bool multicast_path = !packet.header.retransmitted
        && group_data_egress_.mode == GroupDataEgress::Mode::redirect;
    DispatchTransmitState::RepeatDecision repeat_decision;
    const bool selected_unicast = unicast_repeat_wait_
        && unicast_repeat_wait_->first == packet.header.sequence;
    if (!selected_unicast && packet.header.retransmitted
        && group_data_egress_.mode != GroupDataEgress::Mode::normal
        && group_data_egress_.transmit != nullptr
        && group_data_egress_.repeat_threshold != 0U) {
        // Several receivers lost the same packet: repeat it once to all of
        // them instead of once per receiver. The window is a couple of this
        // link's round trips, since the receivers' NAKs arrive within that.
        const auto& rtt = session_.rtt();
        const std::uint64_t window = std::clamp<std::uint64_t>(
            rtt.has_sample() ? 2ULL * rtt.smoothed_microseconds() : 100'000U,
            10'000U, 1'000'000U);
        repeat_decision = group_data_egress_.transmit->note_repeat(
            packet.header.sequence, group_data_egress_.member_id, now,
            group_data_egress_.repeat_threshold, window);
        if (repeat_decision.skip) {
            // Already repeated to the group by another member: account for
            // the repeat on this session without a datagram.
            group_data_egress_.transmit->note_unicast_repeat_skipped();
            session_.note_packet_submitted(packet.header.sequence);
            session_.note_retransmission_sent(packet.header.sequence, now);
            return true;
        }
        multicast_path = repeat_decision.multicast;
    }
    if (multicast_path) {
        // All multicast originals and aggregated repairs use the same source.
        // The independent channel is send-only and never owns member routes.
        const auto pinned = group_data_egress_.transmit_channel
            ? ChannelPin {.owned = {},
                  .raw = group_data_egress_.transmit_channel.get()}
            : pin_channel_locked();
        if (!pinned) {
            if (repeat_decision.multicast) {
                group_data_egress_.transmit->complete_repeat(
                    packet.header.sequence, repeat_decision.attempt, false);
            }
            break_locked(0);
            return false;
        }
        const auto bytes = frame.first(datagram_size);
        const auto sent =
            pinned->send_datagram(bytes, group_data_egress_.destination);
        if (repeat_decision.multicast) {
            group_data_egress_.transmit->complete_repeat(packet.header.sequence,
                repeat_decision.attempt,
                sent && sent.bytes_transferred == bytes.size());
        }
        if (sent && sent.bytes_transferred == bytes.size()) {
            if (group_data_egress_.transmit != nullptr) {
                group_data_egress_.transmit->note_multicast_sent(
                    bytes.size(), packet.header.retransmitted);
            }
            return complete_datagram(bytes, completion, now);
        }
        if (refused_for_size(sent)) {
            record_oversize_send_drop(bytes.size(), sent.system_error);
            if (repeat_decision.multicast) {
                completion.unicast_repeat_state = group_data_egress_.transmit;
                return submit_datagram(bytes, completion, now);
            }
            session_.note_packet_submitted(packet.header.sequence);
            if (packet.header.retransmitted) {
                session_.note_retransmission_sent(packet.header.sequence, now);
            }
            return true;
        }
        if (!sent && !UdpSocket::is_transient_send_error(sent.system_error)) {
            break_locked(sent.system_error);
            return false;
        }
        if (repeat_decision.multicast) {
            // A local multicast failure did not repair this receiver. Use
            // its ordinary bounded unicast retry path with the same packet.
            completion.unicast_repeat_state = group_data_egress_.transmit;
            return submit_datagram(bytes, completion, now);
        }
        // A transient multicast send failure drops this copy for every
        // receiver; each one recovers it by NAK over its own link.
        session_.note_packet_submitted(packet.header.sequence);
        if (packet.header.retransmitted) {
            session_.note_retransmission_sent(packet.header.sequence, now);
        }
        return true;
    }
    if (packet.header.retransmitted
        && (group_data_egress_.mode == GroupDataEgress::Mode::suppress
            || group_data_egress_.mode == GroupDataEgress::Mode::redirect)) {
        completion.unicast_repeat_state = group_data_egress_.transmit;
    }
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
    if (active_channel_ && poll_send_budget_ && *poll_send_budget_ != 0U
        && pending_datagram_size_ == 0U && !group_readiness_source_
        && !group_send_state_
        && group_data_egress_.mode == GroupDataEgress::Mode::normal
        && view.data.encryption_key == EncryptionKey::none
        && !(crypto_ && crypto_->enabled()) && !fec_encoder_active()
        && !options_.experimental_acp1()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
        && !experimental_filter_
#endif
        && datagram_size <= DatagramEnvelope::maximum_size) {
        // Enqueue may change the send buffer while the syscall is in flight.
        // Keep the bytes valid through both completion and deferred retry.
        std::array<std::byte, DatagramEnvelope::maximum_size> owned;
        std::copy_n(frame.begin(), datagram_size, owned.begin());
        return submit_datagram(
            std::span {owned}.first(datagram_size), completion, now, true);
    }
#endif
    return submit_datagram(frame.first(datagram_size), completion, now);
}

bool ConnectionRuntime::send_filter_control(
    std::uint64_t now) noexcept
{
    if (!fec_encoder_active()) {
        return false;
    }
    const auto packet = fec_control_packet();
    if (!packet.has_value()) {
        return false;
    }
    MutablePacketView view;
    view.kind = PacketKind::data;
    view.data = packet->header;
    if (crypto_ != nullptr && crypto_->enabled()) {
        // The recovery payload already protects ciphertext and is not
        // encrypted a second time. Haivision still stamps the active key
        // selector into the outer data header.
        view.data.encryption_key =
            crypto_->active_sender_key();
    }
    view.payload = packet->payload;
    // seal_fec() writes [0, written) and encode_packet() writes [0, bytes_written).
    std::array<std::byte, maximum_data_payload_size> authenticated_parity;
    if (effective_session_authentication()) {
        std::size_t written = 0;
        if (crypto_ == nullptr || crypto_->session_authentication() == nullptr
            || crypto_->session_authentication()->seal_fec(
                   view.data, view.payload, authenticated_parity, written)
                != Error::none) {
            break_locked(0);
            return false;
        }
        view.payload = std::span {authenticated_parity}.first(written);
    }
    std::array<std::byte, 1500> datagram;
    const auto encoded = encode_packet(view, datagram);
    if (!encoded) {
        break_locked(0);
        return false;
    }
    return submit_datagram(std::span {datagram}.first(encoded.bytes_written),
        {.kind = DatagramKind::filter, .payload_size = packet->payload.size()},
        now);
}

bool ConnectionRuntime::fec_encoder_active() const noexcept
{
    return row_fec_encoder_ != nullptr || column_fec_encoder_ != nullptr
        || matrix_fec_encoder_ != nullptr;
}

Error ConnectionRuntime::feed_fec_source(
    const PacketView& wire_packet) noexcept
{
    if (row_fec_encoder_) {
        return row_fec_encoder_->feed_source(wire_packet);
    }
    if (column_fec_encoder_) {
        return column_fec_encoder_->feed_source(wire_packet);
    }
    if (matrix_fec_encoder_) {
        return matrix_fec_encoder_->feed_source(wire_packet);
    }
    return Error::invalid_state;
}

bool ConnectionRuntime::fec_control_ready() const noexcept
{
    if (row_fec_encoder_) {
        return row_fec_encoder_->control_packet_ready();
    }
    if (column_fec_encoder_) {
        return column_fec_encoder_->control_packet_ready();
    }
    return matrix_fec_encoder_ && matrix_fec_encoder_->control_packet_ready();
}

std::optional<OutboundPacket>
ConnectionRuntime::fec_control_packet() const noexcept
{
    if (row_fec_encoder_) {
        return row_fec_encoder_->control_packet();
    }
    if (column_fec_encoder_) {
        return column_fec_encoder_->control_packet();
    }
    return matrix_fec_encoder_ ? matrix_fec_encoder_->control_packet()
                               : std::nullopt;
}

void ConnectionRuntime::consume_fec_control() noexcept
{
    if (row_fec_encoder_) {
        row_fec_encoder_->consume_control_packet();
    } else if (column_fec_encoder_) {
        column_fec_encoder_->consume_control_packet();
    } else if (matrix_fec_encoder_) {
        matrix_fec_encoder_->consume_control_packet();
    }
}

bool ConnectionRuntime::authenticate_fec_recovery(
    const PacketView& packet) noexcept
{
    if (crypto_ == nullptr || !crypto_->authenticated_data_enabled())
        return false;
    const auto protected_payload = decode_protected_payload(packet.payload,
        options_.payload_budget(peer_.wire_family(), CryptoMode::aes_gcm));
    if (!protected_payload || protected_payload.payload.ciphertext.empty()) {
        statistics_.note_receiver_undecryptable(packet.payload.size());
        return false;
    }
    if (fec_auth_cache_ == nullptr) {
        fec_auth_cache_.reset(new (std::nothrow) FecAuthenticatedCache);
    }
    if (fec_auth_cache_ != nullptr
        && fec_auth_cache_->count < FecAuthenticatedCache::capacity) {
        auto& entry = fec_auth_cache_->entries[fec_auth_cache_->count];
        const auto destination = std::span {entry.plaintext}.first(
            protected_payload.payload.ciphertext.size());
        if (crypto_->open(packet.data, protected_payload.payload.ciphertext,
                protected_payload.payload.authentication_tag, destination,
                entry.position)
            != Error::none) {
            statistics_.note_receiver_undecryptable(packet.payload.size());
            if (crypto_->receive_key_exhausted()) {
                notify_idle_expiry_locked(now_microseconds());
                break_locked(0);
            }
            return false;
        }
        entry.sequence = packet.data.sequence;
        entry.key = packet.data.encryption_key;
        entry.size = static_cast<std::uint16_t>(destination.size());
        entry.valid = true;
        ++fec_auth_cache_->count;
        return true;
    }
    // Deep matrix chain (> capacity) or allocation fallback: verify directly
    // and let process_reconstructed() perform its own open().
    std::array<std::byte, maximum_data_payload_size> plaintext;
    CryptoSession::PendingReceivePosition unused_position;
    if (crypto_->open(packet.data, protected_payload.payload.ciphertext,
            protected_payload.payload.authentication_tag,
            std::span {plaintext}.first(
                protected_payload.payload.ciphertext.size()),
            unused_position)
        != Error::none) {
        statistics_.note_receiver_undecryptable(packet.payload.size());
        if (crypto_->receive_key_exhausted()) {
            notify_idle_expiry_locked(now_microseconds());
            break_locked(0);
        }
        return false;
    }
    return true;
}

bool ConnectionRuntime::fec_decoder_active() const noexcept
{
    return row_fec_decoder_ != nullptr || column_fec_decoder_ != nullptr
        || matrix_fec_decoder_ != nullptr;
}

ConnectionRuntime::FecReceiveBatch
ConnectionRuntime::receive_fec_packet(
    const PacketView& wire_packet) noexcept
{
    const SequenceNumber receive_floor =
        session_.receive_buffer().first_stored_sequence();
    if (matrix_fec_decoder_) {
        const auto result =
            matrix_fec_decoder_->receive(wire_packet, receive_floor);
        return {
            .error = result.error,
            .consume_control_packet =
                result.consume_control_packet,
            .reconstructed_packets =
                result.reconstructed_packets,
            .irrecoverable_losses =
                result.irrecoverable_losses,
        };
    }
    RowFecReceiveResult result{
        .error = Error::invalid_state};
    if (row_fec_decoder_) {
        result = row_fec_decoder_->receive(wire_packet, receive_floor);
    } else if (column_fec_decoder_) {
        result = column_fec_decoder_->receive(wire_packet, receive_floor);
    }
    std::span<const PacketView> reconstructed;
    if (result.has_reconstructed_packet) {
        single_fec_reconstructed_packet_[0] =
            result.reconstructed_packet;
        reconstructed =
            single_fec_reconstructed_packet_;
    }
    return {
        .error = result.error,
        .consume_control_packet =
            result.consume_control_packet,
        .reconstructed_packets = reconstructed,
        .irrecoverable_losses =
            result.irrecoverable_losses,
    };
}

bool ConnectionRuntime::admit_fresh_salt_key_request(
    std::span<const std::byte> payload, std::uint64_t now) noexcept
{
    if (fresh_salt_admission_ == nullptr) {
        try {
            fresh_salt_admission_ = std::make_unique<FreshSaltAdmission>();
        } catch (...) {
            // Do not derive without a budget if bounded bookkeeping cannot
            // be allocated. The peer can retry initialization later.
            return false;
        }
    }
    auto& admission = *fresh_salt_admission_;
    if (admission.last_refill_microseconds.has_value()
        && now >= *admission.last_refill_microseconds) {
        const std::uint64_t refills =
            (now - *admission.last_refill_microseconds)
            / FreshSaltAdmission::refill_interval_microseconds;
        if (refills != 0U) {
            admission.tokens = static_cast<std::uint32_t>(
                std::min<std::uint64_t>(FreshSaltAdmission::bucket_capacity,
                    admission.tokens + refills));
            *admission.last_refill_microseconds +=
                refills * FreshSaltAdmission::refill_interval_microseconds;
        }
    } else {
        admission.last_refill_microseconds = now;
    }
    // Identify the request by its salt (the PBKDF2 input), not by the whole
    // payload, so a retried request matches even if its key words differ.
    const auto decoded = decode_key_material(payload);
    std::uint64_t identity = 0xcbf2'9ce4'8422'2325ULL;
    if (decoded) {
        for (const std::byte value : decoded.key_material.salt) {
            identity ^= static_cast<std::uint64_t>(value);
            identity *= 0x0000'0100'0000'01b3ULL;
        }
    }
    // Avalanche the salt hash before slicing it into Bloom-filter positions;
    // adjacent forged salts must not produce correlated high-bit positions.
    identity = (identity ^ (identity >> 30U)) * 0xbf58'476d'1ce4'e5b9ULL;
    identity = (identity ^ (identity >> 27U)) * 0x94d0'49bb'1331'11ebULL;
    identity ^= identity >> 31U;
    // Remember all recent requests, even ones denied by the token bucket.
    // Three time windows preserve a candidate for at least two retry periods;
    // packet-count churn cannot evict it. Work and storage stay fixed.
    const auto epoch = now / FreshSaltAdmission::refill_interval_microseconds;
    if (!admission.salt_epoch.has_value() || epoch < *admission.salt_epoch
        || epoch - *admission.salt_epoch
            >= FreshSaltAdmission::salt_window_count) {
        for (auto& window : admission.salt_windows) {
            window.fill(0U);
        }
    } else {
        for (auto next = *admission.salt_epoch + 1U; next <= epoch; ++next) {
            admission.salt_windows[next % FreshSaltAdmission::salt_window_count]
                .fill(0U);
        }
    }
    admission.salt_epoch = epoch;
    std::array<std::size_t, 4> positions {};
    for (std::size_t index = 0; index < positions.size(); ++index) {
        positions[index] = static_cast<std::size_t>((identity >> (index * 16U))
            & (FreshSaltAdmission::salt_window_bits - 1U));
    }
    const bool repeated = std::any_of(admission.salt_windows.begin(),
        admission.salt_windows.end(), [&](const auto& window) {
            return std::all_of(
                positions.begin(), positions.end(), [&](std::size_t position) {
                    return (window[position / 64U]
                               & (std::uint64_t {1} << (position % 64U)))
                        != 0U;
                });
        });
    auto& current =
        admission.salt_windows[epoch % FreshSaltAdmission::salt_window_count];
    for (const auto position : positions) {
        current[position / 64U] |= std::uint64_t {1} << (position % 64U);
    }
    if (repeated) {
        // A peer retries the same salt until it is answered. Give such a
        // request its own rate-limited lane. Filter false positives may
        // also use this lane; it is a bounded mitigation, not authentication.
        if (admission.last_repeat_derivation_microseconds.has_value()
            && now >= *admission.last_repeat_derivation_microseconds
            && now - *admission.last_repeat_derivation_microseconds
                < FreshSaltAdmission::refill_interval_microseconds) {
            return false;
        }
        admission.last_repeat_derivation_microseconds = now;
        return true;
    }
    if (admission.tokens == 0U) {
        return false;
    }
    --admission.tokens;
    return true;
}

bool ConnectionRuntime::send_key_material(
    std::uint16_t subtype,
    std::span<const std::byte> key_material,
    std::uint64_t now) noexcept
{
    const auto channel = channel_.lock();
    if (channel == nullptr || key_material.empty()) {
        break_locked(0);
        return false;
    }
    MutablePacketView view;
    view.kind = PacketKind::control;
    view.control.type = ControlType::user_defined;
    view.control.subtype = subtype;
    view.control.timestamp =
        PacketTimestamp{static_cast<std::uint32_t>(now)};
    view.control.destination_socket_id = peer_socket_id_;
    view.payload = key_material;
    std::array<std::byte,
        maximum_key_material_size + authenticated_key_overhead>
        authenticated {};
    if (effective_session_authentication()) {
        std::size_t authenticated_size = 0;
        if (crypto_ == nullptr || crypto_->session_authentication() == nullptr
            || crypto_->session_authentication()->seal(
                   subtype == key_material_response_subtype, key_material,
                   authenticated, authenticated_size)
                != Error::none) {
            break_locked(0);
            return false;
        }
        view.control.subtype = subtype == key_material_request_subtype
            ? authenticated_key_request_subtype
            : authenticated_key_response_subtype;
        view.payload = std::span {authenticated}.first(authenticated_size);
    }
    std::array<std::byte, 1500> datagram{};
    const auto encoded = encode_packet(view, datagram);
    if (!encoded) {
        break_locked(0);
        return false;
    }
    return submit_datagram(std::span {datagram}.first(encoded.bytes_written),
        {.kind = subtype == key_material_request_subtype
                ? DatagramKind::key_request
                : DatagramKind::other},
        now);
}

void ConnectionRuntime::send_key_material_error_locked(
    CryptoState state, std::uint64_t now) noexcept
{
    // Error replies are unauthenticated and can be provoked by a peer packet.
    // Permit one per normal KM retry interval, including a reply after a
    // backwards clock correction, without treating the request as liveness.
    constexpr std::uint64_t retry_interval_microseconds = 100'000;
    if (last_key_material_error_microseconds_.has_value()
        && now >= *last_key_material_error_microseconds_
        && now - *last_key_material_error_microseconds_
            < retry_interval_microseconds) {
        return;
    }
    last_key_material_error_microseconds_ = now;
    const auto response = encode_key_material_state(state);
    (void)send_key_material(key_material_response_subtype, response, now);
}

bool ConnectionRuntime::send_peer_error_locked(
    std::int32_t error_code,
    std::uint64_t now) noexcept
{
    const auto channel = channel_.lock();
    if (channel == nullptr) {
        break_locked(0);
        return false;
    }

    const std::array<std::byte, sizeof(std::uint32_t)> padding{};
    MutablePacketView packet;
    packet.kind = PacketKind::control;
    packet.control.type = ControlType::peer_error;
    packet.control.type_specific =
        static_cast<std::uint32_t>(error_code);
    packet.control.timestamp =
        PacketTimestamp{static_cast<std::uint32_t>(now)};
    packet.control.destination_socket_id = peer_socket_id_;
    packet.payload = padding;

    std::array<std::byte, packet_header_size
            + sizeof(std::uint32_t)>
        datagram{};
    const auto encoded = encode_packet(packet, datagram);
    if (!encoded) {
        break_locked(0);
        return false;
    }
    return submit_datagram(std::span {datagram}.first(encoded.bytes_written),
        {.kind = DatagramKind::other}, now);
}

void ConnectionRuntime::observe_key_sequence_position(
    std::uint64_t position, std::uint64_t now) noexcept
{
    if (!key_rate_sample_microseconds_.has_value()
        || now < *key_rate_sample_microseconds_
        || position < key_rate_sample_position_) {
        key_rate_sample_microseconds_ = now;
        key_rate_sample_position_ = position;
        return;
    }
    const auto elapsed = now - *key_rate_sample_microseconds_;
    if (elapsed < 1'000U) {
        return;
    }
    const auto consumed = position - key_rate_sample_position_;
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    const auto scaled =
        consumed > maximum / 1'000'000U ? maximum : consumed * 1'000'000U;
    const auto rate = scaled / elapsed + (scaled % elapsed != 0U ? 1U : 0U);
    key_peak_sequence_rate_ = std::max(key_peak_sequence_rate_, rate);
    key_rate_sample_microseconds_ = now;
    key_rate_sample_position_ = position;
}

bool ConnectionRuntime::effective_session_authentication() const noexcept
{
    return options_.effective_session_authentication()
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        || (crypto_ != nullptr && crypto_->peer_authentication_enabled())
#endif
        ;
}

bool ConnectionRuntime::acp1_controls_active() const noexcept
{
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    return options_.experimental_acp1()
        || (crypto_ != nullptr && crypto_->session_authentication() != nullptr
            && crypto_->session_authentication()->acp1_controls_active());
#else
    return false;
#endif
}

bool ConnectionRuntime::key_exchange_deferred_locked() const noexcept
{
    return crypto_ != nullptr && crypto_->enabled()
        && crypto_->directional_key_pending()
        && !crypto_->has_shared_transmit_schedule()
        && crypto_->session_authentication() == nullptr
        && !effective_session_authentication() && !outbound_data_requested_;
}

bool ConnectionRuntime::service_key_rotation(
    std::uint64_t now) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_)
        return true;
#endif
    if (crypto_ == nullptr || !crypto_->enabled()) {
        return true;
    }
    // A data receiver owns a CryptoSession so it can accept KMREQ, but it must
    // never manufacture a transmit key or initiate rotation for the unused
    // reverse direction. Defer sending the initial directional KMREQ until the
    // socket actually requests outbound DATA (or declares SRTO_SENDER=1), so
    // receive-only endpoints never emit unsolicited KMREQ to single-key-state
    // peers.
    if (crypto_->sender_state() == CryptoState::unsecured
        || key_exchange_deferred_locked()) {
        return true;
    }
    const auto& rtt = session_.rtt();
    const bool rtt_has_sample = rtt.has_sample();
    const std::uint32_t rtt_smoothed = rtt.smoothed_microseconds();
    const std::uint32_t rtt_variation = rtt.variation_microseconds();
    if (!key_floor_cache_valid_ || rtt_has_sample != cached_key_rtt_has_sample_
        || rtt_smoothed != cached_key_rtt_smoothed_
        || rtt_variation != cached_key_rtt_variation_
        || key_peak_sequence_rate_ != cached_key_peak_rate_) {
        // Peer ACK estimates are unauthenticated. Do not let one estimate defer
        // retries beyond half the locally configured peer-idle horizon. Large
        // legitimate RTT profiles can raise that horizon without changing keys.
        const auto retry_ceiling = std::max<std::uint64_t>(
            10'000U, peer_idle_budget_microseconds() / 2U);
        cached_key_retry_interval_ = rtt_has_sample
            ? std::min(retry_ceiling,
                  std::max<std::uint64_t>(10'000U, 3ULL * rtt_smoothed / 2ULL))
            : std::min<std::uint64_t>(100'000U, retry_ceiling);
        // Cover two lost attempts, a successful round trip and scheduling/RTT
        // variation. A bounded observed peak also counts TTL/group sequence gaps.
        const std::uint64_t horizon =
            std::min<std::uint64_t>(peer_idle_budget_microseconds(),
                (rtt_has_sample ? rtt_smoothed : 100'000U)
                    + 2U * cached_key_retry_interval_ + 4ULL * rtt_variation
                    + 10'000U);
        const auto maximum = std::numeric_limits<std::uint64_t>::max();
        const auto scaled =
            horizon != 0U && key_peak_sequence_rate_ > maximum / horizon
            ? maximum
            : key_peak_sequence_rate_ * horizon;
        crypto_->set_preannouncement_floor(
            scaled / 1'000'000U + (scaled % 1'000'000U != 0U ? 1U : 0U));
        cached_key_rtt_has_sample_ = rtt_has_sample;
        cached_key_rtt_smoothed_ = rtt_smoothed;
        cached_key_rtt_variation_ = rtt_variation;
        cached_key_peak_rate_ = key_peak_sequence_rate_;
        key_floor_cache_valid_ = true;
    }
    const std::uint64_t retry_interval_microseconds =
        cached_key_retry_interval_;
    if (crypto_->prepare_rotation() != Error::none) {
        if (group_bound_peer_auth_) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            note_group_prepared_end_locked(
                ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT);
#endif
            notify_idle_expiry_locked(now);
        }
        break_locked(0);
        return false;
    }

    const auto key_material = crypto_->pending_key_material();
    if (key_material.empty()) {
        return true;
    }
    // Keep the initial cadence until an RTT observation is available. Once
    // measured, allow a round trip plus half an RTT before repeating KMREQ.
    // Under a shared schedule the key switches at a group position whether
    // or not this receiver has answered, so freshly built material cannot
    // wait for the retry timer: it is sent as soon as it exists.
    const std::uint64_t revision = crypto_->key_material_revision();
    const bool new_material = crypto_->has_shared_transmit_schedule()
        && revision != last_key_material_revision_sent_;
    const bool retry_due = !last_key_material_send_microseconds_.has_value()
        || now < *last_key_material_send_microseconds_
        || now - *last_key_material_send_microseconds_
            >= retry_interval_microseconds;
    if (!retry_due && !new_material) {
        return true;
    }
    if (!send_key_material(
            key_material_request_subtype, key_material, now)) {
        return false;
    }
    last_key_material_revision_sent_ = revision;
    return true;
}

bool ConnectionRuntime::data_sequence_within_epoch_locked(
    SequenceNumber sequence) const noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_) {
        return true;
    }
#endif
    constexpr auto limit =
        static_cast<std::int32_t>(SequenceNumber::half_range / 2U);
    const std::int32_t distance = sequence.distance_from(
        session_.receive_buffer().first_stored_sequence());
    return distance >= -limit && distance <= limit;
}

bool ConnectionRuntime::process_reliability_packet_locked(
    const PacketView& packet, std::uint64_t now,
    ReliabilityReceiveContext context, bool wire_received,
    PreauthenticatedData preauthenticated,
    std::optional<hybrid::DataPath> observation_path,
    std::uint64_t observation_arrival_us) noexcept
{
#ifndef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    (void)observation_path;
    (void)observation_arrival_us;
#else
    if (hybrid_receive_)
        hybrid_receive_->sync_floor(
            session_.receive_buffer().first_stored_sequence());
#endif
    // Reject empty or oversized DATA before querying delivery state or doing
    // provider work. Invalid input must neither terminate nor advance this session.
    if (packet.kind == PacketKind::data
        && (packet.payload.empty()
            || packet.payload.size() > maximum_data_payload_size)) {
        return false;
    }
    const auto span_before = session_.send_buffer().sequence_span();
    const auto ranges_before =
        session_.send_buffer().pending_range_drop_count();
    // Readiness edges observed by blocked receivers and epoll: the next
    // delivery deadline, data readiness and send capacity. A packet that
    // changes none of them (the common in-order DATA arrival behind an
    // earlier pending message) must not wake every waiter.
    const bool readable_before = session_.data_ready_at(now);
    const auto delivery_before = session_.next_receive_delivery_time();
    PacketView clear_packet = packet;
    // Written only as the decryption destination below and read only
    // through that destination after a successful decryption.
    std::array<std::byte, maximum_data_payload_size> clear_payload;
    const auto filter_disposition =
        session_.packet_filter_policy().inspect(packet);
    if (filter_disposition
        == PacketFilterReceiveDisposition::
            invalid_filter_control) {
        return false;
    }
    const bool consume_filter_control =
        filter_disposition
        == PacketFilterReceiveDisposition::
            consume_filter_control;
    CryptoSession::PendingReceivePosition pending_gcm_position =
        preauthenticated.position;
    if (packet.kind == PacketKind::data) {
        if (options_.enforced_encryption()
            && packet.data.encryption_key != EncryptionKey::none
            && (crypto_ == nullptr || !crypto_->enabled())) {
            statistics_.note_receiver_undecryptable(packet.payload.size());
            return false;
        }
        if (consume_filter_control) {
            // FEC control payloads contain recovery bytes for ciphertext;
            // the outer KK selector is descriptive and does not request a
            // second decryption pass.
        } else if (preauthenticated.position.valid()) {
            clear_packet.data.encryption_key = EncryptionKey::none;
            clear_packet.payload = preauthenticated.plaintext;
        } else if (crypto_ != nullptr && crypto_->enabled()) {
            if (!context.filter_supplied
                && !data_sequence_within_epoch_locked(packet.data.sequence)) {
                statistics_.note_receiver_undecryptable(packet.payload.size());
                return false;
            }
            if (options_.enforced_encryption()
                && packet.data.encryption_key == EncryptionKey::none) {
                statistics_.note_receiver_undecryptable(packet.payload.size());
                return false;
            }
            std::span<std::byte> destination;
            Error decrypted = Error::none;
            if (crypto_->authenticated_data_enabled()) {
                const auto budget = options_.payload_budget(
                    peer_.wire_family(), CryptoMode::aes_gcm);
                const auto protected_payload =
                    decode_protected_payload(packet.payload, budget);
                if (!protected_payload
                    || protected_payload.payload.ciphertext.empty()) {
                    statistics_.note_receiver_undecryptable(
                        packet.payload.size());
                    // Missing or over-budget authenticated DATA is a bounded
                    // nonterminal packet drop. A later valid sequence exposes
                    // the gap to ordinary ARQ without publishing plaintext.
                    return false;
                }
                destination = std::span {clear_payload}.first(
                    protected_payload.payload.ciphertext.size());
                decrypted = crypto_->open(packet.data,
                    protected_payload.payload.ciphertext,
                    protected_payload.payload.authentication_tag, destination,
                    pending_gcm_position);
            } else {
                destination =
                    std::span {clear_payload}.first(packet.payload.size());
                decrypted = crypto_->decrypt(packet.data.encryption_key,
                    packet.data.sequence, packet.payload, destination);
            }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            if (decrypted == Error::none
                && crypto_->authenticated_data_enabled()
                && !note_ag1_authenticated_position_locked(
                    packet.data.sequence))
                return false;
#endif
            if (decrypted != Error::none) {
                statistics_.note_receiver_undecryptable(
                    packet.payload.size());
                if (crypto_->receive_key_exhausted()) {
                    notify_idle_expiry_locked(now);
                    break_locked(0);
                    return false;
                }
                if (crypto_->authenticated_data_enabled()
                    && (decrypted == Error::authentication_failure
                        || decrypted == Error::cryptographic_failure
                        || decrypted == Error::invalid_payload_size)) {
                    // Authentication failures do not refresh peer liveness and
                    // never enter reliability state. Repetition is bounded by
                    // the normal receive path and peer-idle timeout.
                    return false;
                }
                if (packet.data.encryption_key == EncryptionKey::none) {
                    // A plaintext packet cannot change the negotiated
                    // policy or consume a sequence on an encrypted session.
                    return false;
                }
                if (crypto_->receiver_state() == CryptoState::secured) {
                    // The peer's key material may arrive after DATA on a new
                    // selector. Leave the sequence unacknowledged so a later
                    // retransmission can be decrypted and delivered.
                    return false;
                }
                if (options_.enforced_encryption()) {
                    // Missing peer key material does not authenticate this
                    // DATA packet. Preserve the session for a later retry.
                    return false;
                }
                // Optional encryption with a key this side could not unwrap
                // (BADSECRET): acknowledge the sequence, discard the payload.
                context.discard_payload = true;
            } else {
                clear_packet.data.encryption_key = EncryptionKey::none;
                clear_packet.payload = destination;
            }
        } else if (packet.data.encryption_key != EncryptionKey::none) {
            // Optional encryption without a local secret (NOSECRET): the peer
            // keeps encrypting. Acknowledge the sequence, discard the payload.
            statistics_.note_receiver_undecryptable(packet.payload.size());
            context.discard_payload = true;
        }
    }

    // The codec writes every returned byte; keep OFF free of buffer clearing.
    std::array<std::byte, maximum_data_payload_size> npd_restored;
    npd::Result restoration;
    if (npd_enabled_ && packet.kind == PacketKind::data
        && !consume_filter_control && !context.discard_payload) {
        if (clear_packet.payload.size() >= 2U
            && clear_packet.payload[0] == std::byte {0}) {
            // Fast path: bitmap == 0 carries unmodified payload bytes after
            // the 1-byte prefix; slice directly without copying into stack.
            clear_packet.payload = clear_packet.payload.subspan(1);
            restoration = {
                .bytes_written = clear_packet.payload.size(),
                .null_units = 0U,
            };
        } else {
            restoration =
                npd::decode_payload(clear_packet.payload, npd_restored);
            if (!restoration) {
                ++npd_malformed_payloads_;
                statistics_.note_receiver_undecryptable(packet.payload.size());
                return false;
            }
            clear_packet.payload =
                std::span {npd_restored}.first(restoration.bytes_written);
        }
    }
    const SequenceNumber first_unacknowledged =
        session_.send_buffer().first_sequence();
    const auto processed = session_.receive(
        clear_packet, now, context);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (session_.experimental_controller_error() != Error::none) {
        break_locked(0);
        return false;
    }
#endif
    if (!processed) {
        if (processed.error == Error::unrecoverable_peer_drop) {
            // Tell the peer once, so it does not wait for its idle timeout.
            notify_idle_expiry_locked(now);
            break_locked(0);
        }
        return false;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_receive_) {
        hybrid_receive_->sync_floor(
            session_.receive_buffer().first_stored_sequence());
        if (observation_path && wire_received && !context.filter_supplied
            && !context.discard_payload
            && !processed.receiver_filter_control_packet)
            hybrid_receive_->receive(clear_packet,
                processed.receiver_packet_accepted_unique, *observation_path,
                observation_arrival_us);
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (packet.kind == PacketKind::data && !consume_filter_control
        && !processed.receiver_filter_control_packet && crypto_ != nullptr
        && crypto_->authenticated_data_enabled())
        note_ag1_received_position_locked(packet.data.sequence,
            processed.receiver_packet_accepted_unique
                || processed.receiver_packet_belated
                || processed.receiver_member_copy_behind_group,
            now);
#endif
    if (packet.kind == PacketKind::data
        && processed.receiver_packet_accepted_unique && !context.discard_payload
        && !processed.receiver_filter_control_packet) {
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (wire_received && ag1_kept_sink)
            *ag1_kept_sink = true;
#endif
        npd_restored_units_ += restoration.null_units;
        received_data_ = true;
        if (standby_rtt_) {
            standby_rtt_->last_data = now;
            standby_rtt_->measurement.pause();
            (void)standby_rtt_->service->request(standby_rtt_->lease, false);
        }
    }
    if (packet.kind == PacketKind::data && crypto_ != nullptr
        && crypto_->enabled() && !consume_filter_control
        && (processed.receiver_packet_accepted_unique
            || processed.receiver_member_copy_behind_group)
        && packet.data.encryption_key != EncryptionKey::none) {
        // Only a sequence the receive window accepted (or a group member's
        // copy of a sequence the group already took) may advance the
        // key-generation frontier and the accepted range of the generation
        // that opened or decrypted it. In AES-CTR an unauthenticated far-ahead
        // sequence, and in AES-GCM a replayed out-of-window authentic packet
        // across refresh overrun, would otherwise poison companion bounds and
        // misroute or exclude subsequent generations.
        if (crypto_->authenticated_data_enabled()) {
            crypto_->commit_receive_position(pending_gcm_position);
        } else {
            crypto_->note_accepted_receive_sequence(
                packet.data.encryption_key, packet.data.sequence);
        }
    }
    if (processed.peer_available_receive_buffer_packets.has_value()) {
        const std::size_t previous_flow_window = flow_window_packets_;
        flow_window_packets_ = std::min<std::size_t>(peer_flow_window_ceiling_,
            *processed.peer_available_receive_buffer_packets);
        pacer_.set_flow_window(flow_window_packets_);
        if (flow_window_packets_ > previous_flow_window) {
            send_ready_.notify_all();
        }
    } else if (clear_packet.kind == PacketKind::control
        && clear_packet.control.type == ControlType::acknowledgement) {
        // Lite ACKs advance the cumulative ACK but do not advertise newly
        // freed receive space. Consume that progress from the last window
        // budget, or removing the acknowledged flight would permit new data
        // beyond an undrained receiver's window. Rejected/stale/duplicate ACKs
        // cannot advance this validated send-buffer boundary.
        const auto progress =
            session_.send_buffer().first_sequence().distance_from(
                first_unacknowledged);
        if (progress > 0) {
            flow_window_packets_ -= std::min(
                flow_window_packets_, static_cast<std::size_t>(progress));
            pacer_.set_flow_window(flow_window_packets_);
        }
    }
    if (packet.kind == PacketKind::data) {
        sample_receiver_buffer_statistics(now);
    } else if (packet.control.type
        == ControlType::acknowledgement) {
        sample_sender_buffer_statistics(now);
    } else if (packet.control.type
        == ControlType::drop_request) {
        sample_receiver_buffer_statistics(now);
    }

    if (packet.kind == PacketKind::data) {
        if (wire_received) {
            // FEC filter control packets (msgno=0) are accounted as filter
            // extra packets; peers that set R=1 on parity packets must not
            // inflate retransmitted media statistics.
            statistics_.note_data_received(npd_enabled_
                    ? packet.payload.size()
                    : clear_packet.payload.size(),
                processed.receiver_packet_accepted_unique,
                packet.data.retransmitted
                    && !processed.receiver_filter_control_packet);
        }
        if (context.filter_supplied) {
            statistics_.note_receiver_filter_supply(npd_enabled_
                    ? packet.payload.size()
                    : clear_packet.payload.size(),
                processed.receiver_packet_accepted_unique);
        }
        if (processed.receiver_filter_control_packet) {
            statistics_.note_receiver_filter_extra();
        }
        statistics_.update_reorder_state(
            session_.reorder_distance_packets(),
            session_.reorder_tolerance_packets());
        if (processed.receiver_packet_belated) {
            statistics_.note_receiver_belated(
                clear_packet.payload.size(),
                processed
                    .receiver_belated_delay_microseconds);
        }
        if (processed.receiver_loss_packets != 0U) {
            std::size_t average_payload =
                statistics_
                    .average_received_payload_bytes();
            if (average_payload == 0U) {
                average_payload =
                    clear_packet.payload.size();
            }
            statistics_.note_receiver_loss(
                processed.receiver_loss_packets,
                saturated_multiply(
                    processed.receiver_loss_packets,
                    average_payload));
        }
    } else {
        statistics_.note_control_received(
            packet.control.type);
    }
    if (processed.sender_loss_packets != 0U) {
        statistics_.note_sender_loss(
            processed.sender_loss_packets,
            processed.sender_loss_bytes);
    }
    if (processed.receiver_drop_packets != 0U) {
        std::size_t average_payload =
            statistics_.average_received_payload_bytes();
        if (average_payload == 0U) {
            average_payload =
                options_.maximum_payload_size();
        }
        statistics_.note_receiver_drop(
            processed.receiver_drop_packets,
            saturated_multiply(
                processed.receiver_drop_packets,
                average_payload));
    }
    if (!send_actions(processed.actions, now)) {
        return false;
    }
    const bool readable_now = session_.data_ready_at(now);
    if ((readable_before || last_readable_state_) && !readable_now) {
        readiness_source_->note_not_ready(SRT_EPOLL_IN);
    }
    const auto delivery_now = session_.next_receive_delivery_time();
    // Time can make the head readable between the last poll and this packet.
    // Also retain packet-local transitions after an application read drained
    // the queue before the cached state was refreshed by a poll.
    const bool receive_edge = readable_now != last_readable_state_
        || readable_now != readable_before || delivery_now != delivery_before
        || processed.receiver_drop_packets != 0U;
    const bool send_edge = session_.send_buffer().sequence_span() < span_before
        || session_.send_buffer().pending_range_drop_count() < ranges_before;
    bool terminal_edge = false;
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    // A receiving member is reported as ended only after its buffer has
    // released everything. The peer's SHUTDOWN therefore does not end it
    // while data is still buffered; the buffer rule below does.
    const bool defer_ag1_shutdown = packet.kind == PacketKind::control
        && packet.control.type == ControlType::shutdown && live_ag1_
        && live_ag1_->member && !ag1_receive_timer_mutant()
        && session_.receive_buffer().occupied() != 0U;
    if (defer_ag1_shutdown) {
        ag1_peer_shutdown_seen_ = true;
        begin_ag1_receive_end_locked(now);
    }
#else
    const bool defer_ag1_shutdown = false;
#endif
    if (defer_ag1_shutdown) {
        // Handled by service_ag1_key_lifetime_locked.
    } else if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::shutdown) {
        terminate_standby_rtt();
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        ag1_peer_shutdown_seen_ = true;
        note_ag1_terminal_locked(true);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        note_group_prepared_end_locked(ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY);
#endif
        peer_closed_ = true;
        broken_ = true;
        if (break_callback_)
            std::exchange(break_callback_, {})->notify();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (hybrid_service_)
            hybrid_service_->close(hybrid::NativeService::Failure::lifetime);
#endif
        terminal_edge = true;
        receive_ready_.notify_all();
        send_ready_.notify_all();
    } else if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::peer_error) {
        terminate_standby_rtt();
        peer_error_pending_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
        if (hybrid_service_)
            hybrid_service_->close(hybrid::NativeService::Failure::lifetime);
#endif
        terminal_edge = true;
        send_ready_.notify_all();
    } else if (receive_edge) {
        // A new or earlier delivery deadline, newly readable data, or a
        // deferred DROPREQ gives blocked receivers a new wake-up point.
        receive_ready_.notify_all();
    }
    if (send_edge) {
        send_ready_.notify_all();
    }
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
    last_readable_state_ = readable_now;
    if (receive_edge || send_edge || terminal_edge) {
        notify_readiness();
    }
    return true;
}

std::size_t
ConnectionRuntime::maximum_loss_ranges_for_segment_size() const noexcept
{
    // The negotiated MSS counts the IP and UDP headers. A range takes at
    // most two 32-bit words; at least one range always goes out.
    const std::size_t network_headers =
        peer_.wire_family() == IpAddressFamily::ipv6 ? 48U : 28U;
    const std::size_t overhead = network_headers + packet_header_size;
    const std::size_t segment = options_.maximum_segment_size();
    const std::size_t ranges =
        segment > overhead ? (segment - overhead) / 8U : 0U;
    return std::clamp<std::size_t>(ranges, 1U, maximum_loss_ranges_per_report);
}

bool ConnectionRuntime::report_filter_losses_locked(
    std::span<const SequenceRange> losses,
    std::uint64_t now) noexcept
{
    while (!losses.empty()) {
        const std::size_t batch_size = std::min(
            losses.size(),
            maximum_loss_ranges_per_report);
        const auto processed =
            session_.report_filter_losses(
                losses.first(batch_size), now);
        if (!processed) {
            return false;
        }
        if (processed.receiver_filter_loss_packets
            != 0U) {
            statistics_.note_receiver_filter_loss(
                processed
                    .receiver_filter_loss_packets);
        }
        if (!send_actions(processed.actions, now)) {
            return false;
        }
        losses = losses.subspan(batch_size);
    }
    return true;
}

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
void ConnectionRuntime::process_experimental_filter_locked(
    const PacketView& packet, std::uint64_t now) noexcept
{
    const auto first = session_.receive_buffer().first_stored_sequence();
    const auto result = packet.kind == PacketKind::data
        ? experimental_filter_->receive_source(packet, first, now)
        : experimental_filter_->receive_repair(packet, first, now);
    if (result.error != Error::none) {
        break_locked(0);
        return;
    }
    if (packet.kind == PacketKind::data) {
        if (packet.data.encryption_key != EncryptionKey::none)
            return;
        if (!process_reliability_packet_locked(packet, now))
            return;
        last_peer_activity_microseconds_ = now;
    } else {
        if (!result.admitted)
            return;
        statistics_.note_data_received(packet.payload.size(), false, false);
        statistics_.note_receiver_filter_extra();
    }
    // All candidate headers/sizes/destinations/sequence identities were checked
    // before the batch became visible. Core receive windows still own acceptance,
    // duplicate suppression, message metadata, feedback and application release.
    for (const auto& candidate : result.recovered) {
        if (process_reliability_packet_locked(
                candidate, now, {.filter_supplied = true}, false))
            last_peer_activity_microseconds_ = now;
    }
}
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
bool ConnectionRuntime::publish_hybrid_conclusions(
    std::shared_ptr<const hybrid::Conclusions> pair, bool caller) noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_ || broken_ || peer_closed_ || hybrid_conclusions_
        || !pair
        || !pair->matches(caller, hybrid_local_socket_id_, peer_socket_id_))
        return false;
    if (caller) {
        try {
            auto progress = std::make_unique<hybrid::ReceiveProgress>(
                SequenceNumber {pair->dispatch().initial_sequence});
            progress->sync_floor(
                session_.receive_buffer().first_stored_sequence());
            hybrid_receive_ = std::move(progress);
            hybrid_receive_route_ = multicast_ingress_generation_;
        } catch (...) {
            return false;
        }
    }
    hybrid_conclusions_ = std::move(pair);
    hybrid_caller_ = caller;
    return true;
}
std::shared_ptr<const hybrid::Conclusions>
ConnectionRuntime::hybrid_conclusions() const noexcept
{
    std::lock_guard lock(mutex_);
    return locally_closed_ || broken_ || peer_closed_ ? nullptr
                                                      : hybrid_conclusions_;
}
bool ConnectionRuntime::hybrid_observation_current() const noexcept
{
    return hybrid_receive_route_ == multicast_ingress_generation_
        && (hybrid_membership_ ? hybrid_membership_live_
                               : static_cast<bool>(multicast_ingress_binding_));
}
std::optional<hybrid::ReceiveDataProgress>
ConnectionRuntime::hybrid_receive_progress(
    const hybrid::NativeService* service, std::uint64_t origin) const noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_ || broken_ || peer_closed_ || peer_error_pending_
        || !service || service->closed() || hybrid_service_.get() != service
        || hybrid_conclusions_ != service->origin() || !hybrid_receive_
        || !hybrid_observation_current())
        return {};
    hybrid_receive_->sync_floor(
        session_.receive_buffer().first_stored_sequence());
    auto data = hybrid_receive_->snapshot(origin);
    if (data && hybrid_membership_recoverable_)
        data->route_epoch = multicast_ingress_generation_;
    return data;
}
bool ConnectionRuntime::hybrid_multicast_fence(
    const hybrid::NativeService* service, std::uint64_t epoch) const noexcept
{
    std::lock_guard lock(mutex_);
    if (!service || service->closed() || hybrid_service_.get() != service
        || locally_closed_ || broken_ || peer_closed_ || peer_error_pending_)
        return false;
    if (!hybrid_membership_recoverable_ && !epoch)
        return true; // Existing trusted explicit proof contract.
    return epoch && epoch == multicast_ingress_generation_
        && multicast_ingress_binding_ && hybrid_observation_current()
        && !hybrid_membership_loss_;
}
std::optional<hybrid::MulticastCoverage>
ConnectionRuntime::hybrid_multicast_coverage(
    const hybrid::NativeService* service, std::uint64_t begin,
    std::uint64_t through, std::uint64_t origin,
    std::uint64_t revision) const noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_ || broken_ || peer_closed_ || peer_error_pending_
        || !service || service->closed() || hybrid_service_.get() != service
        || hybrid_conclusions_ != service->origin() || !hybrid_receive_
        || !multicast_ingress_binding_ || !hybrid_observation_current())
        return {};
    hybrid_receive_->sync_floor(
        session_.receive_buffer().first_stored_sequence());
    auto coverage = hybrid_receive_->coverage(begin, through, origin, revision);
    if (coverage)
        coverage->route_epoch = multicast_ingress_generation_;
    return coverage;
}
void ConnectionRuntime::hybrid_arm_multicast_coverage(
    const hybrid::NativeService* service, std::uint64_t begin,
    std::uint64_t origin, std::uint64_t revision) noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_ || broken_ || peer_closed_ || peer_error_pending_
        || !service || service->closed() || hybrid_service_.get() != service
        || hybrid_conclusions_ != service->origin() || !hybrid_receive_)
        return;
    hybrid_receive_->sync_floor(
        session_.receive_buffer().first_stored_sequence());
    hybrid_receive_->arm_multicast_coverage(begin, origin, revision);
}
#endif
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
std::optional<ConnectionRuntime::Clock::time_point>
ConnectionRuntime::ag1_playout_deadline_for_testing(
    PacketTimestamp timestamp) noexcept
{
    std::lock_guard lock(mutex_);
    const auto delivery = session_.message_delivery_time(timestamp);
    if (!delivery)
        return std::nullopt;
    return deadline_from_origin_microseconds(origin_, *delivery);
}

Error ConnectionRuntime::attach_shared_schedule_for_testing(
    std::shared_ptr<SharedTransmitKeySchedule> schedule) noexcept
{
    std::lock_guard lock(mutex_);
    return crypto_
        ? crypto_->attach_shared_transmit_schedule(std::move(schedule))
        : Error::invalid_state;
}

bool ConnectionRuntime::release_ag1_retained_for_testing() noexcept
{
    if (!live_ag1_ || !live_ag1_->member
        || !live_ag1_->member->published_generation())
        return false;
    std::optional<DatagramEnvelope> saved;
    {
        std::lock_guard lock(mutex_);
        saved = std::exchange(ag1_retained_for_testing_, std::nullopt);
    }
    if (!saved)
        return false;
    const auto decoded =
        decode_packet(std::span {saved->bytes}.first(saved->size));
    if (!decoded)
        return false;
    const auto release = Clock::now();
    process_packet(decoded.packet, saved->peer, release);
    return true;
}
#endif

void ConnectionRuntime::process_packet(const PacketView& incoming_packet,
    IpEndpoint peer, std::optional<Clock::time_point> ingress,
    PacketIngress provenance,
    const std::shared_ptr<const MulticastIngressBinding>& multicast_binding,
    bool* recheck_gap, DatagramChannel* active_channel) noexcept
{
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    // Declared before any lock in this function, so the record is written
    // after the runtime mutex is released and outside the member leaf.
    struct Ag1Arrival {
        ag1::ReceiveObservations* seen = nullptr;
        ag1::ReceiveObservations::Record value {};
        bool* previous = nullptr;
        bool armed = false;
        ~Ag1Arrival()
        {
            if (armed)
                ag1_kept_sink = previous;
            if (seen)
                seen->record(value);
        }
    } ag1_arrival;
    bool retained_by_mutant = false;
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    Ag1EndFlush ag1_end_flush {*this};
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_ && incoming_packet.kind == PacketKind::data) {
        if (!live_ag1_->member)
            return; // Contributors never receive application DATA.
        const auto& member = *live_ag1_->member;
        const auto& data = incoming_packet.data;
        if (provenance != PacketIngress::unicast_session || peer != peer_
            || !ingress
            || data.destination_socket_id
                != static_cast<std::uint32_t>(
                    member.reservation().member_socket))
            return;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        const auto probe = ag1_receipt_probe();
        if (probe && probe->before)
            probe->before(probe->context.get());
        Clock::time_point checked {};
#endif
        const bool accepted = member.accepts_receipt(
            member.reservation().member_generation, *ingress
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
            ,
            probe ? &checked : nullptr
#endif
        );
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (!accepted
            && ag1_retain_precommit_.load(std::memory_order_acquire)) {
            std::lock_guard lock(mutex_);
            if (!ag1_retained_for_testing_) {
                DatagramEnvelope saved;
                const auto encoded =
                    encode_packet({.kind = PacketKind::data,
                                      .data = data,
                                      .payload = incoming_packet.payload},
                        saved.bytes);
                if (encoded) {
                    saved.size = encoded.bytes_written;
                    saved.peer = peer;
                    ag1_retained_for_testing_ = std::move(saved);
                    retained_by_mutant = true;
                }
            }
        }
        if (probe && probe->after)
            probe->after(probe->context.get(),
                member.reservation().member_socket, data.sequence.value(),
                data.message_number, *ingress, checked, accepted);
        if (const auto& seen = live_ag1_->observations) {
            ag1_arrival.seen = seen.get();
            ag1_arrival.value = {.child = data.destination_socket_id,
                .sequence = data.sequence.value(),
                .message = data.message_number,
                .ingress_ns = ag1::ReceiveObservations::stamp(*ingress),
                .stage = ag1::ReceiveObservations::Stage::runtime,
                .boundary = static_cast<std::uint8_t>(data.boundary),
                .post_commit = accepted};
            if (accepted) {
                // Final disposition is known only after crypto and reliability.
                ag1_arrival.previous =
                    std::exchange(ag1_kept_sink, &ag1_arrival.value.kept);
                ag1_arrival.armed = true;
            } else {
                // MG-E1A-1 keeps one copy; say so rather than count a drop.
                ag1_arrival.value.kept = retained_by_mutant;
                if (!retained_by_mutant)
                    seen->count_pre_commit_drop();
            }
        }
#endif
        if (!accepted)
            return;
    }
#endif
    if (provenance != PacketIngress::multicast_data
        && provenance != PacketIngress::unicast_session)
        return;
    const bool multicast = provenance == PacketIngress::multicast_data;
    const auto reject_multicast = [&] {
        if (multicast)
            rejected_multicast_packets_.fetch_add(
                1U, std::memory_order_relaxed);
    };
    if (multicast && incoming_packet.kind != PacketKind::data) {
        reject_multicast();
        return;
    }
    // Preserve the established unicast peer check; an independent multicast
    // source is admitted only through the active route token below.
    if (provenance == PacketIngress::unicast_session && peer != peer_) {
        foreign_peer_packets_.fetch_add(1U, std::memory_order_relaxed);
        return;
    }
    if (incoming_packet.kind == PacketKind::data
        && (incoming_packet.payload.empty()
            || incoming_packet.payload.size() > maximum_data_payload_size)) {
        reject_multicast();
        return;
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    // Only a build with the experimental option classifies hybrid controls.
    // Without it these subtypes take the ordinary control path below, like
    // any other subtype this runtime does not implement.
    if (hybrid::native_candidate(incoming_packet)) {
        std::shared_ptr<hybrid::NativeService> service;
        {
            std::lock_guard lock(mutex_);
            if (!locally_closed_ && !broken_ && !peer_closed_)
                service = hybrid_service_;
        }
        if (service) {
            const auto at = ingress
                ? static_cast<std::uint64_t>(std::max<std::int64_t>(0,
                      std::chrono::duration_cast<std::chrono::microseconds>(
                          ingress->time_since_epoch())
                          .count()))
                : hybrid::NativeService::monotonic_now();
            (void)service->enqueue(incoming_packet, at);
        }
        return;
    }
#endif
    std::unique_lock lock(mutex_);
    if (locally_closed_ || broken_) {
        reject_multicast();
        return;
    }
    struct ActiveChannelScope {
        ConnectionRuntime& runtime;
        DatagramChannel* previous = nullptr;
        bool active = true;
        ActiveChannelScope(
            ConnectionRuntime& owner, DatagramChannel* channel) noexcept
            : runtime(owner)
            , previous(std::exchange(owner.active_channel_, channel))
        {
        }
        void reset() noexcept
        {
            if (active) {
                runtime.active_channel_ = previous;
                active = false;
            }
        }
        ~ActiveChannelScope()
        {
            reset();
        }
    } active_channel_scope {*this, active_channel};
    if (multicast) {
        // Revocation, replacement and admission serialize on this mutex.
        // Reject stale identities before even source/liveness counters change.
        if (multicast_binding == nullptr
            || multicast_binding != multicast_ingress_binding_
            || multicast_binding->generation_ != multicast_ingress_generation_
            || incoming_packet.data.destination_socket_id
                != multicast_binding->destination_socket_id_) {
            reject_multicast();
            return;
        }
        if (peer != multicast_binding->source_) {
            foreign_peer_packets_.fetch_add(1U, std::memory_order_relaxed);
            return;
        }
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_ && incoming_packet.kind == PacketKind::control) {
        const auto& control = incoming_packet.control;
        if (control.type == ControlType::user_defined) {
            // The promoted runtime answers only fresh envelopes carrying the
            // identical initial request. It cannot install or rotate keys.
            if (control.subtype == authenticated_key_request_subtype
                && control.type_specific == 0 && crypto_
                && Clock::now() < live_ag1_->km_expiry) {
                std::span<const std::byte> material;
                auto* authentication = crypto_->session_authentication();
                if (authentication
                    && authentication->open(
                        false, incoming_packet.payload, material)) {
                    if (!std::ranges::equal(
                            material, live_ag1_->initial_request.view())) {
                        active_channel_scope.reset();
                        lock.unlock();
                        if (live_ag1_->member) {
                            (void)live_ag1_->member->cancel();
                            live_ag1_->member->retire_socket();
                        }
                        return;
                    }
                    (void)send_key_material(key_material_response_subtype,
                        material, now_microseconds());
                }
            }
            return;
        }
        if (live_ag1_->member
            && live_ag1_->member->published_generation() == 0) {
            if (control.type == ControlType::shutdown) {
                active_channel_scope.reset();
                lock.unlock();
                (void)live_ag1_->member->cancel();
                live_ag1_->member->retire_socket();
            }
            return;
        }
    }
#endif
    PacketView packet = incoming_packet;
    bool verified_acp1_control = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (prepared_group_member_ != nullptr && !listener_committed_
        && packet.kind == PacketKind::data) {
        if (!prepared_group_member_->is_committed()) {
            return;
        }
        if (ingress.has_value()
            && !prepared_group_member_->accepts_receipt(
                prepared_group_member_->snapshot().member_generation,
                *ingress)) {
            return;
        }
        apply_group_bound_commit_locked(
            SequenceNumber {prepared_group_member_->committed_floor()},
            now_microseconds());
        if (locally_closed_ || broken_) {
            return;
        }
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    if (acp1_controls_active() && packet.kind == PacketKind::control) {
        PacketView opened;
        if (crypto_ == nullptr || crypto_->session_authentication() == nullptr
            || !crypto_->session_authentication()->open_control(packet, opened))
            return;
        packet = opened;
        verified_acp1_control = true;
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (prepared_group_member_ != nullptr && !listener_committed_
        && packet.kind == PacketKind::control) {
        if (prepared_group_member_->is_committed()) {
            apply_group_bound_commit_locked(
                SequenceNumber {prepared_group_member_->committed_floor()},
                now_microseconds());
            if (locally_closed_ || broken_) {
                return;
            }
        } else {
            const auto& control = packet.control;
            if (control.type == ControlType::shutdown) {
                peer_closed_ = true;
                break_locked(0);
                active_channel_scope.reset();
                lock.unlock();
                prepared_group_member_->cancel_and_notify_watch();
                return;
            }
            if (control.type == ControlType::keepalive) {
                const auto now = now_microseconds();
                last_peer_activity_microseconds_ = now;
                session_.observe_idle_control_arrival(now);
                return;
            }
            if (control.type == ControlType::user_defined
                && control.subtype == authenticated_key_request_subtype
                && control.type_specific == 0U && crypto_ != nullptr) {
                std::span<const std::byte> material;
                auto* authentication = crypto_->session_authentication();
                if (authentication != nullptr
                    && authentication->open(false, packet.payload, material)) {
                    if (initial_peer_key_request_.size == 0U
                        || !std::ranges::equal(
                            material, initial_peer_key_request_.view())) {
                        break_locked(0);
                        active_channel_scope.reset();
                        lock.unlock();
                        prepared_group_member_->cancel_and_notify_watch();
                        return;
                    }
                    const auto now = now_microseconds();
                    last_peer_activity_microseconds_ = now;
                    (void)send_key_material(key_material_response_subtype,
                        crypto_->key_material_response(), now);
                }
            }
            return;
        }
    }
#endif
    if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::user_defined
        && packet.control.subtype == standby_rtt_subtype) {
        // Captured immediately after native receive, before route/lock waiting.
        const auto arrival = ingress && now_function_ == nullptr
            ? static_cast<std::uint64_t>(std::max<std::int64_t>(0,
                  std::chrono::duration_cast<std::chrono::microseconds>(
                      *ingress - origin_)
                      .count()))
            : now_microseconds();
        receive_standby_rtt(packet, arrival);
        return;
    }
    if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::handshake) {
        return;
    }
    if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::user_defined) {
        const bool protected_request =
            packet.control.subtype == authenticated_key_request_subtype;
        const bool protected_response =
            packet.control.subtype == authenticated_key_response_subtype;
        if (protected_request || protected_response) {
            std::span<const std::byte> material;
            if (!effective_session_authentication() || crypto_ == nullptr
                || crypto_->session_authentication() == nullptr
                || !crypto_->session_authentication()->open(
                    protected_response, packet.payload, material))
                return;
            packet.payload = material;
            packet.control.subtype = protected_request
                ? key_material_request_subtype
                : key_material_response_subtype;
        } else if (effective_session_authentication()
            && (packet.control.subtype == key_material_request_subtype
                || packet.control.subtype == key_material_response_subtype)) {
            return;
        }
    }
    if (packet.kind == PacketKind::control
        && !has_valid_control_payload_shape(packet.payload)) {
        return;
    }
    if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::user_defined
        && (packet.control.subtype == key_material_request_subtype
            || packet.control.subtype == key_material_response_subtype)
        && !has_valid_runtime_key_material_payload(
            packet.control.subtype, packet.payload)) {
        return;
    }

    // Ingress precedes dispatch and lock acquisition. An older datagram can
    // be processed after a newer packet or timer. Take protocol time under
    // the runtime lock; arrival measurements use the captured ingress.
    const auto now = now_microseconds();
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    if (experimental_filter_
        && (packet.kind == PacketKind::data
            || (packet.control.type == ControlType::user_defined
                && packet.control.subtype
                    == extensions::member_filter_subtype))) {
        process_experimental_filter_locked(packet, now);
        return;
    }
#endif
    if (packet.kind == PacketKind::control
        && packet.control.type == ControlType::user_defined
        && (packet.control.subtype == key_material_request_subtype
            || packet.control.subtype
                == key_material_response_subtype)) {
        if (crypto_ == nullptr || !crypto_->enabled()) {
            if (packet.control.subtype == key_material_request_subtype) {
                // Setup may have discarded an unusable crypto session even
                // though a secret was configured. Keep its failure reason
                // when the peer retries KMREQ; absence of a session alone
                // does not mean absence of a passphrase.
                if (receiver_key_state_ != CryptoState::bad_secret
                    && receiver_key_state_ != CryptoState::bad_crypto_mode) {
                    receiver_key_state_ = CryptoState::no_secret;
                }
                send_key_material_error_locked(receiver_key_state_, now);
            }
            return;
        }
        if (packet.control.subtype
            == key_material_request_subtype) {
            // A fresh salt requires PBKDF2 under this runtime lock. Bound
            // that work; rotations on the validated cached salt remain
            // available during a flood.
            if (crypto_->needs_receive_key_derivation(packet.payload)
                && !admit_fresh_salt_key_request(packet.payload, now)) {
                return;
            }
            const CryptoState previous_state =
                crypto_->receiver_state();
            const Error accepted = crypto_->accept_key_material(
                packet.payload, false);
            if (accepted != Error::none) {
                if (crypto_->receive_key_exhausted()) {
                    notify_idle_expiry_locked(now);
                    break_locked(0);
                    return;
                }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                if (crypto_->peer_authentication_enabled()) {
                    // Gates 1-2 already authenticated this KMREQ under
                    // key(7)/key(8) and key(4). Any unwrap failure,
                    // post-unwrap validation failure, or directional KEK cap
                    // exhaustion terminates the connection immediately
                    // (NIST SP 800-38F Appendix A.3).
                    notify_idle_expiry_locked(now);
                    break_locked(0);
                    return;
                }
#endif
                // Runtime KM control packets are not authenticated. A forged
                // request must neither downgrade a secured receiver nor tear
                // down its otherwise valid encrypted session. A legitimate
                // peer will retry a request that was damaged in transit.
                if ((previous_state == CryptoState::secured
                        || previous_state
                            == CryptoState::securing)
                    && crypto_->receiver_state()
                        == previous_state) {
                    return;
                }
                if (!options_.enforced_encryption()
                    && crypto_->sending_without_peer_key()) {
                    // A peer may retry the rejected handshake key or offer a
                    // successor. Reply with the current receive failure, but
                    // keep the independent local sender and its key budget.
                    send_key_material_error_locked(
                        crypto_->receiver_state(), now);
                    return;
                }
                if (crypto_->receiver_state() == CryptoState::bad_secret
                    || crypto_->receiver_state()
                        == CryptoState::bad_crypto_mode) {
                    send_key_material_error_locked(
                        crypto_->receiver_state(), now);
                }
                return;
            }
            if (!send_key_material(
                    key_material_response_subtype,
                    crypto_->key_material_response(), now)) {
                break_locked(0);
                return;
            }
        } else {
            // Once optional setup selected local-only encryption, delayed
            // KMRSPs cannot confirm a key or change that decision. In
            // particular, duplicate failure replies must be idempotent and
            // must not restart the sender's key/sequence accounting.
            if (!options_.enforced_encryption()
                && crypto_->sending_without_peer_key()) {
                return;
            }
            const CryptoState previous_state =
                crypto_->sender_state();
            const Error acknowledged =
                crypto_->acknowledge_key_material(
                    packet.payload, false);
            if (acknowledged != Error::none) {
                if (previous_state == CryptoState::securing
                    && crypto_->sender_state() != previous_state
                    && !options_.enforced_encryption()) {
                    // Only the initial, explicitly optional exchange may
                    // react. During rotation acknowledge_key_material()
                    // preserves SECURING, so unauthenticated stale/failure
                    // responses cannot remove established keys. Even then
                    // the sender keeps encrypting with its own key instead
                    // of releasing plaintext, as the reference does.
                    if (crypto_->continue_without_peer_key(
                            crypto_->sender_state())
                        != Error::none) {
                        break_locked(0);
                        return;
                    }
                    last_peer_activity_microseconds_ = now;
                    session_.observe_idle_control_arrival(now);
                    notify_readiness();
                    return;
                }
                // Apply the same fail-closed rule to an unauthenticated or
                // stale KMRSP. The outstanding request remains eligible for
                // retry; only an exact response can advance rotation.
                if ((previous_state == CryptoState::secured
                        || previous_state
                            == CryptoState::securing)
                    && crypto_->sender_state()
                        == previous_state) {
                    return;
                }
                break_locked(0);
                return;
            }
            // The retry timestamp belongs to the request that was just
            // acknowledged, not to the next rotation. Keeping it would
            // delay a new KMREQ until the current retransmission interval
            // elapsed, even though no request for that rotation had been
            // sent. Aggressive but valid refresh rates would then stall
            // Live source pacing and eventually miss TSBPD deadlines.
            last_key_material_send_microseconds_.reset();
        }
        last_peer_activity_microseconds_ = now;
        session_.observe_idle_control_arrival(now);
        notify_readiness();
        return;
    }

    // Enforce the receive policy before untrusted clear DATA can enter FEC.
    // Explicit optional CTR fallback remains compatible until a receive key
    // has been secured. Parity (message zero) has its own admission below.
    if (packet.kind == PacketKind::data && packet.data.message_number != 0U
        && packet.data.encryption_key == EncryptionKey::none
        && crypto_ != nullptr && crypto_->enabled()
        && (options_.enforced_encryption()
            || crypto_->receiver_state() == CryptoState::secured
            || crypto_->authenticated_data_enabled())) {
        statistics_.note_receiver_undecryptable(packet.payload.size());
        return;
    }

    if (packet.kind == PacketKind::data && packet.data.message_number == 0U
        && effective_session_authentication()) {
        std::span<const std::byte> parity;
        if (!fec_decoder_active() || crypto_ == nullptr
            || crypto_->session_authentication() == nullptr
            || !crypto_->session_authentication()->open_fec(
                packet.data, packet.payload, parity)) {
            statistics_.note_receiver_undecryptable(packet.payload.size());
            return;
        }
        packet.payload = parity;
    }

    if (packet.kind == PacketKind::data && fec_decoder_active()) {
        if (packet.data.message_number != 0U && crypto_ != nullptr
            && crypto_->enabled()
            && !data_sequence_within_epoch_locked(packet.data.sequence)) {
            statistics_.note_receiver_undecryptable(packet.payload.size());
            return;
        }
        // Read only through the destination of a successful open.
        std::array<std::byte, maximum_data_payload_size> authenticated_payload;
        PreauthenticatedData preauthenticated;
        if (packet.data.message_number != 0U && crypto_ != nullptr
            && crypto_->authenticated_data_enabled()) {
            const auto budget = options_.payload_budget(
                peer_.wire_family(), CryptoMode::aes_gcm);
            const auto protected_payload =
                decode_protected_payload(packet.payload, budget);
            if (!protected_payload
                || protected_payload.payload.ciphertext.empty()) {
                statistics_.note_receiver_undecryptable(packet.payload.size());
                return;
            }
            auto destination = std::span {authenticated_payload}.first(
                protected_payload.payload.ciphertext.size());
            if (crypto_->open(packet.data, protected_payload.payload.ciphertext,
                    protected_payload.payload.authentication_tag, destination,
                    preauthenticated.position)
                != Error::none) {
                statistics_.note_receiver_undecryptable(packet.payload.size());
                if (crypto_->receive_key_exhausted()) {
                    notify_idle_expiry_locked(now);
                    break_locked(0);
                }
                return;
            }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            if (!note_ag1_authenticated_position_locked(packet.data.sequence))
                return;
#endif
            // Only authenticated source wire bytes may contribute to parity
            // recovery. Reuse the verified plaintext for the ordinary receive
            // path, while recovered packets still undergo their own open.
            preauthenticated.plaintext = destination;
        }
        struct FecAuthCacheGuard {
            std::unique_ptr<FecAuthenticatedCache>& cache;
            ~FecAuthCacheGuard()
            {
                if (cache != nullptr) {
                    cache->count = 0U;
                }
            }
        } fec_auth_guard {fec_auth_cache_};
        if (fec_auth_cache_ != nullptr) {
            fec_auth_cache_->count = 0U;
        }
        const auto filtered =
            receive_fec_packet(packet);
        if (!filtered) {
            (void)report_filter_losses_locked(
                filtered.irrecoverable_losses, now);
            // A malformed FEC source must not hide otherwise acceptable
            // original DATA from the reliability receive window.
            if (packet.data.message_number != 0U
                && process_reliability_packet_locked(
                    packet, now, {}, true, preauthenticated)) {
                last_peer_activity_microseconds_ = now;
            }
            return;
        }
        const auto take_cached_fec_auth =
            [&](const PacketView& recovered) noexcept -> PreauthenticatedData {
            if (fec_auth_cache_ == nullptr || fec_auth_cache_->count == 0U) {
                return {};
            }
            for (std::size_t slot = 0; slot < fec_auth_cache_->count; ++slot) {
                auto& entry = fec_auth_cache_->entries[slot];
                if (entry.valid && entry.sequence == recovered.data.sequence
                    && entry.key == recovered.data.encryption_key
                    && recovered.payload.size()
                        == static_cast<std::size_t>(entry.size)
                            + srt_gcm_authentication_tag_size) {
                    entry.valid = false;
                    return {
                        .plaintext =
                            std::span {entry.plaintext}.first(entry.size),
                        .position = entry.position,
                    };
                }
            }
            return {};
        };
        const auto process_fec_data = [&](const PacketView& data,
                                          ReliabilityReceiveContext context,
                                          PreauthenticatedData auth) noexcept {
            const bool rejected_for_testing =
                fec_packet_hook_for_testing_ != nullptr
                && !fec_packet_hook_for_testing_(
                    fec_packet_context_for_testing_, data.data.sequence,
                    context.filter_supplied);
            if (!rejected_for_testing
                && process_reliability_packet_locked(
                    data, now, context, !context.filter_supplied, auth)) {
                last_peer_activity_microseconds_ = now;
                return true;
            }
            if (broken_)
                return false;
            // The decoder has already recorded this source or reconstruction.
            // Without a loss report, on-request ARQ may never request it.
            const SequenceRange rejected {
                data.data.sequence, data.data.sequence};
            (void)report_filter_losses_locked(std::span {&rejected, 1U}, now);
            return !broken_;
        };
        const auto process_reconstructed =
            [&](std::span<const PacketView> packets)
                noexcept {
                for (std::size_t index = 0;
                     index < packets.size(); ++index) {
                    const auto recovered_auth =
                        take_cached_fec_auth(packets[index]);
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
                    if (recovered_auth.position.valid()
                        && !note_ag1_authenticated_position_locked(
                            packets[index].data.sequence)) {
                        return false;
                    }
#endif
                    if (!process_fec_data(packets[index],
                            {.filter_supplied = true,
                                .defer_feedback = index + 1U < packets.size()},
                            recovered_auth))
                        return false;
                }
                return true;
            };
        if (filtered.consume_control_packet) {
            // Preserve the parity liveness policy. Source DATA, including NPD,
            // must pass payload validation before it can refresh activity.
            if (crypto_ == nullptr
                || (!crypto_->authenticated_data_enabled()
                    && !effective_session_authentication())) {
                last_peer_activity_microseconds_ = now;
                session_.observe_idle_control_arrival(now);
            } else if (effective_session_authentication()) {
                session_.observe_idle_control_arrival(now);
            }
            // FEC filter control packets (msgno=0) are accounted as filter
            // extra packets; peers that set R=1 on parity packets must not
            // inflate retransmitted media statistics.
            statistics_.note_data_received(packet.payload.size(), false, false);
            statistics_.note_receiver_filter_extra();
            if (filtered.reconstructed_packets.empty()) {
                statistics_.update_send_duration(
                    now,
                    session_.send_buffer().size() != 0U);
                last_readable_state_ =
                    session_.data_ready_at(now);
                notify_readiness();
            } else if (!process_reconstructed(
                           filtered
                               .reconstructed_packets)) {
                return;
            }
            (void)report_filter_losses_locked(
                filtered.irrecoverable_losses, now);
            return;
        }
        if (!process_fec_data(packet,
                {.defer_feedback = !filtered.reconstructed_packets.empty()},
                preauthenticated)
            || !process_reconstructed(filtered.reconstructed_packets)) {
            return;
        }
        (void)report_filter_losses_locked(
            filtered.irrecoverable_losses, now);
        return;
    }
    std::optional<hybrid::DataPath> observation_path;
    std::uint64_t arrival = 0;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (packet.kind == PacketKind::data && hybrid_receive_
        && hybrid_observation_current()) {
        observation_path = provenance == PacketIngress::multicast_data
            ? hybrid::DataPath::multicast
            : hybrid::DataPath::unicast;
        // Compare native ingress against one absolute clock sample. Summing
        // separately truncated origin and elapsed microseconds can put a valid
        // receive one microsecond in the future.
        // Progress timestamps belong to the hybrid service's clock domain,
        // the one every controller compares them with. In production that is
        // the steady clock the channel stamped the ingress with; an injected
        // test clock has no relation to that stamp, so the stamp is not
        // applied then.
        const bool injected =
            hybrid_service_ != nullptr && hybrid_service_->injected_clock();
        if (hybrid_service_ != nullptr) {
            arrival = hybrid_service_->now();
        } else {
            const auto absolute =
                std::chrono::duration_cast<std::chrono::microseconds>(
                    Clock::now().time_since_epoch())
                    .count();
            if (absolute >= 0)
                arrival = static_cast<std::uint64_t>(absolute);
            else
                observation_path.reset();
        }
        if (ingress && !injected) {
            const auto recorded =
                std::chrono::duration_cast<std::chrono::microseconds>(
                    ingress->time_since_epoch())
                    .count();
            if (recorded < 0 || static_cast<std::uint64_t>(recorded) > arrival)
                observation_path.reset();
            else
                arrival = static_cast<std::uint64_t>(recorded);
        }
    }
#endif
    if (group_bound_peer_auth_ && packet.kind == PacketKind::control
        && packet.control.type == ControlType::acknowledgement) {
        if (!verified_acp1_control) {
            return;
        }
        const auto decoded = decode_acknowledgement(packet);
        if (!decoded) {
            return;
        }
        SequenceNumber group_next = session_.send_buffer().next_sequence();
        if (const auto group = backup_group_.lock()) {
            group_next = SequenceNumber {group->atomic_next_send_sequence.load(
                std::memory_order_acquire)};
        }
        const std::size_t send_buffer_before = session_.send_buffer().size();
        const auto floor_result = session_.acknowledge_group_floor({
            .acknowledgement = decoded.acknowledgement,
            .group_next_sequence = group_next,
            .now_microseconds = now,
            .caller_committed = caller_committed_,
            .crypto = crypto_.get(),
        });
        if (floor_result.crypto_ceiling_failed) {
            notify_idle_expiry_locked(now);
            break_locked(0);
            return;
        }
        if (!floor_result) {
            return;
        }
        if (floor_result.committed_now) {
            caller_committed_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
            group_commit_deadline_us_ = 0U;
#endif
        }
        if (floor_result.peer_available_receive_buffer_packets.has_value()) {
            const std::size_t previous_flow_window = flow_window_packets_;
            flow_window_packets_ =
                std::min<std::size_t>(peer_flow_window_ceiling_,
                    *floor_result.peer_available_receive_buffer_packets);
            pacer_.set_flow_window(flow_window_packets_);
            if (flow_window_packets_ > previous_flow_window) {
                send_ready_.notify_all();
            }
        }
        if (session_.send_buffer().size() < send_buffer_before) {
            send_ready_.notify_all();
        }
        sample_sender_buffer_statistics(now);
        statistics_.note_control_received(ControlType::acknowledgement);
        session_.observe_idle_control_arrival(now);
        last_peer_activity_microseconds_ = now;
        const bool is_full_ack =
            decoded.acknowledgement.kind == AcknowledgementKind::full;
        std::shared_ptr<GroupRecord> wakeup_group;
        SRTSOCKET wakeup_member = SRT_INVALID_SOCK;
        std::uint64_t wakeup_generation = 0;
        RuntimeResponseHealth wakeup_health {};
        bool wakeup_committed = false;
        bool wakeup_ack_known = false;
        bool wakeup_overflow = false;
        bool wakeup_has_clean = false;
        std::uint64_t wakeup_max_clean = 0;
        if (is_full_ack) {
            last_authenticated_peer_control_known_ = true;
            last_authenticated_peer_control_us_ = now;
            wakeup_group = backup_group_.lock();
            if (wakeup_group != nullptr
                && backup_member_id_ != SRT_INVALID_SOCK) {
                wakeup_member = backup_member_id_;
                wakeup_generation = backup_member_generation_;
                wakeup_health = response_health_locked();
                wakeup_health.now_microseconds = now;
                wakeup_committed = caller_committed_;
                wakeup_ack_known = session_.authenticated_peer_ack_known();
                wakeup_overflow = session_.ack_interval_overflow();
                wakeup_has_clean = !session_.clean_ack_ranges().empty();
                wakeup_max_clean = session_.clean_ack_ranges().max_end();
            }
        }
        if (!send_actions(floor_result.actions, now)) {
            return;
        }
        if (floor_result.committed_now && !service_key_rotation(now)) {
            return;
        }
        notify_readiness();
        if (wakeup_group != nullptr && wakeup_member != SRT_INVALID_SOCK) {
            active_channel_scope.reset();
            lock.unlock();
            notify_backup_probe_authenticated_control(wakeup_group,
                wakeup_member, wakeup_generation, wakeup_health,
                wakeup_committed, wakeup_ack_known, wakeup_overflow,
                wakeup_has_clean, wakeup_max_clean);
        }
        return;
    }

    const bool recheck = recheck_gap && packet.kind == PacketKind::data
        && session_.opens_single_immediate_gap(packet.data.sequence);
    if (process_reliability_packet_locked(packet, now,
            {.defer_feedback = recheck}, true, {}, observation_path, arrival)) {
        if (recheck)
            *recheck_gap = true;
        last_peer_activity_microseconds_ = now;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
        if (commit_ack_pending_ && verified_acp1_control
            && packet.kind == PacketKind::control
            && packet.control.type == ControlType::acknowledgement_of_ack) {
            const std::uint32_t ack_number = packet.control.type_specific;
            if (ack_number != 0U
                && static_cast<std::int32_t>(
                       ack_number - commit_ack_first_number_)
                    >= 0
                && static_cast<std::int32_t>(
                       commit_ack_last_number_ - ack_number)
                    >= 0) {
                commit_ack_pending_ = false;
                commit_ack_next_retry_us_ = 0U;
            }
        }
#endif
        if (verified_acp1_control && packet.kind == PacketKind::control) {
            const bool authenticated_freshness_control =
                packet.control.type == ControlType::keepalive
                || (packet.control.type == ControlType::acknowledgement
                    && decode_acknowledgement(packet).acknowledgement.kind
                        == AcknowledgementKind::full);
            if (authenticated_freshness_control) {
                last_authenticated_peer_control_known_ = true;
                last_authenticated_peer_control_us_ = now;
                const auto wakeup_group = backup_group_.lock();
                if (wakeup_group != nullptr
                    && backup_member_id_ != SRT_INVALID_SOCK) {
                    const SRTSOCKET wakeup_member = backup_member_id_;
                    const std::uint64_t wakeup_generation =
                        backup_member_generation_;
                    RuntimeResponseHealth wakeup_health =
                        response_health_locked();
                    wakeup_health.now_microseconds = now;
                    const bool wakeup_committed = caller_committed_;
                    const bool wakeup_ack_known =
                        session_.authenticated_peer_ack_known();
                    const bool wakeup_overflow =
                        session_.ack_interval_overflow();
                    const bool wakeup_has_clean =
                        !session_.clean_ack_ranges().empty();
                    const std::uint64_t wakeup_max_clean =
                        session_.clean_ack_ranges().max_end();
                    active_channel_scope.reset();
                    lock.unlock();
                    notify_backup_probe_authenticated_control(wakeup_group,
                        wakeup_member, wakeup_generation, wakeup_health,
                        wakeup_committed, wakeup_ack_known, wakeup_overflow,
                        wakeup_has_clean, wakeup_max_clean);
                }
            }
        }
    }
}

bool ConnectionRuntime::process_handshake(
    const HandshakeMessage& message,
    IpEndpoint peer) noexcept
{
    std::lock_guard lock(mutex_);
    if (peer != peer_ || locally_closed_ || broken_
        || handshake_replay_response_.kind != HandshakeActionKind::send
        || message.packet.request != HandshakeRequest::conclusion
        || message.packet.socket_id != peer_socket_id_
        || (handshake_replay_response_.packet.request
                == HandshakeRequest::conclusion
            && message.packet.initial_sequence != handshake_replay_peer_isn_)
        || message.packet.syn_cookie
            != (handshake_replay_peer_cookie_ != 0U
                    ? handshake_replay_peer_cookie_
                    : handshake_replay_response_.packet.syn_cookie)) {
        return false;
    }

    if (npd_enabled_ && (!message.has_npd || !message.npd_valid))
        return false;
    const auto expected_standby = handshake_replay_response_.packet.request
            == HandshakeRequest::conclusion
        ? StandbyRttIdentity {.caller =
                                  handshake_replay_response_.standby_rtt.caller}
        : handshake_replay_response_.standby_rtt;
    if (message.has_standby_rtt != handshake_replay_response_.has_standby_rtt
        || (message.has_standby_rtt && message.standby_rtt != expected_standby))
        return false;
    if (message.has_path_identifier
            != handshake_replay_response_.has_path_identifier
        || (message.has_path_identifier
            && message.path_identifier
                != handshake_replay_response_.path_identifier))
        return false;
    if (options_.session_authentication()) {
        if (handshake_replay_response_.packet.request
                != HandshakeRequest::agreement
            || !message.has_session_authentication
            || !message.has_key_material_extension || crypto_ == nullptr
            || crypto_->session_authentication() == nullptr)
            return false;
        Acp1Transcript replay_transcript {};
        if (options_.experimental_acp1()) {
            if (acp1_caller_transcript_ == nullptr
                || acp1_caller_transcript_->size == 0U
                || !message.has_handshake_extension
                || message.extension_type
                    != HandshakeExtensionType::handshake_response)
                return false;
            replay_transcript = acp1_transcript_with_wire_responder(
                *acp1_caller_transcript_, message);
        }
        if (!crypto_->session_authentication()->verify_handshake(false,
                message.key_material.view(), message.session_authentication,
                replay_transcript.view()))
            return false;
    }

    const std::uint64_t now = now_microseconds();
    if (options_.experimental_acp1()) {
        if (last_acp1_handshake_replay_ && now >= *last_acp1_handshake_replay_
            && now - *last_acp1_handshake_replay_ < 100'000U)
            return true;
        last_acp1_handshake_replay_ = now;
    }
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
    if (!options_.experimental_acp1())
        last_peer_activity_microseconds_ = now;
    session_.observe_idle_control_arrival(now);
    const auto channel = channel_.lock();
    if (channel == nullptr) {
        break_locked(0);
        return true;
    }
    std::array<std::byte, 1500> datagram{};
    const auto encoded = encode_handshake_datagram(handshake_replay_response_,
        PacketTimestamp {static_cast<std::uint32_t>(now)}, peer_socket_id_,
        datagram);
    if (!encoded) {
        break_locked(0);
        return true;
    }
    if (!submit_datagram(
            std::span {datagram}.first(encoded.bytes_written), {}, now)) {
        return true;
    }
    notify_readiness();
    return true;
}

RuntimePollResult ConnectionRuntime::poll() noexcept
{
    std::size_t remaining_send_attempts = maximum_send_batch;
    return poll(remaining_send_attempts);
}

RuntimePollResult ConnectionRuntime::poll(std::size_t& remaining_send_attempts,
    DatagramChannel* active_channel) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    Ag1EndFlush ag1_end_flush {*this};
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
    std::lock_guard lock(mutex_);
    poll_send_budget_ = &remaining_send_attempts;
    DatagramChannel* const previous_channel =
        std::exchange(active_channel_, active_channel);
    const auto ranges_before =
        session_.send_buffer().pending_range_drop_count();
    auto result = poll_locked();
    if (session_.send_buffer().pending_range_drop_count() < ranges_before)
        notify_readiness();
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    service_ag1_key_lifetime_locked(result);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (!locally_closed_ && !broken_ && !peer_closed_) {
        const auto clamp_deadline = [&](std::uint64_t due_us) noexcept {
            const auto current = now_microseconds();
            if (due_us <= current) {
                result.immediate_work = true;
                result.next_work_delay.reset();
                result.next_work_deadline.reset();
                result.quiet_receive_wait.reset();
                return;
            }
            const auto delay = std::chrono::microseconds {due_us - current};
            if (!result.next_work_delay || delay < *result.next_work_delay) {
                result.next_work_delay = delay;
                result.next_work_deadline.reset();
            }
            if (result.quiet_receive_wait
                && delay < *result.quiet_receive_wait) {
                result.quiet_receive_wait = delay;
            }
        };
        if (commit_ack_pending_ && commit_ack_next_retry_us_ != 0U) {
            clamp_deadline(commit_ack_next_retry_us_);
        }
        if (group_bound_peer_auth_ && group_bound_caller_ && !caller_committed_
            && group_commit_deadline_us_ != 0U) {
            clamp_deadline(group_commit_deadline_us_);
        }
    }
#endif
    if (standby_rtt_ && standby_rtt_->live && !locally_closed_ && !broken_
        && !peer_closed_) {
        const auto now = now_microseconds();
        service_standby_rtt(now);
        if (standby_rtt_eligible(now)) {
            const auto due = standby_rtt_->measurement.next_request_time();
            const auto delay = std::chrono::microseconds {due > now
                    ? std::min<std::uint64_t>(due - now, 1'000'000)
                    : 31'250U};
            if (!result.next_work_delay || delay < *result.next_work_delay) {
                result.next_work_delay = delay;
                result.next_work_deadline.reset();
            }
        }
    }
    active_channel_ = previous_channel;
    poll_send_budget_ = nullptr;
    return result;
}

RuntimePollResult ConnectionRuntime::poll_locked() noexcept
{
    if (locally_closed_ || peer_closed_ || broken_) {
        return {.receive_wait_safe = true};
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (prepared_group_member_ != nullptr && !listener_committed_) {
        if (prepared_group_member_->is_committed()) {
            apply_group_bound_commit_locked(
                SequenceNumber {prepared_group_member_->committed_floor()},
                now_microseconds());
            if (locally_closed_ || peer_closed_ || broken_) {
                return {};
            }
        } else {
            if (*poll_send_budget_ == 0U) {
                return {.immediate_work = true};
            }
            const std::uint64_t now = now_microseconds();
            if (!flush_pending_datagrams(now)) {
                return {};
            }
            if (pending_datagram_size_ != 0U) {
                return pending_send_poll_result(now);
            }
            const std::uint64_t interval = std::clamp<std::uint64_t>(
                peer_idle_budget_microseconds() / 4U, 10'000U, 1'000'000U);
            if (group_precommit_next_keepalive_us_ == 0U) {
                group_precommit_next_keepalive_us_ = now + interval;
            }
            if (now >= group_precommit_next_keepalive_us_) {
                ReliabilityActions actions;
                actions.push({.kind = ReliabilityActionKind::keepalive});
                if (!send_actions(actions, now)) {
                    return {};
                }
                group_precommit_next_keepalive_us_ = now + interval;
            }
            const std::uint64_t delay_us =
                group_precommit_next_keepalive_us_ > now
                ? group_precommit_next_keepalive_us_ - now
                : 0U;
            return {
                .next_work_delay = std::chrono::microseconds {delay_us},
                .receive_wait_safe = true,
                .quiet_receive_wait = std::chrono::microseconds {delay_us},
            };
        }
    }
#endif
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_ && live_ag1_->member
        && live_ag1_->member->published_generation() == 0) {
        if (*poll_send_budget_ == 0U) {
            return {.immediate_work = true};
        }
        const std::uint64_t now = now_microseconds();
        if (!flush_pending_datagrams(now)) {
            return {};
        }
        if (pending_datagram_size_ != 0U) {
            return pending_send_poll_result(now);
        }
        const std::uint64_t interval = std::clamp<std::uint64_t>(
            peer_idle_budget_microseconds() / 4U, 10'000U, 1'000'000U);
        if (ag1_precommit_next_keepalive_us_ == 0U) {
            ag1_precommit_next_keepalive_us_ = now + interval;
        }
        if (now >= ag1_precommit_next_keepalive_us_) {
            ReliabilityActions actions;
            actions.push({.kind = ReliabilityActionKind::keepalive});
            if (!send_actions(actions, now)) {
                return {};
            }
            ag1_precommit_next_keepalive_us_ = now + interval;
        }
        const std::uint64_t delay_us = ag1_precommit_next_keepalive_us_ > now
            ? ag1_precommit_next_keepalive_us_ - now
            : 0U;
        return {
            .next_work_delay = std::chrono::microseconds {delay_us},
            .receive_wait_safe = true,
            .quiet_receive_wait = std::chrono::microseconds {delay_us},
        };
    }
#endif
    if (*poll_send_budget_ == 0U) {
        return {.immediate_work = true};
    }
    const std::uint64_t now = now_microseconds();
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_ && live_ag1_->member && !ag1_commit_observed_) {
        if (const auto committed_at = live_ag1_->member->committed_at()) {
            // Exclude the pending phase while preserving any newer activity
            // that arrived before this worker got to poll.
            last_peer_activity_microseconds_ =
                std::max(last_peer_activity_microseconds_,
                    elapsed_microseconds(origin_, *committed_at));
            ag1_commit_observed_ = true;
        }
    }
#endif
    // Extension failures are local terminal errors, not malformed peer packets.
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (session_.poll_experimental_controller(now) != Error::none) {
        break_locked(0);
        return {};
    }
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (group_bound_peer_auth_ && group_bound_caller_ && !caller_committed_
        && group_commit_deadline_us_ != 0U
        && now >= group_commit_deadline_us_) {
        notify_idle_expiry_locked(now);
        break_locked(0);
        return {};
    }
#endif
    if (now > last_peer_activity_microseconds_
        && now - last_peer_activity_microseconds_
            > peer_idle_expiry_microseconds()) {
        notify_idle_expiry_locked(now);
        idle_retirement_deadline_ = Clock::now()
            + std::chrono::microseconds {std::min<std::uint64_t>(
                peer_idle_budget_microseconds(), 30'000'000U)};
        break_locked(0);
        return {};
    }
    if (!service_receiver_tlpktdrop_locked(now)) {
        return {};
    }
    const bool readable_now = session_.data_ready_at(now);
    if (readable_now != last_readable_state_) {
        last_readable_state_ = readable_now;
        if (!readable_now) {
            readiness_source_->note_not_ready(SRT_EPOLL_IN);
        }
        notify_readiness();
    }
    const auto span_before_drop = session_.send_buffer().sequence_span();
    const std::size_t send_size_before_drop =
        session_.send_buffer().size();
    // Like the reference sender, evaluate the too-late deadline while new
    // DATA (or a prepared datagram awaiting a UDP retry) is waiting to be
    // sent. Once the stream pauses or ends, retained copies stay available
    // for retransmission until acknowledged.
    const bool new_data_waiting = pending_datagram_size_ != 0U
        || group_budget_pending_
        || session_.send_buffer().peek_new_packet().has_value();
    if (!send_actions(session_.drop_expired_sender_message(now), now)
        || (new_data_waiting
            && !send_actions(session_.drop_too_late_sender(now), now))) {
        return {};
    }
    if (group_bound_peer_auth_ && crypto_ != nullptr && crypto_->enabled()
        && !crypto_->has_shared_transmit_schedule()) {
        const std::uint64_t next_pos =
            session_.send_buffer().next_sequence_position();
        const std::uint64_t first_pos =
            next_pos - session_.send_buffer().sequence_span();
        if (first_pos > crypto_->consumed_sequence_end()) {
            observe_key_sequence_position(first_pos, now);
            if (crypto_->note_idle_sequence_skip(first_pos) != Error::none) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                note_group_prepared_end_locked(
                    ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT);
#endif
                notify_idle_expiry_locked(now);
                break_locked(0);
                return {};
            }
        }
    }
    if (session_.send_buffer().size() < send_size_before_drop) {
        sample_sender_buffer_statistics(now);
    }
    if (session_.send_buffer().sequence_span() < span_before_drop
        || session_.send_buffer().size() < send_size_before_drop) {
        send_ready_.notify_all();
        notify_readiness();
    }
    if (!flush_pending_datagrams(now)) {
        return {};
    }
    if (pending_datagram_size_ != 0U) {
        return pending_send_poll_result(now);
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (commit_ack_pending_ && now >= commit_ack_next_retry_us_) {
        const SequenceNumber current_rx =
            session_.receive_acknowledgement_sequence();
        if (current_rx.distance_from(listener_committed_floor_) > 0) {
            listener_committed_floor_ = current_rx;
        }
        ReliabilityActions commit_actions;
        commit_actions.push(session_.make_group_commit_acknowledgement(
            listener_committed_floor_, now));
        if (!send_actions(commit_actions, now)) {
            return {};
        }
        commit_ack_next_retry_us_ = now + 100'000U;
        if (pending_datagram_size_ != 0U) {
            return pending_send_poll_result(now);
        }
    }
#endif
    const auto pending_naks = session_.service_pending_naks(now);
    if (pending_naks.sender_loss_packets != 0U)
        statistics_.note_sender_loss(
            pending_naks.sender_loss_packets, pending_naks.sender_loss_bytes);
    if (!send_actions(pending_naks.actions, now))
        return {};
    if (!service_key_rotation(now)
        || !send_actions(session_.poll_timers(now), now)) {
        return {};
    }
    std::size_t pending_drop_requests_sent = 0;
    while (pending_datagram_size_ == 0U
        && pending_drop_requests_sent < maximum_send_batch
        && session_.has_pending_drop_requests()) {
        const auto pending = session_.take_pending_drop_requests();
        if (pending.size == 0U) {
            break;
        }
        if (!send_actions(pending, now)) {
            return {};
        }
        pending_drop_requests_sent += pending.size;
    }
    if (pending_datagram_size_ != 0U) {
        return pending_send_poll_result(now);
    }
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
    sample_receiver_buffer_statistics(now);
    (void)session_.poll_sender_retransmission_timeout(now);
    // Tail loss probe tick (sender_tail_probe = 1 only). A fired probe is
    // queued as an ordinary retransmission and leaves through the bounded
    // retransmission drain below.
    if (session_.poll_tail_probe(now)) {
        statistics_.note_tail_probe_sent();
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (session_.experimental_controller_error() != Error::none) {
        break_locked(0);
        return {};
    }
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    // A deferred original may earn credit when it is finally submitted. Drain
    // that transport work before ticking a provider that can queue more repair.
    if (experimental_filter_
        && experimental_filter_->poll_sender(
               session_.send_buffer().first_sequence(), now)
            != Error::none) {
        break_locked(0);
        return {};
    }
#endif
    if (!flush_group_budget_datagram(now))
        return {};
    if (pending_datagram_size_)
        return pending_send_poll_result(now);
    if (group_budget_pending_)
        return group_budget_poll_result(now_microseconds());
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
    // DATA found due below is staged and submitted together after the loop.
    // Every early return in the loop follows a broken connection, which
    // discards what is staged.
    struct SendStageScope {
        ConnectionRuntime& runtime;
        ~SendStageScope()
        {
            runtime.send_stage_open_ = false;
            if (runtime.send_stage_) {
                for (std::size_t staged = 0; staged < runtime.send_stage_->size;
                    ++staged) {
                    runtime.send_stage_->entries[staged].completion = {};
                }
                runtime.send_stage_->size = 0U;
            }
        }
    } send_stage_scope {*this};
    send_stage_open_ = true;
    const auto send_budget_left = [&]() noexcept {
        return send_budget_beyond_stage();
    };
#else
    const auto send_budget_left = [&]() noexcept {
        return *poll_send_budget_ != 0U;
    };
#endif
    for (std::size_t index = 0;
        index < maximum_send_batch && send_budget_left(); ++index) {
        const std::uint64_t packet_time = now_microseconds();
        if (crypto_ != nullptr && crypto_->enabled()) {
            if (!service_key_rotation(packet_time)) {
                return {};
            }
        }
        if (pending_datagram_size_ != 0U) {
            break;
        }
        const bool retransmission = retransmission_ready(packet_time);
        if (fec_control_ready() && !retransmission) {
            // ARQ-first FEC: a ready repair packet is withheld while two ARQ
            // rounds still fit the negotiated latency window. Withholding
            // costs no bandwidth, so it is decided before pacing.
            if (options_.fec_policy() == FecPolicy::arqfirst
                && parity::decide(parity::Mode::deadline_only,
                       session_.parity_inputs(packet_time),
                       session_.parity_constants())
                    == parity::Level::none) {
                consume_fec_control();
                statistics_.note_parity_withheld();
                continue;
            }
            const std::uint64_t live_rate =
                session_
                    .live_pacing_rate_bytes_per_second();
            const std::uint64_t file_rate =
                session_
                    .file_pacing_rate_bytes_per_second();
            if (live_rate != 0U) {
                pacer_.set_rate(live_rate);
                pacer_.clear_congestion_window();
            } else if (file_rate != 0U) {
                pacer_.set_rate(file_rate);
                pacer_.set_congestion_window(
                    session_.file_congestion_window_packets());
            }
            if (!pacer_.query(packet_time, 0U).ready) {
                break;
            }
            const auto control =
                fec_control_packet();
            if (!control.has_value()) {
                break_locked(0);
                return {};
            }
            if (!send_filter_control(packet_time)) {
                return {};
            }
            if (pending_datagram_size_ != 0U) {
                break;
            }
            continue;
        }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
        if (experimental_filter_ && !retransmission) {
            if (const auto repair = experimental_filter_->pending()) {
                pacer_.set_rate(session_.live_pacing_rate_bytes_per_second());
                if (!pacer_.query(packet_time, 0).ready)
                    break;
                if (!submit_datagram(*repair,
                        {.kind = DatagramKind::experimental_filter,
                            .payload_size =
                                repair->size() - packet_header_size},
                        packet_time))
                    return {};
                if (pending_datagram_size_ != 0)
                    break;
                continue;
            }
        }
#endif
        std::optional<OutboundPacket> candidate;
        if (crypto_ != nullptr && crypto_->enabled() && !retransmission) {
            candidate = session_.send_buffer().peek_new_packet();
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
            if (candidate
                && !note_ag1_sender_position_locked(
                    candidate->header.sequence, packet_time))
                break;
#endif
            if (candidate.has_value() && !candidate->canonical_group) {
                observe_key_sequence_position(
                    candidate->sequence_position, packet_time);
                // Refresh the hint before accounting for this candidate's
                // skipped positions; preparation may already announce a key.
                if (!service_key_rotation(packet_time)
                    || crypto_->prepare_data_packet(
                           candidate->sequence_position)
                        != Error::none
                    || crypto_->prepare_data_sequence(
                           candidate->header.sequence)
                        != Error::none
                    || !service_key_rotation(packet_time)) {
                    if (group_bound_peer_auth_) {
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
                        note_group_prepared_end_locked(
                            ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT);
#endif
                        notify_idle_expiry_locked(packet_time);
                    }
                    break_locked(0);
                    return {};
                }
            }
        }
        // New data needs the next key acknowledgement. A retransmission
        // already owns its original ciphertext and does not depend on it.
        if (crypto_ != nullptr && crypto_->enabled() && !retransmission
            && !crypto_->ready_to_send_data()
            && !(candidate && candidate->canonical_group)) {
            break;
        }
        if (!retransmission
            && group_data_egress_.mode == GroupDataEgress::Mode::suppress) {
            // No datagram leaves here, so neither pacing nor the flow
            // window applies: the original is on the multicast path and
            // the receiver may acknowledge it before this member would
            // have been allowed to send it.
            const auto packet = session_.next_unpaced_new_packet(packet_time);
            if (!packet.has_value()) {
                break;
            }
            if (!send_data(*packet, packet_time)) {
                return {};
            }
            continue;
        }
        if (!retransmission
            && session_.send_buffer().new_packet_flow_count()
                >= flow_window_packets_) {
            break;
        }
        const std::size_t new_packet_wire_overhead =
            crypto_ != nullptr && crypto_->authenticated_data_enabled()
            ? srt_gcm_authentication_tag_size
            : 0U;
        const auto packet = session_.next_paced_data_packet(pacer_, packet_time,
            new_packet_wire_overhead, true, retransmission);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
        if (session_.experimental_controller_error() != Error::none) {
            break_locked(0);
            return {};
        }
#endif
        if (!packet.has_value()) {
            break;
        }
        if (packet->header.retransmitted
            && unicast_repeat_scan_remaining_ != 0U)
            --unicast_repeat_scan_remaining_;
        if (!send_data(*packet, packet_time)) {
            return {};
        }
        if (pending_datagram_size_ != 0U || group_budget_pending_) {
            break;
        }
    }
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
    send_stage_open_ = false;
    if (!flush_send_stage()) {
        return {};
    }
#endif

    const std::uint64_t current = now_microseconds();
    if (group_budget_pending_)
        return group_budget_poll_result(current);
    if (pending_datagram_size_ != 0U) {
        return pending_send_poll_result(current);
    }
    const bool retransmission = retransmission_ready(current);
    const bool pending = session_.has_pending_send_work();
    std::size_t effective_window = flow_window_packets_;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (session_.experimental_window_packets() != 0)
        effective_window = std::min<std::size_t>(
            effective_window, session_.experimental_window_packets());
#endif
    if (session_.file_congestion_window_packets() != 0U) {
        effective_window = std::min<std::size_t>(
            effective_window, session_.file_congestion_window_packets());
    }
    const bool flow_blocked = !retransmission
        && session_.send_buffer().new_packet_flow_count() >= effective_window;
    bool filter_pending = fec_control_ready();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
    filter_pending = filter_pending
        || (experimental_filter_
            && experimental_filter_->pending().has_value());
#endif
    if (session_.has_pending_drop_requests()) {
        return {
            .immediate_work = true,
            .next_work_delay = std::nullopt,
        };
    }

    // A retransmission already owns its immutable wire ciphertext. New DATA,
    // however, must wait for the outstanding KMRSP. Treating that wait as
    // runnable work makes the channel spin and can starve the peer that must
    // produce the response, especially when another group member is behind a
    // black hole. Flow-window waits have the same inbound-event dependency.
    bool crypto_blocked = false;
    if (!retransmission && crypto_ != nullptr && crypto_->enabled()
        && !crypto_->ready_to_send_data()) {
        const auto next_new = session_.send_buffer().peek_new_packet();
        crypto_blocked = !(next_new && next_new->canonical_group);
    }
    statistics_.update_key_pause(current, crypto_blocked && pending);
    const bool paced_work =
        filter_pending || (pending && !flow_blocked && !crypto_blocked);
    auto retirement_deadline = session_.next_sender_retirement_deadline();
    const auto receive_gap_deadline =
        session_.next_sensor_receive_gap_deadline();
    if (receive_gap_deadline.has_value()
        && (!retirement_deadline.has_value()
            || *receive_gap_deadline < *retirement_deadline)) {
        retirement_deadline = receive_gap_deadline;
    }
    std::optional<std::chrono::microseconds> retirement_delay;
    if (retirement_deadline.has_value()) {
        if (*retirement_deadline <= current) {
            return {
                .immediate_work = true,
                .next_work_delay = std::nullopt,
            };
        }
        retirement_delay =
            std::chrono::microseconds {*retirement_deadline - current};
    }
    if (!filter_pending && !retransmission
        && session_.has_pending_retransmission()
        && (!session_.send_buffer().peek_new_packet().has_value()
            || flow_blocked || crypto_blocked)) {
        const auto candidate = session_.peek_retransmission_packet();
        if (candidate.has_value()) {
            std::optional<std::uint64_t> wait = 0;
#ifdef ENABLE_MAXREXMITBW
            wait = retransmission_budget_.delay(
                packet_header_size + candidate->payload.size(), current);
#endif
            if (unicast_repeat_wait_ && group_data_egress_.transmit && wait) {
                const auto shared =
                    group_data_egress_.transmit->unicast_repeat_delay(
                        unicast_repeat_wait_->second,
                        DispatchTransmitState::unicast_repeat_clock());
                wait = shared
                    ? std::optional<std::uint64_t> {std::max(*wait, *shared)}
                    : std::nullopt;
            }
            if (wait.has_value() && *wait != 0) {
                return {.next_work_delay = std::chrono::microseconds {*wait},
                    .next_work_deadline = now_function_ == nullptr
                        ? deadline_from_origin_microseconds(
                              origin_, current + *wait)
                        : deadline_after_relative_microseconds(
                              current, current + *wait)};
            }
            if (!wait.has_value())
                return {};
        }
    }
    if (!paced_work) {
        // Buffered DATA, receive delivery/drop work and pending key exchanges
        // retain the short polling path. Sensor retirement still bounds it.
        if (!session_.idle_for_receive_wait()
            || session_.next_receive_delivery_time().has_value()
            || (crypto_ != nullptr && !crypto_->pending_key_material().empty()
                && !key_exchange_deferred_locked())) {
            // A due tail loss probe bounds the wait like a retirement does.
            if (const auto probe_due = session_.next_tail_probe_due()) {
                const std::chrono::microseconds probe_delay {
                    *probe_due > current ? *probe_due - current : 0U};
                if (!retirement_delay.has_value()
                    || probe_delay < *retirement_delay) {
                    retirement_delay = probe_delay;
                }
            }
            return {.next_work_delay = retirement_delay,
                .quiet_receive_wait = quiet_receive_wait(current)};
        }
        const auto maximum = (std::numeric_limits<std::uint64_t>::max)();
        const auto timeout = last_peer_activity_microseconds_
            + std::min(peer_idle_expiry_microseconds() + 1U,
                maximum - last_peer_activity_microseconds_);
        auto deadline =
            std::min(timeout, session_.next_control_deadline(current));
        // Delivered sensor markers and pending DROPREQs can outlive all
        // payloads. Socket readiness alone must not postpone their deadlines.
        if (retirement_deadline.has_value()) {
            deadline = std::min(deadline, *retirement_deadline);
        }
        const auto remaining = deadline > current ? deadline - current : 0U;
        return {.next_work_delay =
                    std::chrono::microseconds {
                        std::min<std::uint64_t>(remaining, 1'000'000U)},
            .receive_wait_safe = true};
    }

    const PaceDecision pace = pacer_.query(current,
        filter_pending || retransmission
            ? 0U
            : session_.send_buffer().new_packet_flow_count());
    if (pace.ready || pace.next_ready_microseconds <= current) {
        return {
            .immediate_work = true,
            .next_work_delay = std::nullopt,
        };
    }
    // Bounded coalescing (issue 353): a Live pacing wait for new DATA may be
    // served late, so that one wake-up sends the packets that became due in
    // the meantime. The quantum also widens the pacer's schedule credit, so
    // it is set for Live pacing only and cleared otherwise. A retransmission
    // or a filter packet never waits longer than its slot, and the wait never
    // extends beyond the slot of the last packet that is waiting. Any earlier
    // wake still sends what is due by then.
    const bool live_paced = session_.live_pacing_rate_bytes_per_second() != 0U;
    pacer_.set_coalescing_quantum(
        live_paced ? pacing_coalesce_microseconds_ : 0U);
    const auto& send_buffer = session_.send_buffer();
    const std::size_t waiting_packets =
        send_buffer.size() > send_buffer.packets_in_flight()
        ? send_buffer.size() - send_buffer.packets_in_flight()
        : 0U;
    const std::uint64_t pace_ready = filter_pending || retransmission
        ? pace.next_ready_microseconds
        : std::max(pace.next_ready_microseconds,
              pacer_.coalesced_ready_microseconds(waiting_packets));
    const auto next_ready = retirement_deadline.has_value()
        ? std::min(pace_ready, *retirement_deadline)
        : pace_ready;
    return {
        .next_work_delay = std::chrono::microseconds {next_ready - current},
        .next_work_deadline = now_function_ == nullptr
            ? deadline_from_origin_microseconds(origin_, next_ready)
            : deadline_after_relative_microseconds(current, next_ready),
    };
}

void ConnectionRuntime::note_not_ready(int events) noexcept
{
    readiness_source_->note_not_ready(events);
    // Group send readiness is assembled from member send capacity. Preserve
    // a member's low epoch on the source watched by group subscriptions too.
    // Group IN epochs belong to its own logical receive cursor instead.
    if (group_readiness_source_ != nullptr && (events & SRT_EPOLL_OUT) != 0) {
        group_readiness_source_->note_not_ready(SRT_EPOLL_OUT);
    }
}

void ConnectionRuntime::notify_readiness() noexcept
{
    // A member's readiness is the group's readiness; a shared group clock
    // can also move another member's delivery deadline, which group watches
    // re-evaluate through the group source. Watches on the other member
    // sockets themselves are refreshed by those members' own events.
    ReadinessSignal::notify(*readiness_source_, group_readiness_source_.get());
}

void ConnectionRuntime::apply_options(
    const SocketOptions& options) noexcept
{
    std::unique_lock lock(mutex_);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_service_)
        hybrid_service_->close(hybrid::NativeService::Failure::options);
#endif
    if (group_send_state_)
        group_send_state_->binding.reset();
    options_ = options;
#ifdef ENABLE_MAXREXMITBW
    const auto limit =
        options
            .get(
                SocketOption::maximum_retransmission_bandwidth_bytes_per_second)
            .value;
    const bool limit_changed = retransmission_budget_.limit() != limit;
    retransmission_budget_.configure(limit, now_microseconds());
#endif
    (void)session_.apply_dynamic_options(options_);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (session_.experimental_controller_error() != Error::none)
        break_locked(0);
#endif
    statistics_.update_reorder_state(
        session_.reorder_distance_packets(),
        session_.reorder_tolerance_packets());
    notify_readiness();
#if defined(ENABLE_MAXREXMITBW)                                                \
    || defined(ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS)
    bool wake_sender = false;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    wake_sender =
        is_experimental_congestion_controller(options_.congestion_controller());
#endif
#ifdef ENABLE_MAXREXMITBW
    wake_sender = wake_sender || limit_changed;
#endif
    lock.unlock();
    if (wake_sender)
        notify_channel_send_work();
#endif
}

void ConnectionRuntime::notify_idle_expiry_locked(std::uint64_t now) noexcept
{
    // The local receive deadline can expire while our DATA still keeps the
    // peer alive. Notify it once before becoming terminal. This bypasses
    // obsolete queued DATA and never retries, allocates or extends the idle
    // deadline; a lost or blocked SHUTDOWN cannot delay failure publication.
    const auto channel = channel_.lock();
    if (channel == nullptr) {
        return;
    }
    std::array<std::byte, packet_header_size + 4U> datagram {};
    const auto encoded =
        encode_reliability_action({.kind = ReliabilityActionKind::shutdown}, {},
            PacketTimestamp {static_cast<std::uint32_t>(now)}, peer_socket_id_,
            datagram);
    if (!encoded) {
        return;
    }
    // Null outside a poll: disconnect_peer() sends from the caller's thread.
    // This notice bypasses the budget; an exhausted one must stay at zero.
    if (poll_send_budget_ != nullptr && *poll_send_budget_ != 0U)
        --*poll_send_budget_;
    std::span<const std::byte> bytes =
        std::span {datagram}.first(encoded.bytes_written);
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    // Kept uninitialized unless seal_control() writes [0, written).
    std::array<std::byte, DatagramEnvelope::maximum_size> protected_control;
    if (acp1_controls_active()) {
        std::size_t written = 0;
        if (crypto_ == nullptr || crypto_->session_authentication() == nullptr
            || crypto_->session_authentication()->seal_control(
                   bytes, protected_control, written)
                != Error::none)
            return;
        bytes = std::span {protected_control}.first(written);
    }
#endif
    const auto sent = channel->send_datagram(bytes, peer_);
    if (sent && sent.bytes_transferred == bytes.size()) {
        (void)complete_datagram(bytes,
            {.kind = DatagramKind::control, .control = ControlType::shutdown},
            now);
    }
}

#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
bool ConnectionRuntime::note_ag1_authenticated_position_locked(
    SequenceNumber sequence) noexcept
{
    if (!live_ag1_ || !live_ag1_->member)
        return true;
    // Called only for DATA that AES-GCM authenticated.
    const auto limits = ag1::key_lifetime_limits();
    const auto position =
        ag1::key_lifetime_position(sequence.value(), ag1_receive_base_);
    bool beyond = position > limits.positions;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire)
        == ag1_r6::KeyLifetimeMutant::receiver_accepts_beyond_limit)
        beyond = false;
#endif
    if (beyond) {
        // Never deliver a position beyond the limit.
        ag1_limit_exceeded_ = true;
        notify_idle_expiry_locked(now_microseconds());
        break_locked(0);
        return false;
    }
    if (position > ag1_highest_position_) {
        ag1_highest_position_ = position;
        if (live_ag1_->end)
            live_ag1_->end->position.store(position, std::memory_order_release);
    }
    // The receive end starts in note_ag1_received_position_locked, once the
    // receive window has taken this packet. Authentication alone is not
    // enough: DATA beyond the window is not stored, and an empty buffer
    // would then end the member while the tail is still in flight.
    return true;
}

void ConnectionRuntime::note_ag1_received_position_locked(
    SequenceNumber sequence, bool within_window, std::uint64_t now) noexcept
{
    if (!within_window || !live_ag1_ || !live_ag1_->member)
        return;
    const auto position =
        ag1::key_lifetime_position(sequence.value(), ag1_receive_base_);
    if (position >= ag1::key_lifetime_limits().positions) {
        // The last position is in the buffer, or already released through
        // the group. The member ends once its buffer has released
        // everything up to it, without waiting for SHUTDOWN.
        begin_ag1_receive_end_locked(now);
    }
}

void ConnectionRuntime::note_ag1_terminal_locked(bool by_peer_shutdown) noexcept
{
    if (!live_ag1_ || !live_ag1_->end)
        return;
    const auto limits = ag1::key_lifetime_limits();
    std::int32_t reason = ROBOTWEAX_SRT_PRIVATE_AG1_END_ORDINARY;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    const auto mutant =
        ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire);
#endif
    if (live_ag1_->member) {
        // Receiver: the reason rests on its own authenticated count, never
        // on the unauthenticated SHUTDOWN.
        bool reached =
            ag1_highest_position_ >= limits.positions - limits.window;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (mutant == ag1_r6::KeyLifetimeMutant::receiver_reason_from_shutdown)
            reached = by_peer_shutdown || ag1_peer_shutdown_seen_;
        else if (mutant == ag1_r6::KeyLifetimeMutant::receiver_ignores_window)
            reached = true;
#endif
        if (ag1_limit_exceeded_)
            reason = ROBOTWEAX_SRT_PRIVATE_AG1_END_LIMIT_EXCEEDED;
        else if (reached)
            reason = ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
    } else if (ag1_send_ended_) {
        reason = ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME;
    }
    (void)by_peer_shutdown;
    std::int32_t expected = ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE;
    bool first = live_ag1_->end->reason.compare_exchange_strong(
        expected, reason, std::memory_order_acq_rel);
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    if (mutant == ag1_r6::KeyLifetimeMutant::reason_overwritten) {
        live_ag1_->end->reason.store(reason, std::memory_order_release);
        first = true;
    } else if (mutant == ag1_r6::KeyLifetimeMutant::event_on_every_transition) {
        first = true;
    }
#endif
    if (first)
        ag1_end_pending_.store(true, std::memory_order_release);
}

bool ConnectionRuntime::ag1_enforces_send_limit() const noexcept
{
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    return ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire)
        != ag1_r6::KeyLifetimeMutant::sender_ignores_limit
        && !ag1_r6::key_lifetime_test_sender_overrun.load(
            std::memory_order_acquire);
#else
    return true;
#endif
}

bool ConnectionRuntime::note_ag1_sender_position_locked(
    SequenceNumber sequence, std::uint64_t now) noexcept
{
    if (!live_ag1_ || live_ag1_->member)
        return true;
    const auto position =
        ag1::key_lifetime_position(sequence.value(), ag1_send_base_);
    const auto limit = ag1::key_lifetime_limits().positions;
    if (ag1_enforces_send_limit()) {
        if (position >= limit)
            begin_ag1_send_end_locked(now);
        if (position > limit)
            return false;
    }
    if (position > ag1_sent_position_) {
        ag1_sent_position_ = position;
        if (live_ag1_->end)
            live_ag1_->end->position.store(position, std::memory_order_release);
    }
    return true;
}

void ConnectionRuntime::begin_ag1_send_end_locked(std::uint64_t now) noexcept
{
    if (ag1_send_ended_)
        return;
    ag1_send_ended_ = true;
    const auto limits = ag1::key_lifetime_limits();
    // D: the peer latency plus the fixed margin.
    ag1_drain_deadline_microseconds_ = now
        + static_cast<std::uint64_t>(
              session_.live_options().peer_receive_delay_milliseconds)
            * 1'000U
        + static_cast<std::uint64_t>(limits.drain_margin.count());
    send_ready_.notify_all();
    notify_readiness();
}

void ConnectionRuntime::begin_ag1_receive_end_locked(std::uint64_t now) noexcept
{
    if (ag1_receive_end_since_microseconds_)
        return;
    ag1_receive_end_since_microseconds_ = now;
    ag1_receive_wait_base_microseconds_ = now;
    const auto first_delivery = session_.next_receive_delivery_time();
    ag1_receive_cap_base_microseconds_ =
        first_delivery ? std::max(now, *first_delivery) : now;
    ag1_receive_last_occupied_ = session_.receive_buffer().occupied();
    notify_readiness();
}

bool ConnectionRuntime::ag1_receive_timer_mutant() const noexcept
{
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
    const auto mutant =
        ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire);
    return mutant == ag1_r6::KeyLifetimeMutant::receiver_waits_peer_latency
        || mutant == ag1_r6::KeyLifetimeMutant::receiver_timer_only;
#else
    return false;
#endif
}

void ConnectionRuntime::service_ag1_key_lifetime_locked(
    RuntimePollResult& result) noexcept
{
    if (!live_ag1_ || locally_closed_ || peer_closed_ || broken_)
        return;
    const std::uint64_t now = now_microseconds();
    if (live_ag1_->member && !ag1_receive_end_since_microseconds_) {
        const auto limit = ag1::key_lifetime_limits().positions;
        const auto final_sequence = SequenceNumber {ag1_receive_base_}.advanced(
            static_cast<std::uint32_t>(limit - 1U));
        // A drop or group read can release an authenticated final position
        // that initially lay outside this member's receive window.
        if (ag1_highest_position_ >= limit
            && session_.receive_buffer().first_stored_sequence().distance_from(
                   final_sequence)
                > 0) {
            begin_ag1_receive_end_locked(now);
        }
    }
    std::optional<std::uint64_t> deadline;
    bool due = false;
    if (ag1_send_ended_) {
        deadline = ag1_drain_deadline_microseconds_;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire)
            == ag1_r6::KeyLifetimeMutant::drain_without_deadline)
            deadline.reset();
#endif
        // Done early once everything up to the limit is acknowledged.
        due = session_.send_buffer().size() == 0U
            || (deadline && now >= *deadline);
    } else if (ag1_receive_end_since_microseconds_) {
        const auto limits = ag1::key_lifetime_limits();
        const auto& options = session_.live_options();
        const auto margin =
            static_cast<std::uint64_t>(limits.drain_margin.count());
        const auto own_delay =
            static_cast<std::uint64_t>(options.receive_delay_milliseconds)
            * 1'000U;
        bool timer_only = false;
        std::uint64_t timer_delay = own_delay;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        const auto mutant =
            ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire);
        if (mutant == ag1_r6::KeyLifetimeMutant::receiver_waits_peer_latency) {
            timer_only = true;
            timer_delay = static_cast<std::uint64_t>(
                              options.peer_receive_delay_milliseconds)
                * 1'000U;
        } else if (mutant == ag1_r6::KeyLifetimeMutant::receiver_timer_only) {
            timer_only = true;
        }
#endif
        const auto occupied = session_.receive_buffer().occupied();
        bool end_on_empty = occupied == 0U;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (mutant
            == ag1_r6::KeyLifetimeMutant::receiver_two_member_ignores_release)
            end_on_empty = false;
#endif
        if (timer_only) {
            deadline =
                *ag1_receive_end_since_microseconds_ + timer_delay + margin;
            due = now >= *deadline;
        } else if (end_on_empty) {
            // Everything up to the last position has left the buffer: read
            // through the group, or dropped as too late.
            due = true;
        } else {
            // Upper bound only. It runs on the delivery clock: it starts
            // when the buffered data is due, and again whenever the reader
            // takes something, so a later delivery clock or a slow start
            // cannot end the member before its data was released.
            if (occupied != ag1_receive_last_occupied_) {
                ag1_receive_last_occupied_ = occupied;
                ag1_receive_wait_base_microseconds_ =
                    std::max(ag1_receive_wait_base_microseconds_, now);
            }
            if (const auto next = session_.next_receive_delivery_time();
                next && *next > ag1_receive_wait_base_microseconds_)
                ag1_receive_wait_base_microseconds_ = *next;
            deadline = ag1_receive_wait_base_microseconds_ + own_delay + margin;
            bool apply_cap = true;
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
            if (mutant == ag1_r6::KeyLifetimeMutant::receiver_no_cap)
                apply_cap = false;
#endif
            if (apply_cap) {
                const auto cap = ag1_receive_cap_base_microseconds_
                    + 2U * (own_delay + margin);
                deadline = std::min(*deadline, cap);
            }
            due = now >= *deadline;
            // Follow the reader closely: the end is due as soon as it has
            // taken the last buffered message.
            if (!due)
                deadline = std::min<std::uint64_t>(*deadline, now + 5'000U);
        }
    }
    if (due) {
        // One SHUTDOWN, never retried, unless the peer already sent its own.
        if (!ag1_peer_shutdown_seen_)
            notify_idle_expiry_locked(now);
        else
            peer_closed_ = true;
        break_locked(0);
        result = {};
        return;
    }
    if (deadline) {
        const auto delay = std::chrono::microseconds {
            std::min<std::uint64_t>(*deadline - now, 1'000'000U)};
        if (!result.next_work_delay || delay < *result.next_work_delay) {
            result.next_work_delay = delay;
            result.next_work_deadline.reset();
        }
    }
}

void ConnectionRuntime::flush_ag1_end() noexcept
{
    if (!live_ag1_ || !live_ag1_->end
        || !ag1_end_pending_.exchange(false, std::memory_order_acq_rel))
        return;
    // mutex_ is released here. The member takes only its own leaf and the
    // "ended" queue takes no lock.
    if (live_ag1_->member) {
        (void)live_ag1_->member->end(
            live_ag1_->end->reason.load(std::memory_order_acquire),
            live_ag1_->end->position.load(std::memory_order_acquire));
#ifdef ROBOTWEAX_SRT_AG1_R6_FIXTURES
        if (ag1_r6::key_lifetime_mutant.load(std::memory_order_acquire)
            == ag1_r6::KeyLifetimeMutant::end_closes_group)
            GroupRegistry::instance().close(
                live_ag1_->member->reservation().listener_group_socket);
#endif
    }
}
#endif

#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
void ConnectionRuntime::notify_group_bound_committed(
    SequenceNumber committed_floor) noexcept
{
    {
        std::lock_guard lock(mutex_);
        if (locally_closed_ || peer_closed_ || broken_
            || !group_bound_peer_auth_ || group_bound_caller_) {
            return;
        }
        apply_group_bound_commit_locked(committed_floor, now_microseconds());
    }
    notify_channel_send_work();
    notify_readiness();
}

bool ConnectionRuntime::commit_ack_pending() const noexcept
{
    std::lock_guard lock(mutex_);
    return commit_ack_pending_;
}

void ConnectionRuntime::apply_group_bound_commit_locked(
    SequenceNumber committed_floor, std::uint64_t now) noexcept
{
    if (listener_committed_) {
        return;
    }
    listener_committed_ = true;
    listener_committed_floor_ = committed_floor;
    last_peer_activity_microseconds_ =
        std::max(last_peer_activity_microseconds_, now);
    ReliabilityActions actions;
    const auto commit_action =
        session_.make_group_commit_acknowledgement(committed_floor, now);
    commit_ack_pending_ = true;
    commit_ack_first_number_ =
        commit_action.acknowledgement.acknowledgement_number;
    commit_ack_last_number_ = commit_ack_first_number_;
    commit_ack_next_retry_us_ = now + 100'000U;
    actions.push(commit_action);
    (void)send_actions(actions, now);
}

void ConnectionRuntime::note_group_prepared_end_locked(
    std::int32_t reason) noexcept
{
    if (prepared_group_member_ == nullptr
        || reason == ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE) {
        return;
    }
    std::int32_t expected = ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE;
    if (group_end_reason_.compare_exchange_strong(
            expected, reason, std::memory_order_acq_rel)) {
        group_end_pending_.store(true, std::memory_order_release);
    }
}

void ConnectionRuntime::flush_group_prepared_end() noexcept
{
    if (prepared_group_member_ == nullptr
        || !group_end_pending_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    const auto reason = group_end_reason_.load(std::memory_order_acquire);
    if (reason != ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE) {
        (void)prepared_group_member_->end(reason);
    }
}
#endif

void ConnectionRuntime::break_locked(int system_error) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    note_ag1_terminal_locked(false);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    if (prepared_group_member_ != nullptr) {
        const auto reason =
            (crypto_ != nullptr && crypto_->receive_key_exhausted())
            ? ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT
            : ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY;
        note_group_prepared_end_locked(reason);
    }
#endif
    const std::uint64_t now = now_microseconds();
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
    statistics_.update_send_duration(now, false);
    terminate_standby_rtt();
    broken_ = true;
    if (break_callback_)
        std::exchange(break_callback_, {})->notify();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_service_)
        hybrid_service_->close(hybrid::NativeService::Failure::lifetime);
#endif
    if (group_send_state_)
        group_send_state_->binding.reset();
    pending_datagram_head_.reset();
    pending_datagram_tail_ = nullptr;
    pending_datagram_size_ = 0U;
    group_budget_pending_.reset();
    next_datagram_retry_microseconds_ = 0U;
    transient_send_failure_since_.reset();
    transient_send_system_error_ = 0;
    system_error_ = system_error;
    receive_ready_.notify_all();
    send_ready_.notify_all();
    notify_readiness();
}

void ConnectionRuntime::notify_channel_send_work() noexcept
{
    if (const auto channel = channel_.lock(); channel != nullptr) {
        channel->notify_send_work();
    }
}

void ConnectionRuntime::notify_channel_receive_release() noexcept
{
    if (const auto channel = channel_.lock(); channel != nullptr) {
        channel->notify_receive_release();
    }
}

void ConnectionRuntime::arm_break_callback(
    std::shared_ptr<ConnectionBreakCallback> callback) noexcept
{
    std::lock_guard lock(mutex_);
    if (broken_)
        callback->notify();
    else
        break_callback_ = std::move(callback);
}

void ConnectionRuntime::replace_break_callback(
    std::shared_ptr<ConnectionBreakCallback> callback) noexcept
{
    std::lock_guard lock(mutex_);
    if (!broken_)
        break_callback_ = std::move(callback);
}

void ConnectionRuntime::mark_broken(int system_error) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    Ag1EndFlush ag1_end_flush {*this};
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
    std::lock_guard lock(mutex_);
    break_locked(system_error);
}

void ConnectionRuntime::disconnect_peer() noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    Ag1EndFlush ag1_end_flush {*this};
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
    std::lock_guard lock(mutex_);
    if (locally_closed_ || peer_closed_ || broken_)
        return;
    notify_idle_expiry_locked(now_microseconds());
    break_locked(0);
}

bool ConnectionRuntime::report_peer_error(
    std::int32_t error_code) noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    Ag1EndFlush ag1_end_flush {*this};
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
    std::unique_lock lock(mutex_);
    if (locally_closed_ || peer_closed_ || broken_) {
        return false;
    }
    const bool accepted =
        send_peer_error_locked(error_code, now_microseconds());
    const bool deferred = pending_datagram_size_ != 0U;
    lock.unlock();
    if (deferred) {
        notify_channel_send_work();
    }
    return accepted;
}

void ConnectionRuntime::close() noexcept
{
    if (begin_close()) {
        finish_close();
    }
}

bool ConnectionRuntime::begin_close() noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    Ag1EndFlush ag1_end_flush {*this};
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    GroupEndFlush group_end_flush {*this};
#endif
    std::lock_guard lock(mutex_);
    if (locally_closed_) {
        return false;
    }
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    note_ag1_terminal_locked(false);
#endif
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
    note_group_prepared_end_locked(ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY);
#endif
    locally_closed_ = true;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL
    if (hybrid_service_)
        hybrid_service_->close(hybrid::NativeService::Failure::lifetime);
#endif
    if (group_send_state_)
        group_send_state_->binding.reset();
    multicast_ingress_binding_.reset();
    terminate_standby_rtt();
    receive_ready_.notify_all();
    send_ready_.notify_all();
    notify_readiness();
    return true;
}

void close_connection_runtime(const std::shared_ptr<ConnectionRuntime>& runtime,
    std::shared_ptr<RuntimeWorkExecutor> executor,
    RetiredGroupMemberStatistics retirement) noexcept
{
    if (runtime == nullptr)
        return;
    // Register before begin_close: finish_close may already be running on a
    // different worker, or the runtime may have been closed independently.
    PacketByteCounter completed_total;
    bool already_completed = false;
    if (retirement.group != SRT_INVALID_SOCK) {
        std::lock_guard lock(runtime->mutex_);
        already_completed = runtime->close_completed_;
        if (already_completed)
            completed_total =
                runtime->statistics_
                    .snapshot(runtime->now_microseconds(), {}, false)
                    .total.sent_retransmitted;
        else
            runtime->retired_group_statistics_ = retirement;
    }
    if (already_completed)
        GroupRegistry::instance().note_retired_member_retransmitted(
            retirement, completed_total);
    if (!runtime->begin_close()) {
        return;
    }
    if (RuntimeScheduler::on_worker_thread()) {
        struct CloseTask {
            std::shared_ptr<ConnectionRuntime> runtime;
            std::shared_ptr<DatagramChannel> channel;
        };
        try {
            auto task = std::make_shared<CloseTask>(CloseTask {
                .runtime = runtime,
                .channel = runtime->channel_.lock(),
            });
            if (executor == nullptr) {
                executor = existing_runtime_work_executor();
            }
            if (executor != nullptr
                && executor->submit({
                       .function =
                           [](void* context) noexcept {
                               static_cast<CloseTask*>(context)
                                   ->runtime->finish_close();
                           },
                       .context = std::move(task),
                   })
                    == RuntimeWorkExecutor::SubmitStatus::accepted) {
                return;
            }
        } catch (...) {
            // Allocation/thread/queue failure cannot strand a closed runtime.
        }
    }
    runtime->finish_close();
}

void ConnectionRuntime::finish_close() noexcept
{
    std::unique_lock lock(mutex_);
    // Executor rejection can leave close on the scheduler shard. Send the
    // close controls once there so other runtimes can keep making progress.
    const bool retry = !RuntimeScheduler::on_worker_thread();
    const std::uint64_t now = now_microseconds();
    if (!peer_closed_ && !broken_) {
        // Keep a queued cumulative ACK for flush_acknowledgement() to
        // supersede. DATA and other controls must not delay it or SHUTDOWN.
        while (pending_datagram_head_
            && (pending_datagram_head_->completion.kind != DatagramKind::control
                || pending_datagram_head_->completion.control
                    != ControlType::acknowledgement)) {
            auto discarded = std::move(pending_datagram_head_);
            pending_datagram_head_ = std::move(discarded->next);
        }
        const bool queued_ack = pending_datagram_head_ != nullptr;
        if (queued_ack)
            pending_datagram_head_->next.reset();
        pending_datagram_tail_ = pending_datagram_head_.get();
        pending_datagram_size_ = queued_ack ? 1U : 0U;
        next_datagram_retry_microseconds_ = 0U;
        transient_send_failure_since_.reset();
        transient_send_system_error_ = 0;

        // A final cumulative ACK must reach UDP before shutdown. Retry local
        // backpressure against a real deadline, even with a frozen protocol
        // clock. Make one immediate attempt before sleeping.
        const auto drain = [&]() {
            const auto deadline = Clock::now() + std::chrono::milliseconds {10};
            do {
                next_datagram_retry_microseconds_ = 0U;
                if (!flush_pending_datagrams(now_microseconds()))
                    return false;
                if (pending_datagram_size_ == 0U)
                    return true;
                if (!retry || Clock::now() >= deadline)
                    return false;
                lock.unlock();
                if (close_retry_hook_for_testing_ != nullptr) {
                    close_retry_hook_for_testing_(
                        close_retry_context_for_testing_);
                }
                std::this_thread::sleep_for(std::chrono::milliseconds {1});
                lock.lock();
            } while (Clock::now() < deadline);
            return false;
        };
        const auto final_ack = session_.flush_acknowledgement(now);
        if (send_actions(final_ack, now)
            && (pending_datagram_size_ == 0U
                || ((queued_ack || retry) && drain()))
            && !broken_) {
            // SHUTDOWN goes straight to the socket, with its own retry budget.
            ReliabilityActions shutdown;
            shutdown.push({.kind = ReliabilityActionKind::shutdown});
            if (send_actions(shutdown, now_microseconds())
                && pending_datagram_size_ != 0U && retry)
                (void)drain();
        }
    }
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
    statistics_.update_send_duration(now, false);
    pending_datagram_head_.reset();
    pending_datagram_tail_ = nullptr;
    pending_datagram_size_ = 0U;
    next_datagram_retry_microseconds_ = 0U;
    transient_send_failure_since_.reset();
    transient_send_system_error_ = 0;
    close_completed_ = true;
    group_budget_pending_.reset();
    auto retirement = std::exchange(retired_group_statistics_, {});
    PacketByteCounter total;
    if (retirement.group != SRT_INVALID_SOCK)
        total = statistics_.snapshot(now_microseconds(), {}, false)
                    .total.sent_retransmitted;
    receive_ready_.notify_all();
    send_ready_.notify_all();
    notify_readiness();
    lock.unlock();
    // No group lock is nested with the runtime mutex. Closing has already
    // dropped any queued DATA and finished sending its final controls.
    if (retirement.group != SRT_INVALID_SOCK)
        GroupRegistry::instance().note_retired_member_retransmitted(
            retirement, total);
}

bool ConnectionRuntime::closed() const noexcept
{
    std::lock_guard lock(mutex_);
    return locally_closed_;
}

bool ConnectionRuntime::broken() const noexcept
{
    std::lock_guard lock(mutex_);
    return broken_;
}

bool ConnectionRuntime::peer_closed() const noexcept
{
    std::lock_guard lock(mutex_);
    return peer_closed_;
}

bool ConnectionRuntime::terminal() const noexcept
{
    std::lock_guard lock(mutex_);
    return broken_ || peer_closed_;
}

std::optional<ConnectionRuntime::Clock::time_point>
ConnectionRuntime::idle_retirement_deadline() const noexcept
{
    std::lock_guard lock(mutex_);
    return idle_retirement_deadline_;
}

void ConnectionRuntime::record_oversize_send_drop(
    std::size_t bytes, int system_error) noexcept
{
    std::lock_guard lock(pmtu_mutex_);
    ++pmtu_stats_.oversize_send_drops;
    pmtu_stats_.last_refused_bytes =
        static_cast<std::uint32_t>(std::min<std::size_t>(bytes, UINT32_MAX));
    pmtu_stats_.last_system_error =
        system_error > 0 ? static_cast<std::uint32_t>(system_error) : 0U;
}

ROBOTWEAX_SRT_PMTU_STATS_V1 ConnectionRuntime::pmtu_statistics() const noexcept
{
    std::lock_guard lock(pmtu_mutex_);
    return pmtu_stats_;
}

ROBOTWEAX_SRT_NPD_STATS_V1 ConnectionRuntime::npd_statistics() const noexcept
{
    std::lock_guard lock(mutex_);
    return {.abi_version = 1,
        .active = npd_enabled_ ? 1U : 0U,
        .deleted_units = session_.npd_deleted_units(),
        .restored_units = npd_restored_units_,
        .malformed_payloads = npd_malformed_payloads_};
}

bool ConnectionRuntime::has_received_data() const noexcept
{
    std::lock_guard lock(mutex_);
    return received_data_;
}

bool ConnectionRuntime::readable() noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_) {
        return false;
    }
    const std::uint64_t now = now_microseconds();
    if (!service_receiver_tlpktdrop_locked(now)) {
        return true;
    }
    if (session_.data_ready_at(now)) {
        return true;
    }
    // Report end-of-stream only after buffered data has passed its TSBPD
    // gate, using the delivery unit of the selected API.
    const bool buffered_head = options_.message_api()
        ? session_.receive_buffer().has_complete_message()
        : session_.receive_buffer().has_stream_data();
    return peer_closed_ && !buffered_head
        && !session_.next_receive_delivery_time().has_value();
}

std::optional<ConnectionRuntime::Clock::time_point>
ConnectionRuntime::next_readable_deadline() noexcept
{
    std::lock_guard lock(mutex_);
    if (locally_closed_) {
        return std::nullopt;
    }
    const std::uint64_t now = now_microseconds();
    if (session_.data_ready_at(now)) {
        return Clock::now();
    }
    return next_receive_wakeup_locked(now);
}

SocketReadinessSnapshot ConnectionRuntime::readiness_snapshot(
    bool socket_broken) noexcept
{
    std::lock_guard lock(mutex_);
    SocketReadinessSnapshot readiness {};
    readiness.exists = true;
    // Fatal failures need no receive servicing. SHUTDOWN retains its tail
    // until delivery/drain, using one state observation under this lock.
    if ((socket_broken || broken_) && !peer_closed_) {
        readiness.events = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
        return readiness;
    }
    const auto now = now_microseconds();
    if (!locally_closed_ && !service_receiver_tlpktdrop_locked(now)
        && !peer_closed_) {
        readiness.events = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
        return readiness;
    }
    const bool data_ready = !locally_closed_ && session_.data_ready_at(now);
    const auto wakeup = (locally_closed_ || data_ready)
        ? std::nullopt
        : next_receive_wakeup_locked(now);
    if ((socket_broken || broken_) && peer_closed_) {
        if (data_ready) {
            readiness.events = SRT_EPOLL_IN;
        } else if (wakeup.has_value()) {
            readiness.read_wakeup = wakeup;
        } else {
            readiness.events = SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
        }
        return readiness;
    }
    if (data_ready) {
        readiness.events = SRT_EPOLL_IN;
    } else {
        readiness.read_wakeup = wakeup;
    }
    if (writable_locked()) {
        readiness.events |= SRT_EPOLL_OUT;
    }
    return readiness;
}

bool ConnectionRuntime::writable() const noexcept
{
    std::lock_guard lock(mutex_);
    return writable_locked();
}

bool ConnectionRuntime::writable_locked() const noexcept
{
#ifdef ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
    if (live_ag1_ && (live_ag1_->member || ag1_send_ended_))
        return false;
#endif
    return !locally_closed_ && !peer_closed_ && !broken_ && !group_send_state_
        && (peer_error_pending_ || session_.send_buffer().available() != 0U);
}

std::size_t ConnectionRuntime::retained_payload_capacity() const noexcept
{
    std::lock_guard lock(mutex_);
    const auto packets = session_.send_buffer().capacity()
        + session_.receive_buffer().capacity();
    if (packets
        > std::numeric_limits<std::size_t>::max() / maximum_data_payload_size)
        return std::numeric_limits<std::size_t>::max();
    return packets * maximum_data_payload_size;
}

bool ConnectionRuntime::send_drain_complete_locked() const noexcept
{
    return session_.send_buffer().size() == 0U && pending_datagram_size_ == 0U
        && !group_budget_pending_;
}

bool ConnectionRuntime::wait_for_send_drain(
    std::chrono::milliseconds timeout) noexcept
{
    std::unique_lock lock(mutex_);
    const auto complete = [this] {
        return send_drain_complete_locked() || locally_closed_ || peer_closed_
            || broken_;
    };
    if (!complete() && timeout.count() > 0) {
        (void)send_ready_.wait_for(lock, timeout, complete);
    }
    return send_drain_complete_locked();
}

bool ConnectionRuntime::linger_drain_ready_locked(
    Clock::time_point now) const noexcept
{
    return locally_closed_ || peer_closed_ || broken_
        || (send_drain_complete_locked()
            && (!linger_playout_deadline_ || now >= *linger_playout_deadline_));
}

bool ConnectionRuntime::linger_drain_ready(Clock::time_point now) const noexcept
{
    std::lock_guard lock(mutex_);
    return linger_drain_ready_locked(now);
}

bool ConnectionRuntime::wait_for_linger_drain(
    std::chrono::milliseconds timeout) noexcept
{
    std::unique_lock lock(mutex_);
    const auto overall_deadline = Clock::now() + timeout;
    for (;;) {
        const auto now = Clock::now();
        if (linger_drain_ready_locked(now))
            return true;
        if (now >= overall_deadline)
            return false;
        const auto wake =
            send_drain_complete_locked() && linger_playout_deadline_
            ? std::min(overall_deadline, *linger_playout_deadline_)
            : overall_deadline;
        // A send already inside the runtime can refill the buffer or submit
        // later DATA while this wait releases the mutex.
        send_ready_.wait_until(lock, wake);
    }
}

CryptoState ConnectionRuntime::sender_crypto_state() const noexcept
{
    std::lock_guard lock(mutex_);
    return crypto_ == nullptr
        ? CryptoState::unsecured
        : crypto_->sender_state();
}

CryptoState ConnectionRuntime::receiver_crypto_state() const noexcept
{
    std::lock_guard lock(mutex_);
    if (crypto_ == nullptr) {
        return receiver_key_state_;
    }
    // A session kept for optional encryption may never have attempted the
    // peer's key material (e.g. a key-length mismatch); report the state
    // recorded during setup then.
    const CryptoState state = crypto_->receiver_state();
    return state == CryptoState::unsecured ? receiver_key_state_ : state;
}

std::size_t ConnectionRuntime::crypto_key_length() const noexcept
{
    std::lock_guard lock(mutex_);
    if (crypto_ == nullptr || !crypto_->enabled()) {
        return 0U;
    }
    return crypto_->key_length();
}

#ifdef ENABLE_AEAD_API_PREVIEW
CryptoMode ConnectionRuntime::crypto_mode() const noexcept
{
    std::lock_guard lock(mutex_);
    // An established connection reports the suite actually protecting DATA.
    // Without encryption in both directions (no passphrase, or a peer that
    // cannot decrypt under optional encryption) it reports AUTO (0), never the
    // configured 1 or 2: applications check for 2 after connecting to confirm
    // authenticated encryption.
    if (crypto_ == nullptr || !crypto_->enabled()
        || crypto_->sending_without_peer_key()) {
        return CryptoMode::automatic;
    }
    return crypto_->effective_mode();
}
#endif

RuntimeStatisticsSnapshot ConnectionRuntime::statistics(
    bool clear_interval, bool instantaneous) noexcept
{
    std::lock_guard lock(mutex_);
    const std::uint64_t now = now_microseconds();
    statistics_.update_send_duration(
        now, session_.send_buffer().size() != 0U);
    sample_sender_buffer_statistics(now);
    sample_receiver_buffer_statistics(now);
    statistics_.update_reorder_state(
        session_.reorder_distance_packets(),
        session_.reorder_tolerance_packets());

    const auto& send_buffer = session_.send_buffer();
    const auto& receive_buffer = session_.receive_buffer();
    const std::size_t sender_packets = send_buffer.size();
    const std::size_t receiver_packets = receive_buffer.occupied();
    const std::size_t maximum_segment =
        options_.maximum_segment_size();
    const std::size_t packet_header_bytes =
        peer_.wire_family() == IpAddressFamily::ipv6
        ? ipv6_statistics_packet_header_bytes
        : ipv4_statistics_packet_header_bytes;
    const auto rates = session_.arrival_rates();
    const double bandwidth = rates.valid
        ? static_cast<double>(rates.bytes_per_second) * 8.0
            / 1'000'000.0
        : 0.0;
    const std::uint64_t pacing_rate =
        uses_file_congestion_control(options_.congestion_controller())
        ? session_.file_pacing_rate_bytes_per_second()
        : session_.live_pacing_rate_bytes_per_second();
    std::size_t congestion_window = session_.file_congestion_window_packets();
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
    if (session_.experimental_window_packets() != 0)
        congestion_window = session_.experimental_window_packets();
#endif
    const auto& live_options = session_.live_options();

    RuntimeStatisticsInstantaneous values {
        .packet_send_period_microseconds =
            session_.packet_sending_period_microseconds(),
        .flow_window_packets = flow_window_packets_,
        .congestion_window_packets =
            congestion_window != 0U ? congestion_window : flow_window_packets_,
        .packets_in_flight = send_buffer.packets_in_flight(),
        .round_trip_time_milliseconds =
            static_cast<double>(session_.rtt().smoothed_microseconds())
            / 1'000.0,
        .bandwidth_megabits_per_second = bandwidth,
        .maximum_bandwidth_megabits_per_second =
            static_cast<double>(pacing_rate) * 8.0 / 1'000'000.0,
        .maximum_segment_size_bytes = maximum_segment,
        .sender_buffer_packets = sender_packets,
        .sender_buffer_bytes =
            saturated_add(send_buffer.buffered_payload_bytes(),
                saturated_multiply(sender_packets, packet_header_bytes)),
        .sender_buffer_milliseconds = send_buffer.buffered_span_milliseconds(),
        .sender_buffer_available_bytes =
            saturated_multiply(send_buffer.available(), maximum_segment),
        .sender_tsbpd_delay_milliseconds =
            live_options.peer_receive_delay_milliseconds,
        .receiver_buffer_packets = receiver_packets,
        .receiver_buffer_bytes = receive_buffer.buffered_payload_bytes(),
        .receiver_buffer_milliseconds =
            receive_buffer.buffered_span_milliseconds(),
        .receiver_buffer_available_bytes =
            saturated_multiply(receive_buffer.available(), maximum_segment),
        .receiver_tsbpd_delay_milliseconds =
            live_options.receive_delay_milliseconds,
    };
    if (!instantaneous) {
        statistics_.apply_average_buffers(values);
    }
    return statistics_.snapshot(
        now, values, clear_interval);
}

ROBOTWEAX_SRT_RTTDATA_V1 ConnectionRuntime::rtt_data() const noexcept
{
    std::lock_guard lock(mutex_);
    const auto now = now_microseconds();
    const auto& rtt = session_.rtt();
    ROBOTWEAX_SRT_RTTDATA_V1 result {};
    result.struct_size = sizeof(result);
    result.abi_version = ROBOTWEAX_SRT_RTTDATA_VERSION;
    result.flags = rtt.has_sample() ? ROBOTWEAX_SRT_RTT_OBSERVED : 0U;
    result.last_update_source = rtt.last_observation_source();
    result.smoothed_microseconds = rtt.smoothed_microseconds();
    result.variation_microseconds = rtt.variation_microseconds();
    result.local_ackack_age_microseconds = ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE;
    result.peer_estimate_age_microseconds = ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE;
    if (const auto time = rtt.local_observation_time()) {
        result.flags |= ROBOTWEAX_SRT_RTT_LOCAL_ACKACK;
        result.local_ackack_age_microseconds = now >= *time ? now - *time : 0U;
    }
    if (const auto time = rtt.peer_observation_time()) {
        result.flags |= ROBOTWEAX_SRT_RTT_PEER_ESTIMATE;
        result.peer_estimate_age_microseconds = now >= *time ? now - *time : 0U;
    }
    return result;
}

std::uint64_t ConnectionRuntime::peer_idle_expiry_microseconds() const noexcept
{
    // libsrt 1.5.7 checks for peer silence after the 17th response
    // expiration. Each deadline is relative to the last peer response.
    constexpr std::uint64_t expiration_count = 17;
    constexpr std::uint64_t minimum_interval = 300'000;
    const auto& rtt = session_.rtt();
    const std::uint64_t interval =
        rtt.smoothed_microseconds() + 4ULL * rtt.variation_microseconds();
    return std::max(
        {peer_idle_timeout_microseconds_, expiration_count * minimum_interval,
            expiration_count * interval + 10'000U});
}

std::uint64_t ConnectionRuntime::peer_idle_budget_microseconds() const noexcept
{
    return peer_idle_timeout_microseconds_ != 0U
        ? peer_idle_timeout_microseconds_
        : peer_idle_expiry_microseconds();
}

RuntimeResponseHealth ConnectionRuntime::response_health_locked() const noexcept
{
    const auto& live_options = session_.live_options();
    const auto& buffer = session_.send_buffer();
    return {
        .now_microseconds = now_microseconds(),
        .last_response_microseconds = last_peer_activity_microseconds_,
        .last_authenticated_peer_control_known =
            last_authenticated_peer_control_known_,
        .last_authenticated_peer_control_microseconds =
            last_authenticated_peer_control_us_,
        .peer_idle_timeout_microseconds = peer_idle_timeout_microseconds_,
        .smoothed_rtt_microseconds = session_.rtt().smoothed_microseconds(),
        .rtt_variation_microseconds = session_.rtt().variation_microseconds(),
        .peer_latency_microseconds =
            static_cast<std::uint32_t>(
                live_options.peer_receive_delay_milliseconds)
            * 1'000U,
        .acknowledged_sequence = buffer.first_sequence(),
        .peer_ack = {buffer.next_sequence(), buffer.next_sequence_position(),
            session_.validated_peer_ack_position()},
        .next_send_sequence = buffer.next_sequence(),
        .send_buffer_empty = buffer.sequence_span() == 0U,
        .outstanding_since_microseconds =
            session_.send_buffer().oldest_outstanding_microseconds(),
    };
}

RuntimeResponseHealth ConnectionRuntime::response_health() const noexcept
{
    std::lock_guard lock(mutex_);
    return response_health_locked();
}

GroupAckTrackingSnapshot ConnectionRuntime::group_ack_tracking() const noexcept
{
    std::lock_guard lock(mutex_);
    return {
        .group_bound = group_bound_peer_auth_,
        .caller_committed = caller_committed_,
        .authenticated_peer_ack_known = session_.authenticated_peer_ack_known(),
        .ack_interval_overflow = session_.ack_interval_overflow(),
        .ack_interval_overflow_events = session_.ack_interval_overflow_events(),
        .authenticated_peer_ack_watermark =
            session_.authenticated_peer_ack_watermark(),
        .clean_ack_ranges = session_.clean_ack_ranges(),
        .sender_dropped_ranges = session_.sender_dropped_ranges(),
    };
}

void ConnectionRuntime::prune_group_ack_tracking_before(
    std::uint64_t local_position) noexcept
{
    std::lock_guard lock(mutex_);
    session_.prune_group_ack_tracking_before(local_position);
}

void ConnectionRuntime::configure_group_bound_backup_member(
    const std::shared_ptr<GroupRecord>& group, SRTSOCKET member_id,
    std::uint64_t member_generation, bool caller_committed) noexcept
{
    std::lock_guard lock(mutex_);
    backup_group_ = group;
    backup_member_id_ = member_id;
    backup_member_generation_ = member_generation;
    group_bound_peer_auth_ = true;
    caller_committed_ = caller_committed;
    session_.enable_group_ack_tracking();
}

bool ConnectionRuntime::caller_committed() const noexcept
{
    std::lock_guard lock(mutex_);
    return caller_committed_;
}

SenderBufferStatus ConnectionRuntime::sender_buffer_status() noexcept
{
    std::lock_guard lock(mutex_.state);
    const auto& send_buffer = session_.send_buffer();
    return {
        .packets = send_buffer.size(),
        .bytes = send_buffer.buffered_payload_bytes(),
        .milliseconds =
            send_buffer.buffered_span_milliseconds(),
    };
}

RuntimeBufferPacketCounts
ConnectionRuntime::buffer_packet_counts() const noexcept
{
    std::lock_guard lock(mutex_);
    return {
        .unacknowledged_send = session_.send_buffer().size(),
        .available_receive = session_.receive_buffer().occupied(),
    };
}

std::optional<HandshakeRouteKey>
ConnectionRuntime::handshake_replay_key() const noexcept
{
    std::lock_guard lock(mutex_);
    if (handshake_replay_response_.kind
        != HandshakeActionKind::send) {
        return std::nullopt;
    }
    return HandshakeRouteKey{
        .peer = peer_,
        .peer_socket_id = peer_socket_id_,
    };
}

bool ConnectionRuntime::standby_rtt_eligible(std::uint64_t now) noexcept
{
    if (!standby_rtt_ || !standby_rtt_->live || locally_closed_ || broken_
        || peer_closed_ || peer_error_pending_ || pending_datagram_size_ != 0
        || session_.send_buffer().size() != 0)
        return false;
    if (standby_rtt_->last_data
        && (now < *standby_rtt_->last_data
            || now - *standby_rtt_->last_data < 1'000'000))
        return false;
    const auto group = standby_rtt_->group.lock();
    if (!group)
        return false;
    // Other group paths may hold metadata while calling this runtime. Never
    // wait for that lock in the opposite order, or hold it over native I/O.
    std::unique_lock lock(group->mutex, std::try_to_lock);
    return lock.owns_lock() && !group->closed && group->type == SRT_GTYPE_BACKUP
        && group->active_send_member
        != static_cast<SRTSOCKET>(standby_rtt_->local_socket_id)
        && group->probe_send_member
        != static_cast<SRTSOCKET>(standby_rtt_->local_socket_id);
}
void ConnectionRuntime::terminate_standby_rtt() noexcept
{
    if (standby_rtt_ && standby_rtt_->live) {
        standby_rtt_->measurement.terminate();
        (void)standby_rtt_->service->request(standby_rtt_->lease, false);
        standby_rtt_->live = false;
    }
}
bool ConnectionRuntime::send_standby_rtt(
    const StandbyRttMessage& message) noexcept
{
    if (pending_datagram_size_ != 0
        || (poll_send_budget_ && *poll_send_budget_ == 0))
        return false;
    const auto channel = channel_.lock();
    if (!channel)
        return false;
    std::array<std::byte, standby_rtt_datagram_size> bytes {};
    const auto encoded = encode_standby_rtt_datagram(message,
        PacketTimestamp {static_cast<std::uint32_t>(now_microseconds())},
        peer_socket_id_, bytes);
    if (!encoded)
        return false;
    if (poll_send_budget_)
        --*poll_send_budget_;
    std::span<const std::byte> datagram = bytes;
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_ACP1
    std::array<std::byte,
        standby_rtt_datagram_size + authenticated_control_overhead>
        protected_bytes {};
    if (acp1_controls_active()) {
        std::size_t written = 0;
        if (!crypto_ || !crypto_->session_authentication()
            || crypto_->session_authentication()->seal_control(
                   bytes, protected_bytes, written)
                != Error::none)
            return false;
        datagram = std::span {protected_bytes}.first(written);
    }
#endif
    const auto sent = channel->try_send_monitoring_datagram(datagram, peer_);
    // Monitoring has no retry queue or reliability/liveness/statistics update.
    // Hard native failures still use the normal terminal connection boundary.
    if ((!sent && sent.error != Error::would_block
            && !(sent.error == Error::io_error
                && UdpSocket::is_transient_send_error(sent.system_error)))
        || (sent && sent.bytes_transferred != datagram.size())) {
        break_locked(sent.system_error);
        return false;
    }
    return static_cast<bool>(sent);
}
void ConnectionRuntime::service_standby_rtt(std::uint64_t now) noexcept
{
    auto& state = *standby_rtt_;
    state.measurement.expire(now);
    const bool eligible = standby_rtt_eligible(now);
    if (!eligible)
        state.measurement.pause();
    const bool due = eligible && state.measurement.next_request_time() <= now
        && !state.measurement.outstanding() && poll_send_budget_
        && *poll_send_budget_ != 0;
    if (!state.service->request(state.lease, due))
        return;
    const auto maximum = UINT64_MAX;
    const auto idle_deadline = last_peer_activity_microseconds_
        + std::min(peer_idle_expiry_microseconds(),
            maximum - last_peer_activity_microseconds_);
    const auto request = state.measurement.prepare_request(
        now, idle_deadline, state.lease.generation, eligible);
    if (!request)
        return;
    const bool sent = send_standby_rtt(*request);
    state.measurement.finish_send(request->probe_id, state.lease.generation,
        sent ? std::optional {now_microseconds()} : std::nullopt);
}
void ConnectionRuntime::receive_standby_rtt(
    const PacketView& packet, std::uint64_t ingress) noexcept
{
    if (!standby_rtt_ || !standby_rtt_->live || peer_closed_
        || peer_error_pending_
        || packet.control.destination_socket_id
            != standby_rtt_->local_socket_id)
        return;
    const auto decoded = decode_standby_rtt_packet(packet);
    if (!decoded)
        return;
    auto& state = *standby_rtt_;
    const auto now = now_microseconds();
    if (decoded.message.kind == StandbyRttKind::echo) {
        if (!standby_rtt_eligible(now)) {
            state.measurement.pause();
            (void)state.service->request(state.lease, false);
        } else {
            state.measurement.receive_echo(
                decoded.message, ingress, state.lease.generation, true);
        }
        return;
    }
    if (pending_datagram_size_ != 0
        || (now >= last_peer_activity_microseconds_
            && now - last_peer_activity_microseconds_
                >= peer_idle_expiry_microseconds()))
        return;
    // Validate correlation/direction and the per-member bound before charging
    // the process echo budget. Budget contention drops this attempt honestly.
    const auto echo = state.measurement.make_echo(
        decoded.message, now, state.lease.generation, true, true);
    if (echo && state.service->echo(state.lease))
        (void)send_standby_rtt(*echo);
}
ROBOTWEAX_SRT_STANDBY_RTTDATA_V1
ConnectionRuntime::standby_rtt_data() const noexcept
{
    std::lock_guard lock(mutex_);
    ROBOTWEAX_SRT_STANDBY_RTTDATA_V1 result {};
    result.struct_size = sizeof(result);
    result.abi_version = ROBOTWEAX_SRT_STANDBY_RTT_VERSION;
    result.age_microseconds = ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE;
    if (!standby_rtt_negotiated_)
        return result;
    result.flags = ROBOTWEAX_SRT_STANDBY_RTT_NEGOTIATED;
    if (locally_closed_ || broken_ || peer_closed_ || peer_error_pending_)
        result.flags |= ROBOTWEAX_SRT_STANDBY_RTT_TERMINAL;
    if (!standby_rtt_) {
        result.outcome = ROBOTWEAX_SRT_STANDBY_RTT_CAPACITY;
        return result;
    }
    const auto sample = standby_rtt_->measurement.snapshot(now_microseconds());
    result.flags |= ROBOTWEAX_SRT_STANDBY_RTT_ADMITTED;
    if (sample.samples)
        result.flags |= ROBOTWEAX_SRT_STANDBY_RTT_OBSERVED;
    if (sample.fresh)
        result.flags |= ROBOTWEAX_SRT_STANDBY_RTT_FRESH;
    result.outcome = static_cast<std::uint32_t>(sample.outcome);
    result.rtt_microseconds = sample.rtt_microseconds;
    result.age_microseconds = sample.age_microseconds;
    result.samples = sample.samples;
    return result;
}

} // namespace robotweax::srt::compat
