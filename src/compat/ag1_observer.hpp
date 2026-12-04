// SPDX-License-Identifier: MIT
#pragma once
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "compat/ag1_profile.hpp"
#include "peer_authentication_object_id.hpp"
#include <memory>

namespace robotweax::srt::peer_authentication {
class Admission;
}
namespace robotweax::srt::compat {
struct SocketRecord;
namespace ag1 {
struct ObserverState;
enum class ObserveStatus {
    available,
    unavailable,
    gone,
    full,
    not_applicable,
    reserved
};
enum class ChildKind { ordinary, authenticated_group };
// Typed in-process C++ value, not a byte-copy ABI or wire descriptor.
// Version describes this value schema; std::optional layout is not frozen.
// Ownership sidecars (leases/registrations) are likewise not binary descriptors.
struct ChildSnapshot {
    OwnerId listener;
    OwnerId child;
    std::uint64_t revision = 0;
    KeyId selected_listener {};
    bool selected_present = false;
    std::uint16_t version = 1;
    std::uint16_t reserved = 0;
    std::optional<peer_authentication::ObjectId> exchange_object;
    std::optional<peer_authentication::ObjectId> crypto_object;
    // No authorization/remote-proof or traffic-key independence is inferred.
};
struct SnapshotRead {
    ObserveStatus status = ObserveStatus::gone;
    ChildSnapshot snapshot {};
};
class SnapshotLease {
public:
    SnapshotLease(SnapshotLease&&) noexcept = default;
    SnapshotLease& operator=(SnapshotLease&&) = delete;
    SnapshotLease(const SnapshotLease&) = delete;
    ~SnapshotLease();
    // No lock/allocation/syscall/callback; may read an already-owned value under R.
    [[nodiscard]] SnapshotRead read() const noexcept;

private:
    friend class ChildObserver;
    SnapshotLease(
        std::shared_ptr<ObserverState>, std::size_t, std::size_t) noexcept;
    std::shared_ptr<ObserverState> state_;
    std::size_t slot_ = 0, cell_ = 0;
};
class ChildObserver {
public:
    ChildObserver(ChildObserver&&) noexcept = default;
    ChildObserver& operator=(ChildObserver&&) = delete;
    ChildObserver(const ChildObserver&) = delete;
    ~ChildObserver();
    [[nodiscard]] OwnerId id() const noexcept;
    // First successful publication binds this owner to the actual Exchange.
    // A different Exchange, absent label, or concurrent duplicate in this listener
    // pool refuses. Binding survives retained leases; same-exchange crypto-stage
    // progression is permitted. Call serialized with Admission outside locks.
    [[nodiscard]] ObserveStatus publish(const peer_authentication::Admission&);
    struct Acquire {
        ObserveStatus status;
        std::optional<SnapshotLease> lease;
    };
    [[nodiscard]] Acquire acquire() const;

private:
    friend class ListenerObserver;
    ChildObserver(std::shared_ptr<ObserverState>, std::size_t) noexcept;
    std::shared_ptr<ObserverState> state_;
    std::size_t slot_ = 0;
};
class ListenerObserver {
public:
    static constexpr std::size_t capacity = 64;
    // Private explicit registration; ordinary listeners never attach automatically.
    // Library mints identity. Repeated registration of same live owner is idempotent.
    [[nodiscard]] static std::shared_ptr<ListenerObserver> register_listener(
        const std::shared_ptr<SocketRecord>&);
    ListenerObserver(const ListenerObserver&) = delete;
    ListenerObserver& operator=(const ListenerObserver&) = delete;
    ~ListenerObserver();
    [[nodiscard]] OwnerId id() const noexcept;
    struct Reservation {
        ObserveStatus status;
        std::optional<ChildObserver> child;
    };
    [[nodiscard]] Reservation reserve(ChildKind);
    // Atomic-only invalidation, allowed at the socket's close publication under X.
    // This is not blocking cleanup or final reference release.
    void close() noexcept;
    [[nodiscard]] bool closed() const noexcept;

private:
    explicit ListenerObserver(std::shared_ptr<ObserverState>) noexcept;
    std::shared_ptr<ObserverState> state_;
};
} // namespace ag1
} // namespace robotweax::srt::compat
#endif
