// SPDX-License-Identifier: MIT
#include "compat/ag1_observer.hpp"
#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/socket_registry.hpp"
#include "compat/process_state.hpp"
#include "peer_authentication_admission.hpp"
#include "robotweax/srt/crypto_provider.hpp"
#include <algorithm>
#include <atomic>
#include <limits>
#include <mutex>

namespace robotweax::srt::compat::ag1 {
namespace {
static_assert(std::atomic<std::uint32_t>::is_always_lock_free);
struct IdentitySpace {
    std::array<std::byte, 16> epoch {};
    std::atomic<std::uint64_t> next {1};
    bool valid = false;
    IdentitySpace() noexcept
    {
        valid = default_crypto_provider().random_bytes(epoch) == Error::none
            && std::any_of(epoch.begin(), epoch.end(), [](std::byte b) {
                   return b != std::byte {};
               });
    }
};
std::optional<OwnerId> mint() noexcept
{
    // Refuse inherited process state before touching the parent's static/mutex.
    if (!stateful_process_available())
        return std::nullopt;
    static IdentitySpace space;
    if (!space.valid)
        return std::nullopt;
    auto next = space.next.load(std::memory_order_relaxed);
    while (next != UINT64_MAX) {
        if (space.next.compare_exchange_weak(
                next, next + 1, std::memory_order_relaxed))
            return OwnerId {space.epoch, next, 1};
    }
    return std::nullopt;
}
}
struct ObserverState {
    struct Cell {
        ChildSnapshot value;
        std::size_t readers = 0;
    };
    struct Slot {
        std::atomic<std::uint32_t> gone {1};
        bool owned = false;
        bool blocked = false;
        std::uint64_t generation = 0, revision = 0;
        OwnerId child;
        std::optional<peer_authentication::ObjectId> bound_exchange;
        std::optional<peer_authentication::ObjectId> bound_crypto;
        std::optional<KeyId> bound_selected;
        std::array<Cell, 2> cells;
        std::optional<std::size_t> current;
    };
    explicit ObserverState(OwnerId value)
        : listener(value)
    {
    }
    const OwnerId listener;
    std::atomic<std::uint32_t> closed {0};
    lks::Mutex<> mutex;
    std::array<Slot, ListenerObserver::capacity> slots;
};
ListenerObserver::ListenerObserver(
    std::shared_ptr<ObserverState> state) noexcept
    : state_(std::move(state))
{
}
ListenerObserver::~ListenerObserver()
{
    lks::no_locks();
    close();
}
std::shared_ptr<ListenerObserver> ListenerObserver::register_listener(
    const std::shared_ptr<SocketRecord>& record)
{
    lks::no_locks();
    if (!record || !stateful_process_available())
        return {};
    // Only copy a live owner under X; never destroy an owner while X is held.
    {
        std::lock_guard lock(record->mutex);
        if (record->state != SRTS_LISTENING)
            return {};
        if (record->ag1_observer && !record->ag1_observer->closed())
            return record->ag1_observer;
    }
    const auto id = mint();
    if (!id)
        return {};
    std::shared_ptr<ListenerObserver> candidate;
    try {
        candidate.reset(
            new ListenerObserver(std::make_shared<ObserverState>(*id)));
    } catch (const std::bad_alloc&) {
        return {};
    }
    std::shared_ptr<ListenerObserver> old;
    std::shared_ptr<const ListenerConfiguration> old_configuration;
    {
        std::lock_guard lock(record->mutex);
        if (record->state != SRTS_LISTENING)
            return {};
        if (record->ag1_observer && !record->ag1_observer->closed())
            return record->ag1_observer;
        old_configuration = std::move(record->ag1_configuration);
        old = std::move(record->ag1_observer);
        record->ag1_observer = candidate;
    }
    return candidate;
}
OwnerId ListenerObserver::id() const noexcept
{
    return state_->listener;
}
bool ListenerObserver::closed() const noexcept
{
    return state_->closed.load(std::memory_order_acquire) != 0;
}
void ListenerObserver::close() noexcept
{
    state_->closed.store(1, std::memory_order_release);
}
ListenerObserver::Reservation ListenerObserver::reserve(ChildKind kind)
{
    lks::no_locks();
    if (kind == ChildKind::ordinary)
        return {ObserveStatus::not_applicable, {}};
    if (kind != ChildKind::authenticated_group || closed())
        return {ObserveStatus::gone, {}};
    const auto id = mint();
    if (!id)
        return {ObserveStatus::unavailable, {}};
    std::lock_guard lock(state_->mutex);
    if (closed())
        return {ObserveStatus::gone, {}};
    for (std::size_t i = 0; i < state_->slots.size(); ++i) {
        auto& slot = state_->slots[i];
        if (slot.owned || slot.cells[0].readers || slot.cells[1].readers
            || slot.generation == UINT64_MAX)
            continue;
        ++slot.generation;
        slot.child = *id;
        slot.child.generation = slot.generation;
        slot.owned = true;
        slot.blocked = false;
        slot.revision = 0;
        slot.current.reset();
        slot.bound_exchange.reset();
        slot.bound_crypto.reset();
        slot.bound_selected.reset();
        slot.cells = {};
        slot.gone.store(0, std::memory_order_release);
        return {ObserveStatus::reserved, ChildObserver(state_, i)};
    }
    return {ObserveStatus::full, {}};
}
ChildObserver::ChildObserver(
    std::shared_ptr<ObserverState> state, std::size_t slot) noexcept
    : state_(std::move(state))
    , slot_(slot)
{
}
ChildObserver::~ChildObserver()
{
    if (!state_)
        return;
    lks::no_locks();
    std::lock_guard lock(state_->mutex);
    auto& slot = state_->slots[slot_];
    slot.gone.store(1, std::memory_order_release);
    slot.owned = false;
}
OwnerId ChildObserver::id() const noexcept
{
    return state_ ? state_->slots[slot_].child : OwnerId {};
}
ObserveStatus ChildObserver::publish(
    const peer_authentication::Admission& admission)
{
    lks::no_locks();
    if (!state_)
        return ObserveStatus::gone;
    const auto selected = admission.selected_local_identity();
    const auto exchange = admission.exchange_object_id();
    const auto crypto = admission.crypto_object_id();
    std::lock_guard lock(state_->mutex);
    auto& slot = state_->slots[slot_];
    if (state_->closed.load(std::memory_order_acquire)
        || slot.gone.load(std::memory_order_acquire))
        return ObserveStatus::gone;
    if (!selected || !exchange || slot.revision == UINT64_MAX
        || (slot.bound_exchange && slot.bound_exchange != exchange)
        || (slot.bound_selected && slot.bound_selected != selected)
        || (slot.bound_crypto && slot.bound_crypto != crypto)) {
        slot.blocked = true;
        return ObserveStatus::unavailable;
    }
    // A live reservation OR a retained lease owns its exchange binding.
    // Fixed scan under the pool mutex keeps concurrent first publications atomic.
    for (std::size_t i = 0; i < state_->slots.size(); ++i) {
        const auto& other = state_->slots[i];
        if (i != slot_ && other.bound_exchange == exchange
            && (other.owned || other.cells[0].readers
                || other.cells[1].readers)) {
            slot.blocked = true;
            return ObserveStatus::unavailable;
        }
    }
    for (std::size_t i = 0; i < slot.cells.size(); ++i) {
        auto& cell = slot.cells[i];
        if (cell.readers)
            continue;
        slot.bound_exchange = exchange;
        slot.bound_selected = selected;
        if (crypto)
            slot.bound_crypto = crypto;
        cell.value = {};
        cell.value.listener = state_->listener;
        cell.value.child = slot.child;
        cell.value.revision = ++slot.revision;
        cell.value.selected_listener = *selected;
        cell.value.selected_present = true;
        cell.value.exchange_object = exchange;
        cell.value.crypto_object = crypto;
        slot.current = i;
        slot.blocked = false;
        return ObserveStatus::available;
    }
    slot.blocked = true;
    return ObserveStatus::unavailable;
}
ChildObserver::Acquire ChildObserver::acquire() const
{
    lks::no_locks();
    if (!state_)
        return {ObserveStatus::gone, {}};
    std::lock_guard lock(state_->mutex);
    auto& slot = state_->slots[slot_];
    if (state_->closed.load(std::memory_order_acquire)
        || slot.gone.load(std::memory_order_acquire))
        return {ObserveStatus::gone, {}};
    if (slot.blocked || !slot.current)
        return {ObserveStatus::unavailable, {}};
    auto& cell = slot.cells[*slot.current];
    if (cell.readers == std::numeric_limits<std::size_t>::max())
        return {ObserveStatus::unavailable, {}};
    ++cell.readers;
    return {
        ObserveStatus::available, SnapshotLease(state_, slot_, *slot.current)};
}
SnapshotLease::SnapshotLease(std::shared_ptr<ObserverState> state,
    std::size_t slot, std::size_t cell) noexcept
    : state_(std::move(state))
    , slot_(slot)
    , cell_(cell)
{
}
SnapshotLease::~SnapshotLease()
{
    if (!state_)
        return;
    lks::no_locks();
    std::lock_guard lock(state_->mutex);
    --state_->slots[slot_].cells[cell_].readers;
}
SnapshotRead SnapshotLease::read() const noexcept
{
    if (!state_)
        return {};
    const auto& slot = state_->slots[slot_];
    // Lease pins the cell/generation until destruction outside R. A read may
    // linearize before concurrent close, but never revalidates admission authority.
    if (state_->closed.load(std::memory_order_acquire)
        || slot.gone.load(std::memory_order_acquire))
        return {};
    return {ObserveStatus::available, slot.cells[cell_].value};
}
} // namespace robotweax::srt::compat::ag1
