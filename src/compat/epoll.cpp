#include "compat/ag1_lock_diagnostics.hpp"
#include "compat/epoll.hpp"
#include "compat/process_owned.hpp"

#include "compat/error_state.hpp"
#include "compat/group_registry.hpp"
#include "compat/message_io.hpp"
#include "compat/readiness.hpp"
#include "compat/socket_registry.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(_WIN32)
#  include <winsock2.h>
#else
#  include <cerrno>
#  include <fcntl.h>
#  include <poll.h>
#endif

namespace robotweax::srt::compat {
namespace {

using Clock = ReadinessSignal::Clock;
constexpr int default_events =
    SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR;
constexpr std::int64_t system_poll_interval_milliseconds = 10;

struct Subscription {
    int events = default_events;
    int edge_seen = 0;
    // Legacy wait projects one ERR onto both output directions.
    int pending_error_directions = 0;
    ReadinessSource::LowEpochs low_seen;
    std::uint64_t update_seen = 0;
    std::uint64_t update_pending = 0;
    SRTSOCKET handle = SRT_INVALID_SOCK;
    SocketReadinessSnapshot cached;
    std::unique_ptr<ReadinessWatch> watch;
    Subscription* ready_previous = nullptr;
    Subscription* ready_next = nullptr;
    bool ready = false;
    int report = 0;
    std::optional<Clock::time_point> deadline;
    std::size_t heap_index = 0;
};

using SubjectReadiness = SocketReadinessSnapshot;

struct SystemEvent {
    SYSSOCKET socket{};
    int events = 0;
};

#if defined(_WIN32)
using SystemPollDescriptor = WSAPOLLFD;
#else
using SystemPollDescriptor = pollfd;
#endif

struct PollRecord {
    ::robotweax::srt::compat::lks::Mutex<> mutex;
    // Declared before subscriptions: watches unlink before their observer dies.
    ReadinessObserver observer;
    std::vector<SRTSOCKET> changed_scratch;
    // Released handles that have nothing left to report; see
    // collect_user_events.
    std::vector<SRTSOCKET> released_scratch;
    std::vector<Subscription*> deadlines;
    Subscription* ready_head = nullptr;
    std::uint64_t readiness_queries = 0;
    std::unordered_map<SRTSOCKET, Subscription> user_sockets;
    std::unordered_map<SYSSOCKET, int> system_sockets;
    std::vector<SRT_EPOLL_EVENT> user_ready_scratch;
    std::vector<SystemEvent> system_ready_scratch;
    std::vector<SystemPollDescriptor> system_poll_scratch;
    std::optional<Clock::time_point> next_user_wakeup;
    std::int32_t flags = 0;
    bool released = false;
    // Sticky and coalescing: set by epoll_wake, taken by the one wait that
    // returns without events because of it.
    bool wake_pending = false;
};

class PollRegistry {
public:
    [[nodiscard]] static PollRegistry& instance() noexcept
    {
        return ProcessOwned<PollRegistry>::get();
    }

    [[nodiscard]] int create() noexcept
    {
        try {
            auto record = std::make_shared<PollRecord>();
            std::lock_guard lock(mutex_);
            if (process_state_retiring()) {
                return SRT_ERROR;
            }
            const int first_candidate = next_id_;
            do {
                const int candidate = next_id_;
                next_id_ = next_id_ == std::numeric_limits<int>::max()
                    ? 1 : next_id_ + 1;
                if (polls_.emplace(candidate, record).second) {
                    return candidate;
                }
            } while (next_id_ != first_candidate);
        } catch (...) {
            return SRT_ERROR;
        }
        return SRT_ERROR;
    }

    [[nodiscard]] std::shared_ptr<PollRecord> find(int eid) noexcept
    {
        std::lock_guard lock(mutex_);
        const auto found = polls_.find(eid);
        return found == polls_.end() ? nullptr : found->second;
    }

    [[nodiscard]] bool release(int eid) noexcept
    {
        std::shared_ptr<PollRecord> record;
        {
            std::lock_guard lock(mutex_);
            const auto found = polls_.find(eid);
            if (found == polls_.end()) {
                return false;
            }
            record = std::move(found->second);
            polls_.erase(found);
        }
        {
            std::lock_guard lock(record->mutex);
            record->released = true;
            record->user_sockets.clear();
            record->ready_head = nullptr;
            record->deadlines.clear();
            record->system_sockets.clear();
        }
        record->observer.wake();
        return true;
    }

    void clear() noexcept
    {
        std::unordered_map<int, std::shared_ptr<PollRecord>> records;
        {
            std::lock_guard lock(mutex_);
            records.swap(polls_);
        }
        for (const auto& entry : records) {
            std::lock_guard lock(entry.second->mutex);
            entry.second->released = true;
            entry.second->user_sockets.clear();
            entry.second->ready_head = nullptr;
            entry.second->deadlines.clear();
            entry.second->system_sockets.clear();
            entry.second->observer.wake();
        }
    }

    void retire_at_exit() noexcept
    {
        clear();
    }

private:
    ::robotweax::srt::compat::lks::Mutex<> mutex_;
    std::unordered_map<int, std::shared_ptr<PollRecord>> polls_;
    int next_id_ = 1;
};

[[nodiscard]] int fail(SRT_ERRNO error, int system_error = 0) noexcept
{
    set_last_error(error, system_error);
    return SRT_ERROR;
}

[[nodiscard]] bool valid_event_mask(int events, bool system) noexcept
{
    const std::uint32_t value = static_cast<std::uint32_t>(events);
    const std::uint32_t allowed = static_cast<std::uint32_t>(
        SRT_EPOLL_EVENTTYPES)
        | static_cast<std::uint32_t>(SRT_EPOLL_ET);
    if ((value & ~allowed) != 0U) {
        return false;
    }
    if (system && (events & (SRT_EPOLL_UPDATE | SRT_EPOLL_ET)) != 0) {
        return false;
    }
    return (events & SRT_EPOLL_EVENTTYPES) != 0
        || (events & SRT_EPOLL_ET) == 0;
}

[[nodiscard]] int selected_events(const int* events) noexcept
{
    return events == nullptr ? default_events : *events;
}

[[nodiscard]] bool valid_system_socket(
    SYSSOCKET socket, int& system_error) noexcept
{
#if defined(_WIN32)
    int socket_type = 0;
    int size = static_cast<int>(sizeof(socket_type));
    const int result = getsockopt(socket, SOL_SOCKET, SO_TYPE,
        reinterpret_cast<char*>(&socket_type), &size);
    system_error = result == 0 ? 0 : WSAGetLastError();
    return result == 0;
#else
    errno = 0;
    const int result = fcntl(socket, F_GETFD);
    system_error = result >= 0 ? 0 : errno;
    return result >= 0;
#endif
}

[[nodiscard]] SubjectReadiness group_readiness(SRTSOCKET handle)
{
    const auto group = GroupRegistry::instance().find_receive_group(handle);
    if (group == nullptr) {
        const auto state = GroupRegistry::instance().state(handle);
        const bool closed = state == SRTS_CLOSED;
        SubjectReadiness readiness {};
        readiness.events = closed ? SRT_EPOLL_ERR : 0;
        readiness.exists = closed;
        readiness.released = closed || state == SRTS_NONEXIST;
        return readiness;
    }
    return group_poll_readiness(group);
}

[[nodiscard]] SubjectReadiness subject_readiness(SRTSOCKET handle)
{
    return is_group_handle(handle) ? group_readiness(handle)
                                   : socket_readiness(handle);
}

void remove_ready(PollRecord& record, Subscription& subscription) noexcept
{
    if (!subscription.ready)
        return;
    if (subscription.ready_next == &subscription)
        record.ready_head = nullptr;
    else {
        subscription.ready_previous->ready_next = subscription.ready_next;
        subscription.ready_next->ready_previous = subscription.ready_previous;
        if (record.ready_head == &subscription)
            record.ready_head = subscription.ready_next;
    }
    subscription.ready = false;
    subscription.ready_next = subscription.ready_previous = nullptr;
}
void append_ready(PollRecord& record, Subscription& subscription) noexcept
{
    if (subscription.ready)
        return;
    if (record.ready_head == nullptr) {
        record.ready_head = &subscription;
        subscription.ready_previous = subscription.ready_next = &subscription;
    } else {
        auto* tail = record.ready_head->ready_previous;
        subscription.ready_previous = tail;
        subscription.ready_next = record.ready_head;
        tail->ready_next = &subscription;
        record.ready_head->ready_previous = &subscription;
    }
    subscription.ready = true;
}
bool earlier(Subscription* left, Subscription* right) noexcept
{
    return *left->deadline < *right->deadline;
}
void heap_swap(PollRecord& record, std::size_t left, std::size_t right) noexcept
{
    std::swap(record.deadlines[left], record.deadlines[right]);
    record.deadlines[left]->heap_index = left;
    record.deadlines[right]->heap_index = right;
}
void repair_heap(PollRecord& record, std::size_t index) noexcept
{
    while (index != 0U
        && earlier(
            record.deadlines[index], record.deadlines[(index - 1) / 2])) {
        const auto parent = (index - 1) / 2;
        heap_swap(record, index, parent);
        index = parent;
    }
    for (;;) {
        const auto left = index * 2 + 1;
        if (left >= record.deadlines.size())
            break;
        auto child = left;
        if (left + 1 < record.deadlines.size()
            && earlier(record.deadlines[left + 1], record.deadlines[left]))
            child = left + 1;
        if (!earlier(record.deadlines[child], record.deadlines[index]))
            break;
        heap_swap(record, index, child);
        index = child;
    }
}
void remove_deadline(PollRecord& record, Subscription& subscription) noexcept
{
    if (!subscription.deadline.has_value())
        return;
    const auto index = subscription.heap_index;
    heap_swap(record, index, record.deadlines.size() - 1);
    record.deadlines.pop_back();
    subscription.deadline.reset();
    if (index < record.deadlines.size())
        repair_heap(record, index);
}
void update_report(PollRecord& record, Subscription& subscription) noexcept
{
    const auto& readiness = subscription.cached;
    const int watched =
        subscription.events & (SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR);
    const int current =
        (readiness.exists ? readiness.events : SRT_EPOLL_ERR) & watched;
    if ((current & SRT_EPOLL_ERR) == 0)
        subscription.pending_error_directions = 0;
    const bool edge = (subscription.events & SRT_EPOLL_ET) != 0;
    subscription.report = edge ? current & ~subscription.edge_seen : current;
    if (edge)
        subscription.edge_seen &= current;
    if (!readiness.released && (subscription.events & SRT_EPOLL_UPDATE) != 0
        && readiness.update_version != subscription.update_seen) {
        subscription.update_pending = readiness.update_version;
        subscription.report |= SRT_EPOLL_UPDATE;
    }
    if (subscription.report != 0)
        append_ready(record, subscription);
    else
        remove_ready(record, subscription);
}
void refresh_subscription(PollRecord& record, Subscription& subscription)
{
    // Sample low epochs before subject_readiness() so a concurrent drain that
    // transitions ready -> not-ready and then increments low_epochs() can never
    // pair pre-drain readiness with the post-drain low epoch under SRT_EPOLL_ET.
    const auto bound = subscription.watch->source();
    const auto low_before =
        bound == nullptr ? ReadinessSource::LowEpochs {} : bound->low_epochs();
    ++record.readiness_queries;
    auto readiness = subject_readiness(subscription.handle);
    if (subscription.watch->bind(readiness.source)) {
        // Subscribe before the final query: a change between the initial query
        // and attachment must not leave a cached state without a notification.
        do {
            subscription.edge_seen = 0;
            if (!readiness.released)
                subscription.pending_error_directions = 0;
            subscription.low_seen = readiness.source == nullptr
                ? ReadinessSource::LowEpochs {}
                : readiness.source->low_epochs();
            ++record.readiness_queries;
            readiness = subject_readiness(subscription.handle);
        } while (subscription.watch->bind(readiness.source));
    } else if (readiness.source != nullptr) {
        if (low_before.in != subscription.low_seen.in)
            subscription.edge_seen &= ~SRT_EPOLL_IN;
        if (low_before.out != subscription.low_seen.out)
            subscription.edge_seen &= ~SRT_EPOLL_OUT;
        if (low_before.err != subscription.low_seen.err) {
            subscription.edge_seen &= ~SRT_EPOLL_ERR;
            subscription.pending_error_directions = 0;
        }
        subscription.low_seen = low_before;
    }
    subscription.cached = std::move(readiness);
    update_report(record, subscription);
    remove_deadline(record, subscription);
    if (subscription.cached.released && subscription.report == 0)
        record.released_scratch.push_back(subscription.handle);
    if ((subscription.events & SRT_EPOLL_IN) != 0
        && (subscription.cached.events & SRT_EPOLL_IN) == 0
        && subscription.cached.read_wakeup.has_value()) {
        subscription.deadline = subscription.cached.read_wakeup;
        subscription.heap_index = record.deadlines.size();
        record.deadlines.push_back(&subscription);
        repair_heap(record, subscription.heap_index);
    }
}
void erase_subscription(PollRecord& record, SRTSOCKET socket) noexcept
{
    const auto found = record.user_sockets.find(socket);
    if (found == record.user_sockets.end())
        return;
    remove_ready(record, found->second);
    remove_deadline(record, found->second);
    record.user_sockets.erase(found);
}
void set_subscription(
    PollRecord& record, SRTSOCKET socket, int events, std::uint64_t version)
{
    if (events == 0) {
        erase_subscription(record, socket);
        return;
    }
    const auto capacity = record.user_sockets.size() + 1;
    const auto reserve = [](auto& values, std::size_t needed) {
        if (values.capacity() < needed)
            values.reserve(std::max(needed, values.capacity() * 2));
    };
    reserve(record.changed_scratch, capacity * 2);
    reserve(record.released_scratch, capacity);
    reserve(record.user_ready_scratch, capacity);
    reserve(record.deadlines, capacity);
    Subscription replacement;
    replacement.events = events;
    replacement.update_seen = replacement.update_pending = version;
    replacement.handle = socket;
    // A group watch binds to the group's readiness source once the group
    // record is known; only a group subscribed before its record exists
    // stays a wildcard that any change refreshes.
    replacement.watch = std::make_unique<ReadinessWatch>(record.observer,
        socket,
        is_group_handle(socket)
            && GroupRegistry::instance().find_receive_group(socket) == nullptr);
    auto [entry, inserted] = record.user_sockets.try_emplace(socket);
    (void)inserted;
    remove_ready(record, entry->second);
    remove_deadline(record, entry->second);
    entry->second = std::move(replacement);
}
bool empty_wait_disallowed(const PollRecord& record) noexcept
{
    return record.user_sockets.empty() && record.system_sockets.empty()
        && (record.flags & SRT_EPOLL_ENABLE_EMPTY) == 0;
}
void collect_user_events(PollRecord& record,
    std::size_t maximum = std::numeric_limits<std::size_t>::max())
{
    const bool all = record.observer.take_changes(record.changed_scratch);
    if (all) {
        for (auto& entry : record.user_sockets)
            refresh_subscription(record, entry.second);
    } else {
        const auto now = Clock::now();
        // Capture due entries before refreshing: an overdue timestamp returned
        // by a concurrent transition must not spin inside this collection.
        while (!record.deadlines.empty()
            && *record.deadlines.front()->deadline <= now) {
            auto* subscription = record.deadlines.front();
            record.changed_scratch.push_back(subscription->handle);
            remove_deadline(record, *subscription);
        }
        for (auto handle : record.changed_scratch) {
            const auto entry = record.user_sockets.find(handle);
            if (entry != record.user_sockets.end())
                refresh_subscription(record, entry->second);
        }
    }
    // A closed and released handle leaves the set, as in libsrt, where
    // closing a socket removes it from every epoll. Its error event is
    // delivered once first if the subscription watches for it; a
    // subscription with nothing to report goes at once.
    for (auto handle : record.released_scratch)
        erase_subscription(record, handle);
    record.released_scratch.clear();
    record.next_user_wakeup = record.deadlines.empty()
        ? std::nullopt
        : record.deadlines.front()->deadline;
    auto& ready = record.user_ready_scratch;
    ready.clear();
    if (auto* entry = record.ready_head; entry != nullptr && maximum != 0U) {
        do {
            ready.emplace_back(entry->handle, entry->report);
            entry = entry->ready_next;
        } while (entry != record.ready_head && ready.size() < maximum);
    }
}
void consume_event(PollRecord& record, Subscription& subscription, int consumed,
    bool consume_updates) noexcept
{
    if ((consumed & SRT_EPOLL_ERR) != 0)
        subscription.pending_error_directions = 0;
    if ((subscription.events & SRT_EPOLL_ET) != 0) {
        subscription.edge_seen |=
            consumed & (SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_ERR);
    }
    if (consume_updates && (consumed & SRT_EPOLL_UPDATE) != 0) {
        subscription.update_seen = subscription.update_pending;
    }
    // Delivered level readiness goes to the tail; output truncation cannot
    // indefinitely favor one handle. Undelivered edges remain pending.
    if (subscription.cached.released && (consumed & SRT_EPOLL_ERR) != 0) {
        // The one report of a released handle has been delivered.
        erase_subscription(record, subscription.handle);
        return;
    }
    remove_ready(record, subscription);
    update_report(record, subscription);
}

void collect_system_events(PollRecord& record)
{
    auto& ready = record.system_ready_scratch;
    ready.clear();
    if (record.system_sockets.empty()) {
        return;
    }

    ready.reserve(record.system_sockets.size());
    auto& descriptors = record.system_poll_scratch;
    descriptors.clear();
    descriptors.reserve(record.system_sockets.size());
    for (const auto& entry : record.system_sockets) {
#if defined(_WIN32)
        WSAPOLLFD descriptor{};
#else
        pollfd descriptor{};
#endif
        descriptor.fd = entry.first;
        if ((entry.second & SRT_EPOLL_IN) != 0) {
            descriptor.events |= POLLIN;
        }
        if ((entry.second & SRT_EPOLL_OUT) != 0) {
            descriptor.events |= POLLOUT;
        }
        descriptors.push_back(descriptor);
    }

#if defined(_WIN32)
    const int result = WSAPoll(
        descriptors.data(), static_cast<ULONG>(descriptors.size()), 0);
#else
    const int result = ::poll(
        descriptors.data(),
        static_cast<nfds_t>(descriptors.size()), 0);
#endif
    if (result <= 0) {
        return;
    }
    for (const auto& descriptor : descriptors) {
        const auto subscription =
            record.system_sockets.find(descriptor.fd);
        if (subscription == record.system_sockets.end()) {
            continue;
        }
        int events = 0;
        if ((descriptor.revents & POLLIN) != 0
            && (subscription->second & SRT_EPOLL_IN) != 0) {
            events |= SRT_EPOLL_IN;
        }
        if ((descriptor.revents & POLLOUT) != 0
            && (subscription->second & SRT_EPOLL_OUT) != 0) {
            events |= SRT_EPOLL_OUT;
        }
        if ((descriptor.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0
            && (subscription->second & SRT_EPOLL_ERR) != 0) {
            events |= SRT_EPOLL_ERR;
        }
        if (events != 0) {
            ready.push_back({descriptor.fd, events});
        }
    }
}

// libsrt 1.5.7 reports into an output only when it has both its array and
// its count, and ignores a lone half without an error.
template <typename Socket>
void pair_output(Socket*& values, int*& count) noexcept
{
    if (values == nullptr || count == nullptr) {
        values = nullptr;
        count = nullptr;
    }
}

[[nodiscard]] int output_capacity(const int* count) noexcept
{
    return count == nullptr ? 0 : std::max(*count, 0);
}

[[nodiscard]] Clock::time_point deadline_from(
    std::int64_t timeout_milliseconds) noexcept
{
    if (timeout_milliseconds < 0) {
        return Clock::time_point::max();
    }
    const auto maximum = std::chrono::duration_cast<
        std::chrono::milliseconds>(
        Clock::time_point::max() - Clock::now()).count();
    const auto bounded = std::min<std::int64_t>(timeout_milliseconds, maximum);
    return Clock::now() + std::chrono::milliseconds{bounded};
}

[[nodiscard]] std::shared_ptr<PollRecord> find_poll(int eid) noexcept
{
    return PollRegistry::instance().find(eid);
}

} // namespace

void epoll_initialize() noexcept
{
    // Poll cleanup and socket-registry teardown notify readiness waiters.
    // Construct the signal first so it is destroyed after the poll registry.
    (void)ReadinessSignal::generation();
    (void)PollRegistry::instance();
}

int epoll_create() noexcept
{
    epoll_initialize();
    const int eid = PollRegistry::instance().create();
    if (eid == SRT_ERROR) {
        return fail(SRT_ECONNSETUP);
    }
    return eid;
}

int epoll_clear_usocks(int eid) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    {
        std::lock_guard lock(record->mutex);
        record->user_sockets.clear();
        record->ready_head = nullptr;
        record->deadlines.clear();
    }
    record->observer.wake();
    return 0;
}

int epoll_add_usock(
    int eid, SRTSOCKET socket, const int* events) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    SubjectReadiness initial;
    try {
        initial = subject_readiness(socket);
    } catch (const std::bad_alloc&) {
        return fail(SRT_ENOBUF);
    } catch (...) {
        return fail(SRT_ESYSOBJ);
    }
    // A closed handle is SRT_EINVSOCK, as in Haivision SRT 1.5.7.
    if (!initial.exists || initial.released) {
        return fail(SRT_EINVSOCK);
    }
    const int requested = selected_events(events);
    if (!valid_event_mask(requested, false)) {
        return fail(SRT_EINVPARAM);
    }
    try {
        std::lock_guard lock(record->mutex);
        if (record->released) {
            return fail(SRT_EINVPOLLID);
        }
        const SubjectReadiness current = subject_readiness(socket);
        if (!current.exists || current.released) {
            return fail(SRT_EINVSOCK);
        }
        set_subscription(*record, socket, requested, current.update_version);
    } catch (...) {
        return fail(SRT_ENOBUF);
    }
    record->observer.wake();
    return 0;
}

int epoll_add_ssock(
    int eid, SYSSOCKET socket, const int* events) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    const int requested = selected_events(events);
    if (!valid_event_mask(requested, true)) {
        return fail(SRT_EINVPARAM);
    }
    int system_error = 0;
    if (!valid_system_socket(socket, system_error)) {
        return fail(SRT_ECONNSETUP, system_error);
    }
    try {
        std::lock_guard lock(record->mutex);
        if (record->released) {
            return fail(SRT_EINVPOLLID);
        }
        record->system_sockets[socket] = requested;
    } catch (...) {
        return fail(SRT_ENOBUF);
    }
    record->observer.wake();
    return 0;
}

int epoll_remove_usock(int eid, SRTSOCKET socket) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    {
        std::lock_guard lock(record->mutex);
        if (record->released) {
            return fail(SRT_EINVPOLLID);
        }
        erase_subscription(*record, socket);
    }
    record->observer.wake();
    return 0;
}

int epoll_remove_ssock(int eid, SYSSOCKET socket) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    {
        std::lock_guard lock(record->mutex);
        if (record->released) {
            return fail(SRT_EINVPOLLID);
        }
        record->system_sockets.erase(socket);
    }
    record->observer.wake();
    return 0;
}

int epoll_update_usock(
    int eid, SRTSOCKET socket, const int* events) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    const int requested = selected_events(events);
    if (!valid_event_mask(requested, false)) {
        return fail(SRT_EINVPARAM);
    }
    try {
        std::lock_guard lock(record->mutex);
        if (record->released) {
            return fail(SRT_EINVPOLLID);
        }
        const SubjectReadiness current = subject_readiness(socket);
        if (!current.exists || current.released) {
            return fail(SRT_EINVSOCK);
        }
        set_subscription(*record, socket, requested, current.update_version);
    } catch (const std::bad_alloc&) {
        return fail(SRT_ENOBUF);
    } catch (...) {
        return fail(SRT_ESYSOBJ);
    }
    record->observer.wake();
    return 0;
}

int epoll_update_ssock(
    int eid, SYSSOCKET socket, const int* events) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    const int requested = selected_events(events);
    if (!valid_event_mask(requested, true)) {
        return fail(SRT_EINVPARAM);
    }
    int system_error = 0;
    if (!valid_system_socket(socket, system_error)) {
        return fail(SRT_ECONNSETUP, system_error);
    }
    {
        std::lock_guard lock(record->mutex);
        if (record->released) {
            return fail(SRT_EINVPOLLID);
        }
        const auto found = record->system_sockets.find(socket);
        if (found == record->system_sockets.end()) {
            return fail(SRT_EINVPARAM);
        }
        if (requested == 0) {
            record->system_sockets.erase(found);
        } else {
            found->second = requested;
        }
    }
    record->observer.wake();
    return 0;
}

int epoll_wait(
    int eid,
    SRTSOCKET* readfds, int* read_count,
    SRTSOCKET* writefds, int* write_count,
    std::int64_t timeout_milliseconds,
    SYSSOCKET* system_readfds, int* system_read_count,
    SYSSOCKET* system_writefds, int* system_write_count) noexcept
{
    pair_output(readfds, read_count);
    pair_output(writefds, write_count);
    pair_output(system_readfds, system_read_count);
    pair_output(system_writefds, system_write_count);
    // Any negative timeout waits without limit, as in libsrt 1.5.7. With no
    // output to report into, such a wait could never return a result.
    if (timeout_milliseconds < 0 && read_count == nullptr
        && write_count == nullptr && system_read_count == nullptr
        && system_write_count == nullptr) {
        return fail(SRT_EINVPARAM);
    }
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }

    const int read_capacity = output_capacity(read_count);
    const int write_capacity = output_capacity(write_count);
    const int system_read_capacity = output_capacity(system_read_count);
    const int system_write_capacity = output_capacity(system_write_count);
    if (read_count != nullptr) {
        *read_count = 0;
    }
    if (write_count != nullptr) {
        *write_count = 0;
    }
    if (system_read_count != nullptr) {
        *system_read_count = 0;
    }
    if (system_write_count != nullptr) {
        *system_write_count = 0;
    }

    const Clock::time_point deadline =
        deadline_from(timeout_milliseconds);
    for (;;) {
        const std::uint64_t generation = record->observer.generation();
        bool has_system_sockets = false;
        std::optional<Clock::time_point> user_wakeup;
        {
            std::lock_guard lock(record->mutex);
            if (record->released) {
                return fail(SRT_EINVPOLLID);
            }
            if (empty_wait_disallowed(*record)) {
                return fail(SRT_EPOLLEMPTY);
            }
            if ((record->flags & SRT_EPOLL_ENABLE_OUTPUTCHECK) != 0) {
                if ((!record->user_sockets.empty()
                        && (readfds == nullptr || writefds == nullptr))
                    || (!record->system_sockets.empty()
                        && (system_readfds == nullptr
                            || system_writefds == nullptr))) {
                    return fail(SRT_EINVPARAM);
                }
            }

            try {
                collect_user_events(*record);
                collect_system_events(*record);
            } catch (const std::bad_alloc&) {
                record->observer.invalidate_all();
                return fail(SRT_ENOBUF);
            } catch (...) {
                record->observer.invalidate_all();
                return fail(SRT_ESYSOBJ);
            }
            const auto& user_ready =
                record->user_ready_scratch;
            const auto& system_ready =
                record->system_ready_scratch;
            has_system_sockets = !record->system_sockets.empty();
            user_wakeup = record->next_user_wakeup;
            int total = 0;
            const bool read_requested = readfds != nullptr;
            const bool write_requested = writefds != nullptr;
            const int requested_directions = (read_requested ? SRT_EPOLL_IN : 0)
                | (write_requested ? SRT_EPOLL_OUT : 0);
            for (const auto& event : user_ready) {
                const auto found = record->user_sockets.find(event.fd);
                if (found == record->user_sockets.end())
                    return fail(SRT_ESYSOBJ);
                auto& subscription = found->second;
                const bool read_open =
                    read_requested && *read_count < read_capacity;
                const bool write_open =
                    write_requested && *write_count < write_capacity;
                const int error_directions = (event.events & SRT_EPOLL_ERR) == 0
                    ? 0
                    : subscription.pending_error_directions != 0
                    ? subscription.pending_error_directions
                    : requested_directions;
                const int ready_directions = event.events | error_directions;
                int consumed = 0;
                int written_directions = 0;
                if (read_requested && (ready_directions & SRT_EPOLL_IN) != 0) {
                    ++total;
                    if (read_open) {
                        readfds[(*read_count)++] = event.fd;
                        written_directions |= SRT_EPOLL_IN;
                    }
                }
                if (write_requested
                    && (ready_directions & SRT_EPOLL_OUT) != 0) {
                    ++total;
                    if (write_open) {
                        writefds[(*write_count)++] = event.fd;
                        written_directions |= SRT_EPOLL_OUT;
                    }
                }
                consumed |= event.events & written_directions;
                if (read_open || write_open
                    || (read_requested && read_capacity == 0)
                    || (write_requested && write_capacity == 0)
                    || requested_directions == 0) {
                    consumed |= event.events & (SRT_EPOLL_IN | SRT_EPOLL_OUT)
                        & ~requested_directions;
                }
                if ((error_directions & written_directions) != 0) {
                    // Consume the shared ERR only after every pending
                    // direction has received it.
                    subscription.pending_error_directions =
                        error_directions & ~written_directions;
                    if (subscription.pending_error_directions == 0)
                        consumed |= SRT_EPOLL_ERR;
                } else if (requested_directions == 0
                    && subscription.pending_error_directions == 0) {
                    consumed |= event.events & SRT_EPOLL_ERR;
                }
                if (consumed != 0 || written_directions != 0)
                    consume_event(*record, subscription, consumed, false);
            }
            for (const auto& event : system_ready) {
                if ((event.events & (SRT_EPOLL_IN | SRT_EPOLL_ERR)) != 0
                    && system_readfds != nullptr
                    && system_read_count != nullptr) {
                    if (*system_read_count < system_read_capacity) {
                        system_readfds[*system_read_count] = event.socket;
                        ++*system_read_count;
                    }
                    ++total;
                }
                if ((event.events & (SRT_EPOLL_OUT | SRT_EPOLL_ERR)) != 0
                    && system_writefds != nullptr
                    && system_write_count != nullptr) {
                    if (*system_write_count < system_write_capacity) {
                        system_writefds[*system_write_count] = event.socket;
                        ++*system_write_count;
                    }
                    ++total;
                }
            }
            if (total != 0) {
                return total;
            }
            if (empty_wait_disallowed(*record))
                return fail(SRT_EPOLLEMPTY);
            if (record->wake_pending) {
                record->wake_pending = false;
                return fail(SRT_ETIMEOUT);
            }
        }

        const Clock::time_point now = Clock::now();
        if (timeout_milliseconds >= 0 && now >= deadline) {
            return fail(SRT_ETIMEOUT);
        }
        Clock::time_point wake_deadline = has_system_sockets
            ? std::min(deadline, now + std::chrono::milliseconds{
                system_poll_interval_milliseconds})
            : deadline;
        if (user_wakeup.has_value()) {
            wake_deadline = std::min(
                wake_deadline, *user_wakeup);
        }
        record->observer.wait_until(generation, wake_deadline);
    }
}

int epoll_wake(int eid) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    {
        std::lock_guard lock(record->mutex);
        if (record->released) {
            return fail(SRT_EINVPOLLID);
        }
        record->wake_pending = true;
    }
    // The flag is published before the generation changes, so a waiter that
    // sampled the old generation cannot sleep past it.
    record->observer.wake();
    return 0;
}

int epoll_uwait(
    int eid, SRT_EPOLL_EVENT* events, int event_count,
    std::int64_t timeout_milliseconds) noexcept
{
    if (event_count < 0 || (event_count > 0 && events == nullptr)) {
        return fail(SRT_EINVPARAM);
    }
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }

    const Clock::time_point deadline =
        deadline_from(timeout_milliseconds);
    for (;;) {
        const std::uint64_t generation = record->observer.generation();
        std::optional<Clock::time_point> user_wakeup;
        {
            std::lock_guard lock(record->mutex);
            if (record->released) {
                return fail(SRT_EINVPOLLID);
            }
            if (!record->system_sockets.empty()) {
                return fail(SRT_EINVPARAM);
            }
            if (empty_wait_disallowed(*record)) {
                return fail(SRT_EPOLLEMPTY);
            }
            if ((record->flags & SRT_EPOLL_ENABLE_OUTPUTCHECK) != 0
                && (events == nullptr || event_count == 0)) {
                return fail(SRT_EINVPARAM);
            }
            try {
                collect_user_events(
                    *record, static_cast<std::size_t>(event_count));
            } catch (const std::bad_alloc&) {
                record->observer.invalidate_all();
                return fail(SRT_ENOBUF);
            } catch (...) {
                record->observer.invalidate_all();
                return fail(SRT_ESYSOBJ);
            }
            const auto& ready = record->user_ready_scratch;
            user_wakeup = record->next_user_wakeup;
            if (!ready.empty() && event_count != 0) {
                const int written = std::min<int>(
                    event_count, static_cast<int>(ready.size()));
                std::copy_n(ready.begin(), written, events);
                for (std::size_t index = 0;
                    index < static_cast<std::size_t>(written); ++index) {
                    const auto found =
                        record->user_sockets.find(ready[index].fd);
                    if (found == record->user_sockets.end()) {
                        return fail(SRT_ESYSOBJ);
                    }
                    consume_event(
                        *record, found->second, ready[index].events, true);
                }
                return written;
            }
            if (empty_wait_disallowed(*record))
                return fail(SRT_EPOLLEMPTY);
            if (record->wake_pending) {
                record->wake_pending = false;
                return 0;
            }
        }

        const Clock::time_point now = Clock::now();
        if (timeout_milliseconds >= 0 && now >= deadline) {
            return 0;
        }
        const Clock::time_point wake_deadline =
            user_wakeup.has_value()
            ? std::min(deadline, *user_wakeup)
            : deadline;
        record->observer.wait_until(generation, wake_deadline);
    }
}

std::int32_t epoll_set(int eid, std::int32_t flags) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr) {
        return fail(SRT_EINVPOLLID);
    }
    std::lock_guard lock(record->mutex);
    if (record->released) {
        return fail(SRT_EINVPOLLID);
    }
    const std::int32_t previous = record->flags;
    if (flags == -1) {
        return previous;
    }
    if (flags == 0) {
        record->flags = 0;
    } else {
        record->flags |= flags;
    }
    record->observer.wake();
    return previous;
}

std::uint64_t epoll_readiness_queries_for_testing(int eid) noexcept
{
    const auto record = find_poll(eid);
    if (record == nullptr)
        return 0;
    std::lock_guard lock(record->mutex);
    return record->readiness_queries;
}

int epoll_release(int eid) noexcept
{
    return PollRegistry::instance().release(eid)
        ? 0 : fail(SRT_EINVPOLLID);
}

void epoll_clear_all() noexcept
{
    PollRegistry::instance().clear();
}

} // namespace robotweax::srt::compat
