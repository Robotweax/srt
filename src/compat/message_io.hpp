#pragma once

#include "compat/readiness.hpp"
#include "compat/socket_registry.hpp"

#include <chrono>
#include <memory>
#include <optional>

namespace robotweax::srt::compat {

struct GroupRecord;

// The same logical receive decision used by srt_recvmsg2, without consuming a
// message or advancing the group's receive cursor.
struct GroupReceiveReadiness {
    bool message_ready = false;
    bool terminal_error = false;
    std::optional<std::chrono::steady_clock::time_point> next_delivery;
};

[[nodiscard]] GroupReceiveReadiness group_receive_readiness(
    const std::shared_ptr<GroupRecord>& group);

// Aggregate OUT/ERR and logical IN from one fresh member runtime snapshot.
[[nodiscard]] SocketReadinessSnapshot group_poll_readiness(
    const std::shared_ptr<GroupRecord>& group);

[[nodiscard]] int send_message(
    SocketRecord* socket,
    const char* buffer,
    int length,
    SRT_MSGCTRL* control) noexcept;
[[nodiscard]] int receive_message(
    SocketRecord* socket,
    char* buffer,
    int length,
    SRT_MSGCTRL* control) noexcept;
// Run the Backup response-deadline decision without new application data.
void recheck_backup_group(const std::shared_ptr<GroupRecord>& group) noexcept;
// Catch up a newly connected Backup member without an application write.
void schedule_backup_join_recheck(
    const std::shared_ptr<GroupRecord>& group) noexcept;
// Event-driven wakeup when a verified 0x7f05 KEEPALIVE or Full ACK updates
// freshness on an active GROUP_BOUND Backup probe whose stability deadline
// already elapsed and that holds clean-ACK evidence.
void notify_backup_probe_authenticated_control(
    const std::shared_ptr<GroupRecord>& group, SRTSOCKET member_id,
    std::uint64_t member_generation, const RuntimeResponseHealth& health,
    bool caller_committed, bool authenticated_peer_ack_known,
    bool ack_interval_overflow, bool has_clean_ack,
    std::uint64_t max_clean_ack_local_position) noexcept;

[[nodiscard]] int send_group_message(
    const std::shared_ptr<GroupRecord>& group,
    const char* buffer, int length,
    SRT_MSGCTRL* control) noexcept;
[[nodiscard]] int receive_group_message(
    const std::shared_ptr<GroupRecord>& group,
    char* buffer, int length,
    SRT_MSGCTRL* control) noexcept;

} // namespace robotweax::srt::compat
