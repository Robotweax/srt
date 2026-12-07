// SPDX-License-Identifier: MIT
#pragma once

// Unsupported interface for the pinned relay/library pair. Available only
// with the private live AG1 build gate. These are native ABI structures.
#include <stdint.h>
#include <srt/srt.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct robotweax_srt_private_ag1_watch_v1
    robotweax_srt_private_ag1_watch_v1;
typedef struct robotweax_srt_private_ag1_prepared_v1
    robotweax_srt_private_ag1_prepared_v1;

enum {
    ROBOTWEAX_SRT_PRIVATE_AG1_OK = 0,
    ROBOTWEAX_SRT_PRIVATE_AG1_EMPTY = 1,
    ROBOTWEAX_SRT_PRIVATE_AG1_ALREADY_COMMITTED = 2,
    ROBOTWEAX_SRT_PRIVATE_AG1_EXPIRED = -1,
    ROBOTWEAX_SRT_PRIVATE_AG1_CLOSED = -2,
    ROBOTWEAX_SRT_PRIVATE_AG1_STALE = -3,
    ROBOTWEAX_SRT_PRIVATE_AG1_INVALID = -4,
    ROBOTWEAX_SRT_PRIVATE_AG1_RESOURCE = -5,
};

// Why a member ended. A member keeps one traffic key, so its life ends at a
// fixed DATA position (2^24). KEY_LIFETIME reports that end; it is derived
// locally on each side and is not carried on the wire.
enum {
    ROBOTWEAX_SRT_PRIVATE_AG1_END_NONE = 0, /* Not ended. */
    ROBOTWEAX_SRT_PRIVATE_AG1_END_ORDINARY = 1,
    ROBOTWEAX_SRT_PRIVATE_AG1_END_KEY_LIFETIME = 2,
    /* Receiver only: an authenticated DATA position beyond the limit. */
    ROBOTWEAX_SRT_PRIVATE_AG1_END_LIMIT_EXCEEDED = 3,
};
typedef struct robotweax_srt_private_ag1_selection_v1 {
    uint64_t relay_ticket_id;
    uint64_t relay_ticket_deadline_ns; /* Library steady-clock epoch. */
    uint32_t caller_group_id;
    uint32_t listener_group_id;
    uint8_t profile; /* 0 ordinary, 1 AG1 */
    uint8_t operation; /* 0 ordinary, 1 CREATE, 2 JOIN */
    uint8_t slot;
    uint8_t reserved; /* Zero. */
    uint8_t context[32];
    uint8_t incarnation[16]; /* Zero for CREATE. */
    uint8_t reserved_tail[4]; /* Zero. */
} robotweax_srt_private_ag1_selection_v1;

typedef struct robotweax_srt_private_ag1_snapshot_v1 {
    uint64_t relay_ticket_id;
    uint64_t attempt_id;
    uint64_t member_generation;
    uint64_t group_generation;
    uint64_t remaining_ttl_ns;
    SRTSOCKET member_socket;
    SRTSOCKET listener_group_socket;
    uint32_t caller_group_id;
    uint32_t listener_group_id;
    uint8_t operation;
    uint8_t slot;
    uint8_t reserved[6];
    uint8_t verified_key_id[32];
    uint8_t context[32];
    uint8_t creation_id[16]; /* Zero for JOIN. */
    uint8_t incarnation[16];
} robotweax_srt_private_ag1_snapshot_v1;

typedef struct robotweax_srt_private_ag1_ended_v1 {
    uint64_t relay_ticket_id;
    uint64_t member_generation;
    uint64_t positions; /* Highest authenticated DATA position. */
    SRTSOCKET member_socket;
    int32_t reason; /* ROBOTWEAX_SRT_PRIVATE_AG1_END_* */
    uint8_t reserved[8]; /* Zero. */
} robotweax_srt_private_ag1_ended_v1;
// Sample in the admission callback with relay locks released before creating
// the relay ticket. Use the original sample to derive the selection deadline.
SRT_API uint64_t robotweax_srt_private_ag1_now_ns_v1(void);
// Open before listen. The fd is borrowed and poll-only, including across
// threads. The relay detaches it from its poll set before watch_close.
SRT_API int32_t robotweax_srt_private_ag1_watch_open_v1(SRTSOCKET listener,
    robotweax_srt_private_ag1_watch_v1** out, int32_t* poll_fd);
// Select once in the admission callback with relay locks released.
// The callback can run again for a repeated M1 of an already admitted member,
// because the listener treats that M1 as a new attempt. Such a call yields no
// prepared event. Keep the callback idempotent: record admission, audit and
// quota at the prepared event or at commit, never per callback.
SRT_API int32_t robotweax_srt_private_ag1_select_v1(SRTSOCKET child,
    const robotweax_srt_private_ag1_selection_v1* selection,
    uint32_t selection_size);
SRT_API int32_t robotweax_srt_private_ag1_take_prepared_v1(
    robotweax_srt_private_ag1_watch_v1* watch,
    robotweax_srt_private_ag1_prepared_v1** out,
    robotweax_srt_private_ag1_snapshot_v1* snapshot, uint32_t snapshot_size);
// Borrows the handle. This is the only call permitted under relay admission R.
SRT_API int32_t robotweax_srt_private_ag1_commit_v1(
    robotweax_srt_private_ag1_prepared_v1* member);
SRT_API int32_t robotweax_srt_private_ag1_cancel_v1(
    robotweax_srt_private_ag1_prepared_v1* member);
SRT_API void robotweax_srt_private_ag1_release_v1(
    robotweax_srt_private_ag1_prepared_v1* member);
// End reason of a live AG1 member socket, on either side. NONE while it
// runs. The reason is set once and never changes.
SRT_API int32_t robotweax_srt_private_ag1_socket_end_reason_v1(
    SRTSOCKET member, int32_t* reason);
// End reason of a member, by its handle.
SRT_API int32_t robotweax_srt_private_ag1_member_end_reason_v1(
    robotweax_srt_private_ag1_prepared_v1* member, int32_t* reason);
// The watch's poll fd is readable for prepared members and for "ended"
// events. Call take_prepared and take_ended until both return EMPTY. Every
// committed member yields exactly one "ended" event; a member that never
// committed yields none.
SRT_API int32_t robotweax_srt_private_ag1_take_ended_v1(
    robotweax_srt_private_ag1_watch_v1* watch,
    robotweax_srt_private_ag1_ended_v1* out, uint32_t out_size);
// DATA positions left before the key lifetime limit, on either side.
SRT_API int32_t robotweax_srt_private_ag1_remaining_positions_v1(
    SRTSOCKET member, uint64_t* remaining);
SRT_API int32_t robotweax_srt_private_ag1_watch_queue_full_count_v1(
    robotweax_srt_private_ag1_watch_v1* watch, uint64_t* out);
// Close calls may overlap. Release the handle after they and any other
// callers have returned.
SRT_API void robotweax_srt_private_ag1_watch_close_v1(
    robotweax_srt_private_ag1_watch_v1* watch);
SRT_API void robotweax_srt_private_ag1_watch_release_v1(
    robotweax_srt_private_ag1_watch_v1* watch);

#ifdef __cplusplus
}
#endif
