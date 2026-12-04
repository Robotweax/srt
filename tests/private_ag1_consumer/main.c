/* SPDX-License-Identifier: MIT */
/* Links every allowlisted private live AG1 entry point from an installed
 * gate-ON library and pins the two native v1 layouts on this host. */
#include <robotweax/srt/private/ag1_live_member_v1.h>

#include <stddef.h>
#include <stdio.h>

#define AT(type, field, offset)                                                \
    _Static_assert(offsetof(type, field) == (offset), #type "." #field)

_Static_assert(sizeof(SRTSOCKET) == 4, "SRTSOCKET is 32 bits");
_Static_assert(
    sizeof(robotweax_srt_private_ag1_selection_v1) == 80, "selection size");
_Static_assert(_Alignof(robotweax_srt_private_ag1_selection_v1) == 8,
    "selection alignment");
AT(robotweax_srt_private_ag1_selection_v1, relay_ticket_id, 0);
AT(robotweax_srt_private_ag1_selection_v1, relay_ticket_deadline_ns, 8);
AT(robotweax_srt_private_ag1_selection_v1, caller_group_id, 16);
AT(robotweax_srt_private_ag1_selection_v1, listener_group_id, 20);
AT(robotweax_srt_private_ag1_selection_v1, profile, 24);
AT(robotweax_srt_private_ag1_selection_v1, operation, 25);
AT(robotweax_srt_private_ag1_selection_v1, slot, 26);
AT(robotweax_srt_private_ag1_selection_v1, reserved, 27);
AT(robotweax_srt_private_ag1_selection_v1, context, 28);
AT(robotweax_srt_private_ag1_selection_v1, incarnation, 60);
AT(robotweax_srt_private_ag1_selection_v1, reserved_tail, 76);

_Static_assert(
    sizeof(robotweax_srt_private_ag1_snapshot_v1) == 160, "snapshot size");
_Static_assert(
    _Alignof(robotweax_srt_private_ag1_snapshot_v1) == 8, "snapshot alignment");
AT(robotweax_srt_private_ag1_snapshot_v1, relay_ticket_id, 0);
AT(robotweax_srt_private_ag1_snapshot_v1, attempt_id, 8);
AT(robotweax_srt_private_ag1_snapshot_v1, member_generation, 16);
AT(robotweax_srt_private_ag1_snapshot_v1, group_generation, 24);
AT(robotweax_srt_private_ag1_snapshot_v1, remaining_ttl_ns, 32);
AT(robotweax_srt_private_ag1_snapshot_v1, member_socket, 40);
AT(robotweax_srt_private_ag1_snapshot_v1, listener_group_socket, 44);
AT(robotweax_srt_private_ag1_snapshot_v1, caller_group_id, 48);
AT(robotweax_srt_private_ag1_snapshot_v1, listener_group_id, 52);
AT(robotweax_srt_private_ag1_snapshot_v1, operation, 56);
AT(robotweax_srt_private_ag1_snapshot_v1, slot, 57);
AT(robotweax_srt_private_ag1_snapshot_v1, reserved, 58);
AT(robotweax_srt_private_ag1_snapshot_v1, verified_key_id, 64);
AT(robotweax_srt_private_ag1_snapshot_v1, context, 96);
AT(robotweax_srt_private_ag1_snapshot_v1, creation_id, 128);
AT(robotweax_srt_private_ag1_snapshot_v1, incarnation, 144);

typedef void (*entry)(void);

int main(void)
{
    /* Every allowlisted export must resolve at link time. */
    const entry entries[] = {
        (entry)robotweax_srt_private_ag1_now_ns_v1,
        (entry)robotweax_srt_private_ag1_watch_open_v1,
        (entry)robotweax_srt_private_ag1_select_v1,
        (entry)robotweax_srt_private_ag1_take_prepared_v1,
        (entry)robotweax_srt_private_ag1_commit_v1,
        (entry)robotweax_srt_private_ag1_cancel_v1,
        (entry)robotweax_srt_private_ag1_release_v1,
        (entry)robotweax_srt_private_ag1_watch_queue_full_count_v1,
        (entry)robotweax_srt_private_ag1_watch_close_v1,
        (entry)robotweax_srt_private_ag1_watch_release_v1,
    };
    size_t resolved = 0;
    for (size_t index = 0; index < sizeof(entries) / sizeof(entries[0]);
        ++index)
        resolved += entries[index] != NULL;
    if (resolved != 10)
        return 1;

    if (srt_startup() < 0)
        return 2;
    const uint64_t first = robotweax_srt_private_ag1_now_ns_v1();
    const uint64_t second = robotweax_srt_private_ag1_now_ns_v1();
    /* A wrong structure size is refused before anything is read or changed. */
    robotweax_srt_private_ag1_selection_v1 selection = {0};
    const int32_t wrong_size = robotweax_srt_private_ag1_select_v1(
        SRT_INVALID_SOCK, &selection, (uint32_t)sizeof(selection) - 1U);
    (void)srt_cleanup();
    if (first == 0 || second < first)
        return 3;
    if (wrong_size != ROBOTWEAX_SRT_PRIVATE_AG1_INVALID)
        return 4;
    printf(
        "private AG1 consumer: 10 entries, selection 80/8, snapshot 160/8\n");
    return 0;
}
