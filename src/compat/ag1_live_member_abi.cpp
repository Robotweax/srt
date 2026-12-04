// SPDX-License-Identifier: MIT
#include "robotweax/srt/private/ag1_live_member_v1.h"

#include <cstddef>

using Selection = robotweax_srt_private_ag1_selection_v1;
using Snapshot = robotweax_srt_private_ag1_snapshot_v1;
using Ended = robotweax_srt_private_ag1_ended_v1;

static_assert(sizeof(SRTSOCKET) == 4);

static_assert(sizeof(Selection) == 80 && alignof(Selection) == 8);
static_assert(offsetof(Selection, relay_ticket_id) == 0);
static_assert(offsetof(Selection, relay_ticket_deadline_ns) == 8);
static_assert(offsetof(Selection, caller_group_id) == 16);
static_assert(offsetof(Selection, listener_group_id) == 20);
static_assert(offsetof(Selection, profile) == 24);
static_assert(offsetof(Selection, operation) == 25);
static_assert(offsetof(Selection, slot) == 26);
static_assert(offsetof(Selection, reserved) == 27);
static_assert(offsetof(Selection, context) == 28);
static_assert(offsetof(Selection, incarnation) == 60);
static_assert(offsetof(Selection, reserved_tail) == 76);

static_assert(sizeof(Ended) == 40 && alignof(Ended) == 8);
static_assert(offsetof(Ended, relay_ticket_id) == 0);
static_assert(offsetof(Ended, member_generation) == 8);
static_assert(offsetof(Ended, positions) == 16);
static_assert(offsetof(Ended, member_socket) == 24);
static_assert(offsetof(Ended, reason) == 28);
static_assert(offsetof(Ended, reserved) == 32);

static_assert(sizeof(Snapshot) == 160 && alignof(Snapshot) == 8);
static_assert(offsetof(Snapshot, relay_ticket_id) == 0);
static_assert(offsetof(Snapshot, attempt_id) == 8);
static_assert(offsetof(Snapshot, member_generation) == 16);
static_assert(offsetof(Snapshot, group_generation) == 24);
static_assert(offsetof(Snapshot, remaining_ttl_ns) == 32);
static_assert(offsetof(Snapshot, member_socket) == 40);
static_assert(offsetof(Snapshot, listener_group_socket) == 44);
static_assert(offsetof(Snapshot, caller_group_id) == 48);
static_assert(offsetof(Snapshot, listener_group_id) == 52);
static_assert(offsetof(Snapshot, operation) == 56);
static_assert(offsetof(Snapshot, slot) == 57);
static_assert(offsetof(Snapshot, reserved) == 58);
static_assert(offsetof(Snapshot, verified_key_id) == 64);
static_assert(offsetof(Snapshot, context) == 96);
static_assert(offsetof(Snapshot, creation_id) == 128);
static_assert(offsetof(Snapshot, incarnation) == 144);
